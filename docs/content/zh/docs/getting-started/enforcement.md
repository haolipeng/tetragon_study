---
title: "策略执行"
weight: 6
description: "使用 Tetragon 执行网络和文件访问限制"
---

Tetragon 的追踪策略既能监控内核函数并报告文件访问、网络连接等事件，也能对这些函数执行限制。内核过滤可减少从内核发送到用户空间的事件数量，从而显著提高性能。Tetragon 还可以借此直接在内核层执行策略限制。例如，发现策略违规时，可向进程发送 `SIGKILL` 以终止它。若策略由系统调用触发，应用会在该调用返回前被终止。

本节在本入门指南已部署的执行监控、文件追踪和网络追踪功能基础上，添加网络和文件访问限制。具体操作包括：

* 应用策略，限制从 Kubernetes 集群发出的网络流量
* 阻止对敏感文件的读写操作

实现细节见概念部分的[策略执行]({{< ref "/docs/concepts/enforcement" >}})。

## 限制 Kubernetes 网络流量 {#restricting-network-traffic-on-kubernetes}

本例使用 Tetragon 追踪策略阻止与 Tetragon 所在 Kubernetes 集群之外的目标建立 TCP 连接。这是命名空间级策略，仅对[快速安装到 Kubernetes]({{< ref "docs/getting-started/install-k8s" >}})一节部署演示应用所用的 `default` 命名空间生效。

该策略与[网络监控]({{< ref "docs/getting-started/network" >}})一节中的策略类似，并增加了干预动作，在匹配时终止发起连接的进程。虽然本例未使用 Kubernetes 过滤条件，Tetragon 追踪策略仍支持按命名空间和标签等属性筛选，使策略只对目标命名空间和 Pod 生效。这有助于明确各策略的作用范围。

首先取得正确的 Pod CIDR，供后续使用：

```shell
export PODCIDR=`kubectl get nodes -o jsonpath='{.items[*].spec.podCIDR}'`
```

还需取得 Service CIDR，用来定制策略。使用 AKS、EKS 或 GKE 等托管 Kubernetes 服务时，需要提供创建集群时使用的环境变量。

{{< tabpane lang=shell >}}

{{< tab GKE >}}
export SERVICECIDR=$(gcloud container clusters describe ${NAME} --zone ${ZONE} | awk '/servicesIpv4CidrBlock/ { print $2; }')
{{< /tab >}}

{{< tab Kind >}}
export SERVICECIDR=$(kubectl describe pod -n kube-system kube-apiserver-kind-control-plane | awk -F= '/--service-cluster-ip-range/ {print $2; }')
{{< /tab >}}

{{< tab EKS >}}
export SERVICECIDR=$(aws eks describe-cluster --name ${NAME} | jq -r '.cluster.kubernetesNetworkConfig.serviceIpv4Cidr')
{{< /tab >}}

{{< tab AKS >}}
export SERVICECIDR=$(az aks show --name ${NAME} --resource-group ${AZURE_RESOURCE_GROUP} | jq -r '.networkProfile.serviceCidr)
{{< /tab >}}
{{< /tabpane >}}

取得 Pod CIDR 和 Service CIDR 后，即可定制并应用网络流量限制策略。如果演示应用安装在 `default` 之外的命名空间，请相应修改 `kubectl apply` 命令。

```shell
wget https://raw.githubusercontent.com/cilium/tetragon/main/examples/quickstart/network_egress_cluster_enforce.yaml
envsubst < network_egress_cluster_enforce.yaml | kubectl apply -n default -f -
```

应用策略后，运行 `tetra getevents` 观察事件。

{{< tabpane lang=shell >}}
{{< tab "Kubernetes（单节点）" >}}
kubectl exec -ti -n kube-system ds/tetragon -c tetragon -- tetra getevents -o compact --pods xwing
{{< /tab >}}
{{< tab "Kubernetes（多节点）" >}}
POD=$(kubectl -n kube-system get pods -l 'app.kubernetes.io/name=tetragon' -o name --field-selector spec.nodeName=$(kubectl get pod xwing -o jsonpath='{.spec.nodeName}'))
kubectl exec -ti -n kube-system $POD -c tetragon -- tetra getevents -o compact --pods xwing
{{< /tab >}}
{{< /tabpane >}}

使用 `curl` 访问 Kubernetes 集群外的网站，触发 Tetragon 会报告的事件：

```shell
kubectl exec -ti xwing -- bash -c 'curl https://ebpf.io/applications/#tetragon'
```

出站 TCP 连接被阻止，命令将返回错误码。`tetra` CLI 会显示 `curl`，并标明该进程收到了 `SIGKILL`。

```
command terminated with exit code 137
```

连接集群内的目标仍可正常建立：

```shell
kubectl exec -ti xwing -- bash -c 'curl -s -XPOST deathstar.default.svc.cluster.local/v1/request-landing'
```

成功建立的内部连接会被过滤掉，因此不会显示。这两个 `curl` 命令对应的 `tetra getevents` 输出类似如下：

```
🚀 process default/xwing /bin/bash -c "curl https://ebpf.io/applications/#tetragon"
🚀 process default/xwing /usr/bin/curl https://ebpf.io/applications/#tetragon
🔌 connect default/xwing /usr/bin/curl tcp 10.32.0.28:45200 -> 104.198.14.52:443
💥 exit    default/xwing /usr/bin/curl https://ebpf.io/applications/#tetragon SIGKILL
🚀 process default/xwing /bin/bash -c "curl -s -XPOST deathstar.default.svc.cluster.local/v1/request-landing"
🚀 process default/xwing /usr/bin/curl -s -XPOST deathstar.default.svc.cluster.local/v1/request-landing
```

### 执行文件访问限制 {#enforce-file-access-restrictions}

以下示例扩展了[文件访问监控]({{< ref "docs/getting-started/file-events" >}})的示例，加入干预动作以阻止读取敏感文件。示例使用 [`file_monitoring_enforce.yaml`](https://github.com/cilium/tetragon/blob/main/examples/quickstart/file_monitoring_enforce.yaml) 策略，你可以查看并按需扩展。这条策略在观测策略的基础上新增了一个动作块，向应用发送 `SIGKILL`，并让操作返回错误。

应用策略：

{{< tabpane lang=shell >}}

{{< tab "Kubernetes（单节点）" >}}
kubectl delete -f https://raw.githubusercontent.com/cilium/tetragon/main/examples/quickstart/file_monitoring.yaml
kubectl apply -f https://raw.githubusercontent.com/cilium/tetragon/main/examples/quickstart/file_monitoring_enforce.yaml
{{< /tab >}}
{{< tab "Kubernetes（多节点）" >}}
kubectl delete -f https://raw.githubusercontent.com/cilium/tetragon/main/examples/quickstart/file_monitoring.yaml
kubectl apply -f https://raw.githubusercontent.com/cilium/tetragon/main/examples/quickstart/file_monitoring_enforce.yaml
{{< /tab >}}
{{< tab Docker >}}
wget https://raw.githubusercontent.com/cilium/tetragon/main/examples/quickstart/file_monitoring_enforce.yaml
docker stop tetragon
docker run --name tetragon --rm --pull always \
  --pid=host --cgroupns=host --privileged               \
  -v ${PWD}/file_monitoring_enforce.yaml:/etc/tetragon/tetragon.tp.d/file_monitoring_enforce.yaml \
  -v /sys/kernel/btf/vmlinux:/var/lib/tetragon/btf      \
  quay.io/cilium/tetragon:{{< latest-version >}}
{{< /tab >}}
{{< /tabpane >}}

应用策略后，运行 `tetra getevents`，让 Tetragon 开始向终端输出事件。

{{< tabpane lang=shell >}}
{{< tab "Kubernetes（单节点）" >}}
kubectl exec -ti -n kube-system ds/tetragon -c tetragon -- tetra getevents -o compact --pods xwing
{{< /tab >}}
{{< tab "Kubernetes（多节点）" >}}
POD=$(kubectl -n kube-system get pods -l 'app.kubernetes.io/name=tetragon' -o name --field-selector spec.nodeName=$(kubectl get pod xwing -o jsonpath='{.spec.nodeName}'))
kubectl exec -ti -n kube-system $POD -c tetragon -- tetra getevents -o compact --pods xwing
{{< /tab >}}
{{< tab Docker >}}
docker exec -ti tetragon tetra getevents -o compact
{{< /tab >}}
{{< /tabpane >}}

接下来，尝试读取策略中指定的某个敏感文件：

{{< tabpane lang=shell >}}
{{< tab "Kubernetes（单节点）" >}}
kubectl exec -ti xwing -- bash -c 'cat /etc/shadow'
{{< /tab >}}
{{< tab "Kubernetes（多节点）" >}}
kubectl exec -ti xwing -- bash -c 'cat /etc/shadow'
{{< /tab >}}
{{< tab Docker >}}
cat /etc/shadow
{{< /tab >}}
{{< /tabpane >}}

该文件受策略限制，命令将失败并返回错误码。

```shell
kubectl exec -ti xwing -- bash -c 'cat /etc/shadow'
```

输出应类似如下：

```
command terminated with exit code 137
```

此操作会生成一条读取事件。Docker 事件不包含下文所示的 Kubernetes 元数据。

```
🚀 process default/xwing /bin/bash -c "cat /etc/shadow"
🚀 process default/xwing /bin/cat /etc/shadow
📚 read    default/xwing /bin/cat /etc/shadow
📚 read    default/xwing /bin/cat /etc/shadow
📚 read    default/xwing /bin/cat /etc/shadow
💥 exit    default/xwing /bin/cat /etc/shadow SIGKILL
```

读写未纳入该文件策略的文件时，操作不受影响。

```
🚀 process default/xwing /bin/bash -c "echo foo >> bar; cat bar"
🚀 process default/xwing /bin/cat bar
💥 exit    default/xwing /bin/cat bar 0
💥 exit    default/xwing /bin/bash -c "echo foo >> bar; cat bar" 0
```

## 后续阅读 {#whats-next}

快速入门到此结束。你现在可以在 Kubernetes 集群中观察执行轨迹，并通过策略扩展 Tetragon 的基础部署，对 Kubernetes 系统的不同活动进行观测和约束。

其余文档详述了安装和策略使用方法，可参考以下内容：

* [概念]({{< ref "/docs/concepts" >}})介绍如何编写和实施策略。
* 在生产环境中部署前，建议阅读[安装]({{< ref "docs/installation" >}})。
* [使用场景]({{< ref "docs/use-cases" >}})介绍 Tetragon 的不同用途和部署注意事项。
