---
title: "网络监控"
weight: 5
description: "使用 Tetragon 追踪网络访问"
---

Tetragon 的追踪策略除了监控文件访问，还能监控网络访问。本节介绍如何监控发往外部目标的流量，即发往 Kubernetes 集群之外或运行 Tetragon 的 Docker 宿主机之外的目标。本节假定 Tetragon 已在 Kubernetes 或 Docker 中运行，并且已部署 Cilium 演示应用。

## 监控 Kubernetes 网络访问 {#monitoring-kubernetes-network-access}

首先确认当前使用的 Pod CIDR 和 Service CIDR。通常较容易找到 Pod CIDR。

```shell
export PODCIDR=`kubectl get nodes -o jsonpath='{.items[*].spec.podCIDR}'`
```

某些环境可以直接从集群获取 Service CIDR。使用 AKS、EKS 或 GKE 等托管 Kubernetes 服务时，需要提供创建集群时使用的环境变量。

{{< tabpane lang=shell >}}

{{< tab GKE >}}
export SERVICECIDR=$(gcloud container clusters describe ${NAME} --zone ${ZONE} | awk '/servicesIpv4CidrBlock/ { print $2; }')
{{< /tab >}}

{{< tab Kind >}}
export SERVICECIDR=$(kubectl describe pod -n kube-system -l component=kube-apiserver | awk -F= '/--service-cluster-ip-range/ {print $2; }')
{{< /tab >}}

{{< tab EKS >}}
export SERVICECIDR=$(aws eks describe-cluster --name ${NAME} | jq -r '.cluster.kubernetesNetworkConfig.serviceIpv4Cidr')
{{< /tab >}}

{{< tab AKS >}}
export SERVICECIDR=$(az aks show --name ${NAME} --resource-group ${AZURE_RESOURCE_GROUP} | jq -r '.networkProfile.serviceCidr)
{{< /tab >}}
{{< /tabpane >}}

获取这些信息后，可定制策略，排除发往 `PODCIDR` 和 `SERVICECIDR` 环境变量指定网段的流量。先使用 `envsubst` 替换变量，再通过 `kubectl apply` 将策略应用到 Kubernetes 集群：

```shell
wget https://raw.githubusercontent.com/cilium/tetragon/main/examples/quickstart/network_egress_cluster.yaml
envsubst < network_egress_cluster.yaml | kubectl apply -f -
```

应用追踪策略后，可以再次使用 `tetra` 查看事件：

{{< tabpane lang=shell >}}

{{< tab "Kubernetes（单节点）" >}}
kubectl exec -ti -n kube-system ds/tetragon -c tetragon -- tetra getevents -o compact --pods xwing --processes curl
{{< /tab >}}

{{< tab "Kubernetes（多节点）" >}}
POD=$(kubectl -n kube-system get pods -l 'app.kubernetes.io/name=tetragon' -o name --field-selector spec.nodeName=$(kubectl get pod xwing -o jsonpath='{.spec.nodeName}'))
kubectl exec -ti -n kube-system $POD -c tetragon -- tetra getevents -o compact --pods xwing --processes curl
{{< /tab >}}
{{< /tabpane >}}

接下来，在 `xwing` Pod 中运行 `curl` 命令访问一个网站。

```shell
 kubectl exec -ti xwing -- bash -c 'curl https://ebpf.io/applications/#tetragon'
```

`tetra getevents` 命令的输出中会出现一条 `connect` 事件：

```
🚀 process default/xwing /usr/bin/curl https://ebpf.io/applications/#tetragon
🔌 connect default/xwing /usr/bin/curl tcp 10.32.0.19:33978 -> 104.198.14.52:443
💥 exit    default/xwing /usr/bin/curl https://ebpf.io/applications/#tetragon 60
```

要验证内核中的 BPF 过滤器不会报告集群内流量，可用 `curl` 访问集群内的一项服务，并确认未出现 `connect` 事件。

```shell
kubectl exec -ti xwing -- bash -c 'curl -s -XPOST deathstar.default.svc.cluster.local/v1/request-landing'
```

输出应类似如下：

```
Ship landed
```

集群内流量不会生成新的 `connect` 事件。由于执行监控仍然启用，`curl` 命令仍会产生 `process` 和 `exit` 事件。

```
🚀 process default/xwing /usr/bin/curl -s -XPOST deathstar.default.svc.cluster.local/v1/request-landing 
💥 exit    default/xwing /usr/bin/curl -s -XPOST deathstar.default.svc.cluster.local/v1/request-landing 0 
```

最后，删除已应用的 TracingPolicy：

```shell
envsubst < network_egress_cluster.yaml | kubectl delete -f -
```

## 监控 Docker 或裸机上的网络访问 {#monitoring-docker-or-bare-metal-network-access}

本地 Docker 环境也可以运行此示例。Docker 没有 Pod CIDR 或 Service CIDR 概念，因此要创建一项追踪策略，让 Tetragon 的事件日志过滤掉 `127.0.0.1`。

首先，将所需的环境变量设为环回 IP 地址。

```shell
export PODCIDR="127.0.0.1/32"
export SERVICECIDR="127.0.0.1/32"
```

接下来，通过 `envsubst` 定制策略。

```shell
wget https://raw.githubusercontent.com/cilium/tetragon/main/examples/quickstart/network_egress_cluster.yaml
envsubst < network_egress_cluster.yaml > network_egress_cluster_subst.yaml
```

最后，使用新策略启动 Tetragon。

```shell
docker stop tetragon
docker run -d --name tetragon --rm --pull always \
  --pid=host --cgroupns=host --privileged               \
  -v ${PWD}/network_egress_cluster_subst.yaml:/etc/tetragon/tetragon.tp.d/network_egress_cluster_subst.yaml \
  -v /sys/kernel/btf/vmlinux:/var/lib/tetragon/btf      \
  quay.io/cilium/tetragon:{{< latest-version >}}
```

Tetragon 启动后，通过 `docker exec` 运行 `tetra getevents`，将输出显示在终端。

```shell
docker exec -ti tetragon tetra getevents -o compact
```

此时 Tetragon 会记录远程 TCP 连接，并过滤到本机地址的连接。你可以运行 `curl` 命令，建立远程 TCP 连接来验证。

```shell
curl https://ebpf.io/applications/#tetragon
```

输出如下：

```
🚀 process  /usr/bin/curl https://ebpf.io/applications/#tetragon
🔌 connect  /usr/bin/curl tcp 192.168.1.190:36124 -> 104.198.14.52:443
💥 exit     /usr/bin/curl https://ebpf.io/applications/#tetragon 0
```

## 后续阅读 {#whats-next}

到这里，你已经安装了 Tetragon，并通过几项策略监控敏感文件以及审计集群和节点之外的连接。这两个示例都使用了内核过滤。内核过滤还支持向策略添加[干预动作]({{< ref "/docs/getting-started/enforcement" >}})，在记录告警日志的同时，可在内核中阻止操作、终止发起操作的应用，或两者同时执行。

参阅[概念]({{< ref "/docs/concepts" >}})，了解 Tetragon 支持的更多策略和事件。
