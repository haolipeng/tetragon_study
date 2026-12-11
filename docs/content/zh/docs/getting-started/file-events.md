---
title: "文件访问监控"
weight: 4
description: "使用 Tetragon 追踪文件访问"
---

可以通过 YAML 配置文件向 Tetragon 添加追踪策略，扩展其基本的执行追踪能力。策略在内核中筛选事件，内核中的 BPF 程序只会将关注的事件发送到用户空间。因此，即使系统繁忙，开销也能保持在较低水平。

以下说明在[执行监控]({{< ref "/docs/getting-started/execution" >}})的示例基础上，添加一项监控 Linux 敏感文件的策略。示例使用 [`file_monitoring.yaml`](https://github.com/cilium/tetragon/blob/main/examples/quickstart/file_monitoring.yaml)，你可以查看并按需扩展。示例监控的文件可作为初始监控清单。

## 应用追踪策略 {#apply-the-tracing-policy}

在 Kubernetes 中，使用 `kubectl` 应用策略。该策略使用 Tetragon 安装的自定义资源定义（CRD）。Docker 采用相同的 YAML 配置文件，但在启动容器时从磁盘加载。

开始前，请按[快速安装到 Kubernetes]({{< ref "/docs/getting-started/install-k8s" >}})或[使用 Docker 快速安装]({{< ref "/docs/getting-started/install-docker" >}})中的说明部署演示应用。

{{< tabpane lang=shell >}}

{{< tab "Kubernetes（单节点）" >}}
kubectl apply -f https://raw.githubusercontent.com/cilium/tetragon/main/examples/quickstart/file_monitoring.yaml
{{< /tab >}}
{{< tab "Kubernetes（多节点）" >}}
kubectl apply -f https://raw.githubusercontent.com/cilium/tetragon/main/examples/quickstart/file_monitoring.yaml
{{< /tab >}}
{{< tab Docker >}}
wget https://raw.githubusercontent.com/cilium/tetragon/main/examples/quickstart/file_monitoring.yaml
docker stop tetragon
docker run -d --name tetragon --rm --pull always \
  --pid=host --cgroupns=host --privileged \
  -v ${PWD}/file_monitoring.yaml:/etc/tetragon/tetragon.tp.d/file_monitoring.yaml \
  -v /sys/kernel/btf/vmlinux:/var/lib/tetragon/btf \
  quay.io/cilium/tetragon:{{< latest-version >}}
{{< /tab >}}
{{< /tabpane >}}

## 查看 Tetragon 文件访问事件 {#observe-tetragon-file-access-events}

应用追踪策略后，可以再次使用 `tetra` 观察事件：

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

尝试读取策略中指定的敏感文件，以生成事件。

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

此操作会生成一条类似下面的读取事件。Docker 事件不包含示例中的 Kubernetes 元数据。

```
🚀 process default/xwing /bin/bash -c "cat /etc/shadow"
🚀 process default/xwing /bin/cat /etc/shadow
📚 read    default/xwing /bin/cat /etc/shadow
💥 exit    default/xwing /bin/cat /etc/shadow 0
```

根据该追踪策略，尝试写入敏感目录（例如 `/etc`）时，Tetragon 会生成写入事件。

{{< tabpane lang=shell >}}
{{< tab "Kubernetes（单节点）" >}}
kubectl exec -ti xwing -- bash -c 'echo foo >> /etc/bar'
{{< /tab >}}
{{< tab "Kubernetes（多节点）" >}}
kubectl exec -ti xwing -- bash -c 'echo foo >> /etc/bar'
{{< /tab >}}
{{< tab Docker >}}
echo foo >> /etc/bar
{{< /tab >}}
{{< /tabpane >}}

你会看到类似下面的输出。Docker 事件不包含此处的 Kubernetes 元数据。

```
🚀 process default/xwing /bin/bash -c "echo foo >>  /etc/bar"
📝 write   default/xwing /bin/bash /etc/bar
📝 write   default/xwing /bin/bash /etc/bar
💥 exit    default/xwing /bin/bash -c "echo foo >>  /etc/bar
```

## 后续阅读 {#whats-next}

要了解网络追踪策略，请阅读入门指南中的[网络监控]({{< ref "/docs/getting-started/network" >}})。有关策略和事件的详细介绍，请阅读[概念]({{< ref "docs/concepts" >}})。
