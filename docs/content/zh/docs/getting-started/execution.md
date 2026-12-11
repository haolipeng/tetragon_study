---
title: "执行监控"
weight: 3
description: "使用 Tetragon 追踪进程执行"
---

Tetragon 的核心能力是在 Kubernetes 集群、虚拟机和裸机系统中追踪所有执行活动。这让 Tetragon 能将系统行为归因到具体的二进制文件及其相关元数据，如容器、Pod、节点和集群。

## 查看 Tetragon 执行事件 {#observe-tetragon-execution-events}

Tetragon 通过 JSON 日志和 gRPC 流提供执行事件，可用于查看系统中的所有执行活动。

按以下步骤查看执行事件。开始前，请在环境中部署 Cilium [演示应用](https://docs.cilium.io/en/stable/gettingstarted/demo/)。

{{< tabpane text=true >}}
{{% tab "Kubernetes（单节点）" %}}

在单节点 Kubernetes 集群中，可以用 `kubectl exec` 命令直接指定 Tetragon DaemonSet：

```shell
kubectl exec -ti -n kube-system ds/tetragon -c tetragon -- tetra getevents -o compact --pods xwing
```

该命令在 Tetragon DaemonSet 的唯一 Pod 中运行 `tetra getevents -o compact --pods xwing`。集群只有一个节点，因此 `xwing` Pod 也会在同一节点上运行，Tetragon 能够捕获并报告执行事件。

{{% /tab %}}
{{% tab "Kubernetes（多节点）" %}}

在多节点集群中，请确认 Tetragon Pod 与 `xwing` Pod 位于同一个节点，以便捕获执行事件。

使用以下命令查找与 `xwing` Pod 位于同一 Kubernetes 节点的 Tetragon Pod 名称：

```shell
POD=$(kubectl -n kube-system get pods -l 'app.kubernetes.io/name=tetragon' -o name --field-selector spec.nodeName=$(kubectl get pod xwing -o jsonpath='{.spec.nodeName}'))
```

找到对应的 Pod 后，通过 `kubectl exec` 在其中运行 `tetra getevents`。

```shell
kubectl exec -ti -n kube-system $POD -c tetragon -- tetra getevents -o compact --pods xwing
```

运行 `tetra getevents` 的 Tetragon Pod 与 `xwing` Pod 位于同一个节点，因此该命令会返回 Tetragon 捕获的执行事件。

{{% /tab %}}
{{% tab Docker %}}

```shell
docker exec tetragon tetra getevents -o compact
```

{{% /tab %}}
{{< /tabpane >}}

`tetra get-events -o compact` 命令以紧凑格式返回执行事件。要触发一个执行事件，请在 `xwing` Pod 或容器中运行 `curl` 命令。

{{< tabpane lang=shell >}}
{{< tab "Kubernetes（单节点）" >}}
kubectl exec -ti xwing -- bash -c 'curl https://ebpf.io/applications/#tetragon'
{{< /tab >}}
{{< tab "Kubernetes（多节点）" >}}
kubectl exec -ti xwing -- bash -c 'curl https://ebpf.io/applications/#tetragon'
{{< /tab >}}
{{< tab Docker >}}
docker exec -ti starwars-xwing-1 curl https://ebpf.io/applications/#tetragon
{{< /tab >}}
{{< /tabpane >}}

CLI 会在终端中以紧凑格式输出事件。以下示例来自 Kubernetes，Docker 的输出与其类似。

```
🚀 process default/xwing /bin/bash -c "curl https://ebpf.io/applications/#tetragon"
🚀 process default/xwing /usr/bin/curl https://ebpf.io/applications/#tetragon
💥 exit    default/xwing /usr/bin/curl https://ebpf.io/applications/#tetragon 60
```

紧凑格式的执行事件包含事件类型、Pod 名称、二进制文件和参数。退出事件还包含返回码。上面的 `curl` 命令返回了 60。

要取得 JSON 格式的完整执行事件，请从 `tetra getevents` 命令中移除 `-o compact` 选项。

{{< tabpane lang=shel-session >}}
{{< tab "Kubernetes（单节点）" >}}
kubectl exec -ti -n kube-system ds/tetragon -c tetragon -- tetra getevents --pods xwing
{{< /tab >}}
{{< tab "Kubernetes（多节点）" >}}
kubectl exec -ti -n kube-system $POD -c tetragon -- tetra getevents --pods xwing
{{< /tab >}}
{{< tab Docker >}}
docker exec -ti tetragon tetra getevents
{{< /tab >}}
{{< /tabpane >}}

完整执行事件还包含有关二进制文件和事件的更多细节。下方是上面的 `curl` 命令所生成的完整事件示例。Kubernetes 环境中的事件还包含 Pod、容器、命名空间和标签等元数据。

<details><summary>进程执行事件的完整输出</summary>
<p>

```json
{
  "process_exec": {
    "process": {
      "exec_id": "Z2tlLWpvaG4tNjMyLWRlZmF1bHQtcG9vbC03MDQxY2FjMC05czk1OjEzNTQ4Njc0MzIxMzczOjUyNjk5",
      "pid": 52699,
      "uid": 0,
      "cwd": "/",
      "binary": "/usr/bin/curl",
      "arguments": "https://ebpf.io/applications/#tetragon",
      "flags": "execve rootcwd",
      "start_time": "2023-10-06T22:03:57.700327580Z",
      "auid": 4294967295,
      "pod": {
        "namespace": "default",
        "name": "xwing",
        "container": {
          "id": "containerd://551e161c47d8ff0eb665438a7bcd5b4e3ef5a297282b40a92b7c77d6bd168eb3",
          "name": "spaceship",
          "image": {
            "id": "docker.io/tgraf/netperf@sha256:8e86f744bfea165fd4ce68caa05abc96500f40130b857773186401926af7e9e6",
            "name": "docker.io/tgraf/netperf:latest"
          },
          "start_time": "2023-10-06T21:52:41Z",
          "pid": 49
        },
        "pod_labels": {
          "app.kubernetes.io/name": "xwing",
          "class": "xwing",
          "org": "alliance"
        },
        "workload": "xwing"
      },
      "docker": "551e161c47d8ff0eb665438a7bcd5b4",
      "parent_exec_id": "Z2tlLWpvaG4tNjMyLWRlZmF1bHQtcG9vbC03MDQxY2FjMC05czk1OjEzNTQ4NjcwODgzMjk5OjUyNjk5",
      "tid": 52699
    },
    "parent": {
      "exec_id": "Z2tlLWpvaG4tNjMyLWRlZmF1bHQtcG9vbC03MDQxY2FjMC05czk1OjEzNTQ4NjcwODgzMjk5OjUyNjk5",
      "pid": 52699,
      "uid": 0,
      "cwd": "/",
      "binary": "/bin/bash",
      "arguments": "-c \"curl https://ebpf.io/applications/#tetragon\"",
      "flags": "execve rootcwd clone",
      "start_time": "2023-10-06T22:03:57.696889812Z",
      "auid": 4294967295,
      "pod": {
        "namespace": "default",
        "name": "xwing",
        "container": {
          "id": "containerd://551e161c47d8ff0eb665438a7bcd5b4e3ef5a297282b40a92b7c77d6bd168eb3",
          "name": "spaceship",
          "image": {
            "id": "docker.io/tgraf/netperf@sha256:8e86f744bfea165fd4ce68caa05abc96500f40130b857773186401926af7e9e6",
            "name": "docker.io/tgraf/netperf:latest"
          },
          "start_time": "2023-10-06T21:52:41Z",
          "pid": 49
        },
        "pod_labels": {
          "app.kubernetes.io/name": "xwing",
          "class": "xwing",
          "org": "alliance"
        },
        "workload": "xwing"
      },
      "docker": "551e161c47d8ff0eb665438a7bcd5b4",
      "parent_exec_id": "Z2tlLWpvaG4tNjMyLWRlZmF1bHQtcG9vbC03MDQxY2FjMC05czk1OjEzNTQ4NjQ1MjQ1ODM5OjUyNjg5",
      "tid": 52699
    }
  },
  "node_name": "gke-john-632-default-pool-7041cac0-9s95",
  "time": "2023-10-06T22:03:57.700326678Z"
}
```
</p>
</details>

## 后续阅读 {#whats-next}

执行事件是 Tetragon 最基本的事件类型。要了解如何通过追踪策略启用文件监控，请阅读[文件访问监控]({{< ref "/docs/getting-started/file-events" >}})。有关网络策略的示例，请阅读[网络监控]({{< ref "/docs/getting-started/network" >}})。
