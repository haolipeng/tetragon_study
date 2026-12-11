---
title: "记录 Linux 能力的使用情况"
weight: 2
description: "记录 Pod 与容器的能力使用档案"
---

当内核需要代表进程执行特权操作时，它会检查进程的[能力](https://man7.org/linux/man-pages/man7/capabilities.7.html)，再决定允许还是拒绝该操作。

Tetragon 可以记录内核执行的这些检查，帮助回答以下问题。

> 集群中运行的 Pod 或容器使用了哪些能力？

> [为 Pod 或容器配置安全上下文](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/#set-capabilities-for-a-container)时，应该添加或移除哪些能力？

## Kubernetes 环境 {#kubernetes-environments}

首先，确认 Kubernetes 环境已准备就绪并且所有 Pod 均在运行，然后部署演示应用。

```shell
kubectl create -f {{< demo-app-url >}}
```

所有 Pod 进入 `Running` 状态可能需要几秒钟。

```shell
kubectl get pods -A
```

输出应类似如下内容。
```
NAMESPACE            NAME                                         READY   STATUS    RESTARTS   AGE
default              deathstar-54bb8475cc-6c6lc                   1/1     Running   0          2m54s
default              deathstar-54bb8475cc-zmfkr                   1/1     Running   0          2m54s
default              tiefighter                                   1/1     Running   0          2m54s
default              xwing                                        1/1     Running   0          2m54s
kube-system          tetragon-sdwv6                               2/2     Running   0          27m
```

### 监控能力检查 {#monitor-capability-checks}

使用 [creds-capability-usage](https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/process-credentials/creds-capability-usage.yaml) 追踪策略生成 [ProcessKprobe]({{< ref "/docs/reference/grpc-api#processkprobe" >}}) 事件。

{{< note >}}
这类追踪策略可能产生大量事件。

为减少事件量，[creds-capability-usage](https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/process-credentials/creds-capability-usage.yaml) 按 1 分钟的间隔限制事件速率。限速细节见[追踪策略文档]({{< ref "docs/concepts/tracing-policy#actions-filter" >}})。
{{< /note >}}

应用 [creds-capability-usage](https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/process-credentials/creds-capability-usage.yaml) 策略。
```shell
kubectl apply -f https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/process-credentials/creds-capability-usage.yaml
```

使用 `tetra` CLI 开始监控事件，将范围限定在 `xwing` Pod。
```shell
kubectl exec -it -n kube-system ds/tetragon -c tetragon -- tetra getevents --namespaces default --pods xwing
```

在另一个终端，使用 kubectl exec 进入 xwing Pod。
```shell
kubectl exec -it xwing -- /bin/bash
```

以 [dmesg](https://man7.org/linux/man-pages/man1/dmesg.1.html) 为例，运行该命令打印内核环形缓冲区的内容。这需要 `CAP_SYSLOG` 能力。

```shell
dmesg
```

输出应类似如下内容。
```
dmesg: klogctl: Operation not permitted
```

`tetra` CLI 会生成以下 [ProcessKprobe]({{< ref "/docs/reference/grpc-api#processkprobe" >}}) 事件。

```json
{
  "process_kprobe": {
    "process": {
      "exec_id": "a2luZC1jb250cm9sLXBsYW5lOjEyODQyNzgzMzUwNjg0OjczODYw",
      "pid": 73860,
      "uid": 0,
      "cwd": "/",
      "binary": "/bin/dmesg",
      "flags": "execve rootcwd clone",
      "start_time": "2023-07-06T10:13:33.834390020Z",
      "auid": 4294967295,
      "pod": {
        "namespace": "default",
        "name": "xwing",
        "container": {
          "id": "containerd://cfb961400ff25811d22d139a10f6a62efef53c2ecc11af47bc911a7f9a2ac1f7",
          "name": "spaceship",
          "image": {
            "id": "docker.io/tgraf/netperf@sha256:8e86f744bfea165fd4ce68caa05abc96500f40130b857773186401926af7e9e6",
            "name": "docker.io/tgraf/netperf:latest"
          },
          "start_time": "2023-07-06T08:07:30Z",
          "pid": 171
        },
        "pod_labels": {
          "app.kubernetes.io/name": "xwing",
          "class": "xwing",
          "org": "alliance"
        }
      },
      "docker": "cfb961400ff25811d22d139a10f6a62",
      "parent_exec_id": "a2luZC1jb250cm9sLXBsYW5lOjEyODQyMTI3MTIwOTcyOjczODUw",
      "refcnt": 1,
      "ns": {
        "uts": {
          "inum": 4026534655
        },
        "ipc": {
          "inum": 4026534656
        },
        "mnt": {
          "inum": 4026534731
        },
        "pid": {
          "inum": 4026534732
        },
        "pid_for_children": {
          "inum": 4026534732
        },
        "net": {
          "inum": 4026534512
        },
        "time": {
          "inum": 4026531834,
          "is_host": true
        },
        "time_for_children": {
          "inum": 4026531834,
          "is_host": true
        },
        "cgroup": {
          "inum": 4026534733
        },
        "user": {
          "inum": 4026531837,
          "is_host": true
        }
      },
      "tid": 73860
    },
    "parent": {
      "exec_id": "a2luZC1jb250cm9sLXBsYW5lOjEyODQyMTI3MTIwOTcyOjczODUw",
      "pid": 73850,
      "uid": 0,
      "cwd": "/",
      "binary": "/bin/bash",
      "flags": "execve rootcwd clone",
      "start_time": "2023-07-06T10:13:33.178160018Z",
      "auid": 4294967295,
      "pod": {
        "namespace": "default",
        "name": "xwing",
        "container": {
          "id": "containerd://cfb961400ff25811d22d139a10f6a62efef53c2ecc11af47bc911a7f9a2ac1f7",
          "name": "spaceship",
          "image": {
            "id": "docker.io/tgraf/netperf@sha256:8e86f744bfea165fd4ce68caa05abc96500f40130b857773186401926af7e9e6",
            "name": "docker.io/tgraf/netperf:latest"
          },
          "start_time": "2023-07-06T08:07:30Z",
          "pid": 165
        },
        "pod_labels": {
          "app.kubernetes.io/name": "xwing",
          "class": "xwing",
          "org": "alliance"
        }
      },
      "docker": "cfb961400ff25811d22d139a10f6a62",
      "parent_exec_id": "a2luZC1jb250cm9sLXBsYW5lOjEyODQyMDgxNTA3MzUzOjczODQx",
      "refcnt": 2,
      "tid": 73850
    },
    "function_name": "cap_capable",
    "args": [
      {
        "user_ns_arg": {
          "level": 0,
          "uid": 0,
          "gid": 0,
          "ns": {
            "inum": 4026531837,
            "is_host": true
          }
        }
      },
      {
        "capability_arg": {
          "value": 34,
          "name": "CAP_SYSLOG"
        }
      }
    ],
    "return": {
      "int_arg": -1
    },
    "action": "KPROBE_ACTION_POST"
  },
  "node_name": "kind-control-plane",
  "time": "2023-07-06T10:13:33.834882128Z"
}
```

[ProcessKprobe]({{< ref "/docs/reference/grpc-api#processkprobe" >}}) 事件除了包含 exec 事件提供的 Kubernetes 身份和进程元数据，还包含所观测调用的参数。以上示例中包含以下字段。

* `function_name` 是内核函数 `cap_capable`。

* `user_ns_arg` 表示需要具备该能力的[用户命名空间]({{< ref "/docs/reference/grpc-api#usernamespace" >}})。

   * `level` 是用户命名空间的嵌套层级。值为 0 时表示初始用户命名空间。
   * `uid` 是用户命名空间所有者的用户 ID。
   * `gid` 是用户命名空间所有者的组 ID。
   * [`ns`]({{< ref "/docs/reference/grpc-api#namespace" >}}) 提供命名空间的详细信息。`is_host` 指示进行能力检查的目标用户命名空间是否为宿主机的命名空间。

* `capability_arg` 表示执行该操作所需的[能力]({{< ref "/docs/reference/grpc-api#kprobecapability" >}})。本例的操作是读取内核环形缓冲区。

   * `value` 是所需能力的整数编号。
   * `name` 是所需能力的名称。本例为 `CAP_SYSLOG`。

* `return` 通过 `int_arg` 表示能力检查结果。`0` 表示检查通过，允许访问。`-1` 表示检查失败，拒绝该操作。

运行以下命令停用 [creds-capability-usage](https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/process-credentials/creds-capability-usage.yaml)。

```shell
kubectl delete -f https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/process-credentials/creds-capability-usage.yaml
```
