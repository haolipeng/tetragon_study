---
title: "在内核层监控进程凭据变更"
weight: 2
description: "在内核层监控进程凭据变更"
---

也可以在内核层监控进程凭据变更，以捕获即将应用的新 [`process_credentials`]({{< ref "/docs/reference/grpc-api#processcredentials" >}})。

使用 [process-creds-installed](https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/process-credentials/process-creds-installed.yaml) 追踪策略可以回答以下问题。

> 集群中有哪些进程或容器正在尝试更改自己的 UID 或 GID？

> 集群中有哪些进程或容器正在尝试更改自己的能力？

> 凭据正在什么[用户命名空间](https://man7.org/linux/man-pages/man7/user_namespaces.7.html)中变更？

> 如何监控 [`process_credentials`]({{< ref "/docs/reference/grpc-api#processcredentials" >}}) 变更？

## 内核层监控与系统调用层监控的优缺点 {#advantages-and-disadvantages-of-kernel-layer-monitoring-compared-to-the-system-call-layer}

与[系统调用层](/docs/use-cases/linux-process-credentials/syscalls-monitoring)相比，内核层监控有以下主要优点。

* 不受用户空间参数篡改的影响。

* 能够显示即将应用的全部新凭据。

* 能获取完整上下文，包括应用新凭据的位置、方式和用户命名空间，因此更可靠。

* 覆盖所有系统调用以及会修改凭据的所有正常内核路径。

* 这种方法可能生成大量事件，需要配置适当的过滤器以减少无关事件。

## Kubernetes 环境 {#kubernetes-environments}

首先，确认 Kubernetes 环境已准备就绪并且所有 Pod 均在运行，然后部署演示应用。

```shell
kubectl create -f {{< demo-app-url >}}
```

所有 Pod 进入 `Running` 状态可能需要几秒钟。

```shell
kubectl get pods -A
NAMESPACE            NAME                                         READY   STATUS    RESTARTS   AGE
default              deathstar-54bb8475cc-6c6lc                   1/1     Running   0          2m54s
default              deathstar-54bb8475cc-zmfkr                   1/1     Running   0          2m54s
default              tiefighter                                   1/1     Running   0          2m54s
default              xwing                                        1/1     Running   0          2m54s
kube-system          tetragon-sdwv6                               2/2     Running   0          27m
```

### 监控进程凭据的安装 {#monitor-process-credentials-installation}

使用 [process-creds-installed](https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/process-credentials/process-creds-installed.yaml) 追踪策略，在内核安装凭据时通过挂钩捕获事件。

应用 [process-creds-installed](https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/process-credentials/process-creds-installed.yaml) 追踪策略。

```shell
kubectl apply -f https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/process-credentials/process-creds-installed.yaml
```

接下来，使用 `tetra` CLI 开始监控事件。
```shell
kubectl exec -it -n kube-system ds/tetragon -c tetragon -- tetra getevents
```

在另一个终端中，以非 root 用户身份在 Pod 内执行带有 setuid 位的二进制文件（suid）。

```shell
/tmp/su -
```

`tetra` CLI 会生成以下 [ProcessKprobe]({{< ref "/docs/reference/grpc-api#processkprobe" >}}) 事件。

```json
{
 "process_kprobe": {
    "process": {
      "exec_id": "a2luZC1jb250cm9sLXBsYW5lOjE0MDczMDQyODk3MTc6MjIzODY=",
      "pid": 22386,
      "uid": 11,
      "cwd": "/",
      "binary": "/tmp/su",
      "arguments": "-",
      "flags": "execve rootcwd clone",
      "start_time": "2023-07-25T12:04:59.359333454Z",
      "auid": 4294967295,
      "pod": {
        "namespace": "default",
        "name": "xwing",
        "container": {
          "id": "containerd://2e58c8357465961fd96f758e87d0269dfb5f97c536847485de9d7ec62be34a64",
          "name": "spaceship",
          "image": {
            "id": "docker.io/tgraf/netperf@sha256:8e86f744bfea165fd4ce68caa05abc96500f40130b857773186401926af7e9e6",
            "name": "docker.io/tgraf/netperf:latest"
          },
          "start_time": "2023-07-25T11:44:48Z",
          "pid": 43
        },
        "pod_labels": {
          "app.kubernetes.io/name": "xwing",
          "class": "xwing",
          "org": "alliance"
        }
      },
      "docker": "2e58c8357465961fd96f758e87d0269",
      "parent_exec_id": "a2luZC1jb250cm9sLXBsYW5lOjEzOTU0MDY5OTA1ODc6MjIzNTI=",
      "refcnt": 1,
      "tid": 22386
    },
    "parent": {
      "exec_id": "a2luZC1jb250cm9sLXBsYW5lOjEzOTU0MDY5OTA1ODc6MjIzNTI=",
      "pid": 22352,
      "uid": 11,
      "cwd": "/",
      "binary": "/bin/sh",
      "flags": "execve rootcwd",
      "start_time": "2023-07-25T12:04:47.462035587Z",
      "auid": 4294967295,
      "pod": {
        "namespace": "default",
                "name": "xwing",
        "container": {
          "id": "containerd://2e58c8357465961fd96f758e87d0269dfb5f97c536847485de9d7ec62be34a64",
          "name": "spaceship",
          "image": {
            "id": "docker.io/tgraf/netperf@sha256:8e86f744bfea165fd4ce68caa05abc96500f40130b857773186401926af7e9e6",
            "name": "docker.io/tgraf/netperf:latest"
          },
          "start_time": "2023-07-25T11:44:48Z",
          "pid": 41
        },
        "pod_labels": {
          "app.kubernetes.io/name": "xwing",
          "class": "xwing",
          "org": "alliance"
        }
      },
      "docker": "2e58c8357465961fd96f758e87d0269",
      "parent_exec_id": "a2luZC1jb250cm9sLXBsYW5lOjEzOTU0MDQ3NzY5NzI6MjIzNTI=",
      "refcnt": 2,
      "tid": 22352
    },
    "function_name": "commit_creds",
    "args": [
      {
        "process_credentials_arg": {
          "uid": 0,
          "gid": 0,
          "euid": 0,
          "egid": 0,
          "suid": 0,
          "sgid": 0,
          "fsuid": 0,
          "fsgid": 0,
          "caps": {
            "permitted": [
              "CAP_CHOWN",
              "DAC_OVERRIDE",
              "CAP_FOWNER",
              "CAP_FSETID",
              "CAP_KILL",
              "CAP_SETGID",
              "CAP_SETUID",
              "CAP_SETPCAP",
              "CAP_NET_BIND_SERVICE",
              "CAP_NET_RAW",
              "CAP_SYS_CHROOT",
              "CAP_MKNOD",
              "CAP_AUDIT_WRITE",
              "CAP_SETFCAP"
            ],
            "effective": [
              "CAP_CHOWN",
              "DAC_OVERRIDE",
              "CAP_FOWNER",
              "CAP_FSETID",
              "CAP_KILL",
              "CAP_SETGID",
              "CAP_SETUID",
              "CAP_SETPCAP",
              "CAP_NET_BIND_SERVICE",
              "CAP_NET_RAW",
              "CAP_SYS_CHROOT",
              "CAP_MKNOD",
              "CAP_AUDIT_WRITE",
              "CAP_SETFCAP"
            ]
          },
          "user_ns": {
            "level": 0,
            "uid": 0,
            "gid": 0,
            "ns": {
              "inum": 4026531837,
              "is_host": true
            }
          }
        }
      }
    ],
    "action": "KPROBE_ACTION_POST"
  },
  "node_name": "kind-control-plane",
  "time": "2023-07-25T12:05:01.410834172Z"
}
```

[ProcessKprobe]({{< ref "/docs/reference/grpc-api#processkprobe" >}}) 事件除了包含 exec 事件提供的 Kubernetes 身份和进程元数据，还包含所观测调用的参数。以上示例中包含以下字段。

- `function_name` 是用于安装新凭据的内核函数 `commit_creds()`。
- `process_credentials_arg` 是将要为当前进程安装的新 [`process_credentials`]({{< ref "/docs/reference/grpc-api#processcredentials" >}})，包括 UID、GID、能力和目标用户命名空间。

示例中，UID 为 `11` 的用户执行了 suid 二进制文件，有效 UID 提升到 `0`，并且获得了相应能力。

运行以下命令停用 [process-creds-installed 追踪策略](https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/process-credentials/process-creds-installed.yaml)。

```shell
kubectl delete -f https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/process-credentials/process-creds-installed.yaml
```
