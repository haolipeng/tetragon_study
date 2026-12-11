---
title: "高级进程执行监控"
weight: 2
description: "使用追踪策略进行高级进程执行监控"
---

## 监控 ELF 或平坦二进制文件的执行 {#monitor-elf-or-flat-binaries-execution}

可以使用[追踪策略](/docs/concepts/tracing-policy)监控 [execve 系统调用](https://man7.org/linux/man-pages/man2/execve.2.html)的执行路径，获取更细粒度的进程执行信息。

如果需要在可执行与可链接格式（ELF）或平坦二进制文件真正运行前捕获执行事件，可以先使用 [process-exec-elf-begin](https://github.com/cilium/tetragon/blob/main/examples/tracingpolicy/process-exec/process-exec-elf-begin.yaml) 追踪策略。

{{< note >}}
[process-exec-elf-begin](https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/process-exec/process-exec-elf-begin.yaml) 追踪策略会报告最终执行的 ELF 或平坦二进制文件，例如 shebang 处理程序。它不会报告不同的二进制格式处理环节或执行的脚本。

可使用其他追踪策略监控这些信息。
{{</ note >}}

继续之前，请确认所有 Pod 均在运行，并部署演示应用以查看安全可观测性事件。

```bash
kubectl create -f {{< demo-app-url >}}
```

某些 Pod 可能需要几秒钟才能满足其全部依赖条件。

```shell
kubectl get pods -A
```
输出应类似如下内容。
```text
NAMESPACE            NAME                                         READY   STATUS    RESTARTS   AGE
default              deathstar-54bb8475cc-6c6lc                   1/1     Running   0          2m54s
default              deathstar-54bb8475cc-zmfkr                   1/1     Running   0          2m54s
default              tiefighter                                   1/1     Running   0          2m54s
default              xwing                                        1/1     Running   0          2m54s
kube-system          tetragon-sdwv6                               2/2     Running   0          27m
```

应用 [process-exec-elf-begin](https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/process-exec/process-exec-elf-begin.yaml) 追踪策略。

```bash
kubectl apply -f https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/process-exec/process-exec-elf-begin.yaml
```

使用 `tetra` CLI 开始监控事件。
```bash
kubectl exec -it -n kube-system ds/tetragon -c tetragon -- tetra getevents
```

在另一个终端中，使用 `kubectl exec` 进入 xwing Pod。

```bash
kubectl exec -it xwing -- /bin/bash
```

然后执行一些命令。

```bash
id
```

`tetra` CLI 会生成以下 [ProcessKprobe]({{< ref "/docs/reference/grpc-api#processkprobe" >}}) 事件。

```json
{
  "process_kprobe": {
    "process": {
      "exec_id": "a2luZC1jb250cm9sLXBsYW5lOjE2NjY0MDI4MTA4MzcxOjM2NDk5",
      "pid": 36499,
      "uid": 0,
      "cwd": "/",
      "binary": "/bin/bash",
      "flags": "execve",
      "start_time": "2023-08-02T11:58:53.618461573Z",
      "auid": 4294967295,
      "pod": {
        "namespace": "default",
        "name": "xwing",
        "container": {
          "id": "containerd://775beeb1a25a95e10dc149d6eb166bf45dd5e6039e8af3b64e8fb4d29669f349",
          "name": "spaceship",
          "image": {
            "id": "docker.io/tgraf/netperf@sha256:8e86f744bfea165fd4ce68caa05abc96500f40130b857773186401926af7e9e6",
            "name": "docker.io/tgraf/netperf:latest"
          },
          "start_time": "2023-08-02T07:24:54Z",
          "pid": 13
        },
        "pod_labels": {
          "app.kubernetes.io/name": "xwing",
          "class": "xwing",
          "org": "alliance"
        }
      },
      "docker": "775beeb1a25a95e10dc149d6eb166bf",
      "parent_exec_id": "a2luZC1jb250cm9sLXBsYW5lOjE2NjYyNzg3ODI1MTQ4OjM2NDkz",
      "refcnt": 1,
      "tid": 36499
    },
      "parent": {
      "exec_id": "a2luZC1jb250cm9sLXBsYW5lOjE2NjYyNzg3ODI1MTQ4OjM2NDkz",
      "pid": 36493,
      "uid": 0,
      "cwd": "/",
      "binary": "/bin/bash",
      "flags": "execve rootcwd clone",
      "start_time": "2023-08-02T11:58:52.378178852Z",
      "auid": 4294967295,
      "pod": {
        "namespace": "default",
        "name": "xwing",
        "container": {
          "id": "containerd://775beeb1a25a95e10dc149d6eb166bf45dd5e6039e8af3b64e8fb4d29669f349",
          "name": "spaceship",
          "image": {
            "id": "docker.io/tgraf/netperf@sha256:8e86f744bfea165fd4ce68caa05abc96500f40130b857773186401926af7e9e6",
            "name": "docker.io/tgraf/netperf:latest"
          },
          "start_time": "2023-08-02T07:24:54Z",
          "pid": 13
        },
        "pod_labels": {
          "app.kubernetes.io/name": "xwing",
          "class": "xwing",
          "org": "alliance"
        }
      },
      "docker": "775beeb1a25a95e10dc149d6eb166bf",
      "parent_exec_id": "a2luZC1jb250cm9sLXBsYW5lOjE2NjYyNzE2OTU0MjgzOjM2NDg0",
      "tid": 36493
    },
    "function_name": "security_bprm_creds_from_file",
    "args": [
      {
        "file_arg": {
          "path": "/bin/busybox"
        }
      }
    ],
    "action": "KPROBE_ACTION_POST"
  },
  "node_name": "kind-control-plane",
  "time": "2023-08-02T11:58:53.624096751Z"
}
```

[ProcessKprobe]({{< ref "/docs/reference/grpc-api#processkprobe" >}}) 事件除了包含 Kubernetes 身份和进程元数据，还包含正在执行的二进制文件的信息。以上示例中包含以下字段。

- `function_name` 表示内核挂钩所在的函数。通过此挂钩可以读取正在执行的二进制文件。
- `file_arg` 包含正在执行的文件路径 `path`。`xwing` Pod 中的容器运行 BusyBox，`/usr/bin/id -> /bin/busybox` 指向 BusyBox，因此实际执行的二进制文件是 `/bin/busybox`。


运行以下命令停用 [process-exec-elf-begin](https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/process-exec/process-exec-elf-begin.yaml) 追踪策略。

```bash
kubectl delete -f https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/process-exec/process-exec-elf-begin.yaml
```
