---
title: "命名空间访问监控"
weight: 4
description: "监控命名空间变化并检测容器逃逸"
---

Tetragon 可以监控 Linux 命名空间操作，检测进程何时切换命名空间。进程试图使用 `nsenter` 等工具访问宿主机命名空间时，相关事件可作为检测容器逃逸的线索。

## 使用场景：通过命名空间变化检测容器逃逸 {#use-case-detecting-container-escapes-via-namespace-changes}

容器逃逸可能涉及切换到宿主机的命名空间。即使容器的权限受限，监控 `setns` 系统调用仍有助于发现试图突破容器隔离的行为。

此策略可回答以下问题：

> 哪些进程试图切换其所在的 Linux 命名空间？

> 集群中是否出现了容器逃逸尝试？

### 部署演示应用 {#deploying-the-demo-application}

开始前，部署演示应用：

```bash
kubectl create -f {{< demo-app-url >}}
```

确认 Pod 正在运行：

```bash
kubectl get pods -A
```

输出应类似如下：

```text
NAMESPACE            NAME                                         READY   STATUS    RESTARTS   AGE
default              deathstar-54bb8475cc-6c6lc                   1/1     Running   0          2m54s
default              deathstar-54bb8475cc-zmfkr                   1/1     Running   0          2m54s
default              tiefighter                                   1/1     Running   0          2m54s
default              xwing                                        1/1     Running   0          2m54s
kube-system          tetragon-sdwv6                               2/2     Running   0          27m
```

### 创建 TracingPolicy {#creating-the-tracingpolicy}

为了监控通过 `setns` 系统调用进行的命名空间访问，此 TracingPolicy 在 `sys_setns` 上设置挂钩。该符号会自动解析到当前架构所用的符号：x86_64 使用 `__x64_sys_setns`，arm64 使用 `__arm64_sys_setns`。进程尝试切换命名空间时会执行此系统调用。

创建名为 `namespace-access.yaml` 的文件：

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "namespace-access"
spec:
  kprobes:
  - call: "sys_setns"
    syscall: true
    args:
    - index: 0
      type: "int"
    - index: 1
      type: "int"
```

{{< note >}}
第一个参数（索引 0）是指向命名空间的文件描述符，第二个参数（索引 1）是指定命名空间类型的标志。详见 [setns(2) 手册页](https://man7.org/linux/man-pages/man2/setns.2.html)。
{{< /note >}}

应用 TracingPolicy：

```bash
kubectl apply -f namespace-access.yaml
```

### 监控命名空间访问 {#monitoring-namespace-access}

使用 `tetra` CLI 开始监控事件：

```bash
kubectl exec -it -n kube-system ds/tetragon -c tetragon -- tetra getevents
```

可用下方的事件样例了解 Tetragon 如何记录命名空间切换尝试。

{{< note >}}
按安全要求配置的容器会拒绝未经授权的命名空间访问。即使尝试失败，Tetragon 也能捕获相应事件。
{{< /note >}}

`tetra` CLI 输出的 [ProcessKprobe]({{< ref "/docs/reference/grpc-api#processkprobe" >}}) 事件类似如下：

```json
{
  "process_kprobe": {
    "process": {
      "exec_id": "dGV0cmFnb24tZGV2LWNvbnRyb2wtcGxhbmU6MTE2OTc3OTA1NDM0MjAxOjYzMDY2",
      "pid": 63066,
      "uid": 0,
      "cwd": "/",
      "binary": "/usr/bin/nsenter",
      "arguments": "-t 1 -m -u -n -i -p",
      "flags": "execve rootcwd clone",
      "start_time": "2026-01-30T18:15:19.985627895Z",
      "auid": 4294967295,
      "pod": {
        "namespace": "default",
        "name": "xwing",
        "container": {
          "id": "containerd://057dc8d712abf96c628c82ea111d53a205a256b0dc39bb31284426aaf378acbc",
          "name": "spaceship",
          "image": {
            "id": "quay.io/cilium/json-mock@sha256:5aad04835eda9025fe4561ad31be77fd55309af8158ca8663a72f6abb78c2603",
            "name": "quay.io/cilium/json-mock:latest"
          },
          "start_time": "2026-01-28T08:51:07Z",
          "pid": 37
        },
        "pod_labels": {
          "app.kubernetes.io/name": "xwing",
          "class": "xwing",
          "org": "alliance"
        },
        "workload": "xwing",
        "workload_kind": "Pod"
      },
      "docker": "057dc8d712abf96c628c82ea111d53a",
      "parent_exec_id": "dGV0cmFnb24tZGV2LWNvbnRyb2wtcGxhbmU6MTE2OTc3NzI5OTA3MzUxOjYzMDUy",
      "refcnt": 1,
      "tid": 63066
    },
    "parent": {
      "exec_id": "dGV0cmFnb24tZGV2LWNvbnRyb2wtcGxhbmU6MTE2OTc3NzI5OTA3MzUxOjYzMDUy",
      "pid": 63052,
      "uid": 0,
      "cwd": "/",
      "binary": "/bin/bash",
      "flags": "execve rootcwd clone",
      "start_time": "2026-01-30T18:15:19.810100966Z",
      "auid": 4294967295,
      "pod": {
        "namespace": "default",
        "name": "xwing",
        "container": {
          "id": "containerd://057dc8d712abf96c628c82ea111d53a205a256b0dc39bb31284426aaf378acbc",
          "name": "spaceship",
          "image": {
            "id": "quay.io/cilium/json-mock@sha256:5aad04835eda9025fe4561ad31be77fd55309af8158ca8663a72f6abb78c2603",
            "name": "quay.io/cilium/json-mock:latest"
          },
          "start_time": "2026-01-28T08:51:07Z",
          "pid": 31
        },
        "pod_labels": {
          "app.kubernetes.io/name": "xwing",
          "class": "xwing",
          "org": "alliance"
        },
        "workload": "xwing",
        "workload_kind": "Pod"
      },
      "docker": "057dc8d712abf96c628c82ea111d53a",
      "parent_exec_id": "dGV0cmFnb24tZGV2LWNvbnRyb2wtcGxhbmU6ODgzNjQ2NzQwMjg6NzIxMQ==",
      "tid": 63052
    },
    "function_name": "__x64_sys_setns",
    "args": [
      {
        "int_arg": 3
      },
      {
        "int_arg": 134217728
      }
    ],
    "action": "KPROBE_ACTION_POST",
    "policy_name": "namespace-access",
    "return_action": "KPROBE_ACTION_POST"
  },
  "node_name": "tetragon-dev-control-plane",
  "time": "2026-01-30T18:15:20.001042828Z"
}
```

{{< note >}}
第二个参数（`int_arg: 134217728`）对应 `CLONE_NEWIPC`（`0x08000000`），表示进程试图进入 IPC 命名空间。其他常见值包括挂载命名空间的 `CLONE_NEWNS`（`0x20000`）、PID 命名空间的 `CLONE_NEWPID`（`0x20000000`），以及网络命名空间的 `CLONE_NEWNET`（`0x40000000`）。
{{< /note >}}

### 通过策略阻止切换命名空间 {#enforcement-blocking-namespace-changes}

要主动阻止命名空间逃逸尝试，可以为策略添加 `Sigkill` 动作。以下策略会终止符合条件、试图在容器中调用 `setns` 的进程：

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "deny-namespace-access"
spec:
  kprobes:
  - call: "sys_setns"
    syscall: true
    args:
    - index: 0
      type: "int"
    - index: 1
      type: "int"
    selectors:
    - matchPIDs:
      - operator: NotIn
        followForks: true
        isNamespacePID: true
        values:
        - 0
        - 1
      matchActions:
      - action: Sigkill
```

`matchPIDs` 选择器将策略作用范围限定在容器进程：
- `isNamespacePID: true`：使用 PID 命名空间内的进程 ID。
- `operator: NotIn` 搭配值 `0, 1`：排除初始化进程（PID 1）和无效 PID，只针对容器中的非初始化进程。
- `followForks: true`：将规则同样应用于派生的子进程。

{{< caution >}}
在生产环境中使用干预动作前，请参阅[策略执行]({{< ref "/docs/concepts/enforcement" >}})。
{{< /caution >}}

### 清理 {#cleanup}

如需移除 TracingPolicy：

```bash
kubectl delete -f namespace-access.yaml
```
