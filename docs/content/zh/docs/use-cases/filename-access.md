---
title: "文件路径访问"
weight: 2
description: "使用 kprobe 挂钩监控文件路径访问"
---

本页介绍如何创建追踪策略来监控文件路径访问。有关追踪策略的基本概念，请参阅[追踪策略挂钩]({{< ref "/docs/concepts/tracing-policy/hooks" >}})。

这项追踪策略涉及两个方面：使用哪些挂钩来监控特定类型的访问，以及如何在内核层只保留关注的事件。

## 挂钩 {#hooks}

应用程序可以通过多种方式访问和修改文件。此追踪策略关注其中三类。

第一类是常见的文件读写。应用可以使用 `read` 和 `write`、`copy_file_range` 和 `sendfile` 等优化过的系统调用，或通过 `aio` 和 `io_uring` 提供的异步 I/O 接口完成读写。这些调用都会经过 `security_file_permission`，因此只需在该处设置挂钩。

应用也可以将文件直接映射到虚拟地址空间来访问。此时难以捕获实际访问，策略改为使用 `security_mmap_file` 挂钩，监控文件映射到应用虚拟内存的时刻。

最后一类是通过 `truncate` 等系统调用改变文件大小，间接修改文件内容。可以在 `security_path_truncate` 上设置挂钩以捕获此类访问。从 Linux 6.2 起，该挂钩经[重构](https://github.com/torvalds/linux/commit/3350607dc5637be2563f484dcfe2fed456f3d4ff)后换成了 `security_file_truncate`。详情见下文[内核兼容性](#kernel-compatibility)。

## 过滤 {#filtering}

上述挂钩可监控系统中所有此类访问，但会产生大量事件，而实际往往只关注其中一部分。在事件生成后再过滤会增加额外开销。Tetragon 可通过 BPF 直接在内核中过滤这些事件。

以下片段展示了如何把 `security_file_permission` 的事件范围限定为 `/etc/passwd`。为此，需要指定挂钩函数的参数及其类型。

```yaml
  - call: "security_file_permission"
    syscall: false
    args:
    - index: 0
      type: "file" # (struct file *) used for getting the path
    - index: 1
      type: "int" # 0x04 is MAY_READ, 0x02 is MAY_WRITE
    selectors:
    - matchArgs:      
      - index: 0
        operator: "Equal"
        values:
        - "/etc/passwd" # filter by filename (/etc/passwd)
      - index: 1
        operator: "Equal"
        values:
        - "2" # filter by type of access (MAY_WRITE)
```

上例使用 `Equal` 运算符。也可以用 `Prefix` 按文件名的前缀过滤事件。

## 示例 {#examples}

本例监控 Kubernetes 工作负载中的进程是否对 `/etc/` 目录进行了读写。可按需扩展策略，加入其他目录或特定文件。

首先应用以下策略。该策略使用上文提到的三个挂钩，并配置了相应的过滤条件：

```bash
kubectl apply -f https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/filename_monitoring.yaml
```

接下来部署 `file-access` Pod，开启交互式 Bash 会话：

```bash
kubectl run --rm -it file-access -n default --image=busybox --restart=Never
```

在另一个终端开始监控来自 `file-access` Pod 的事件：

```bash
kubectl exec -it -n kube-system ds/tetragon -c tetragon -- tetra getevents -o compact --namespace default --pod file-access
```

在演示 Pod 的交互式 Bash 会话中编辑 `/etc/passwd`：

```bash
vi /etc/passwd
```

第二个终端应显示类似以下的输出：

```bash
🚀 process default/file-access /bin/sh
🚀 process default/file-access /bin/vi /etc/passwd
📚 read    default/file-access /bin/vi /etc/passwd
📚 read    default/file-access /bin/vi /etc/passwd
📚 read    default/file-access /bin/vi /etc/passwd
📝 write   default/file-access /bin/vi /etc/passwd
📝 truncate default/file-access /bin/vi /etc/passwd
💥 exit    default/file-access /bin/vi /etc/passwd 0
```

由于策略在内核中通过 BPF 过滤，只有 `/etc/` 下的文件才会生成读写事件。默认的自定义资源定义还会过滤与 Pod 初始化进程有关的事件，减少 Pod 启动时产生的噪声。

与上一个示例一样，JSON 事件可以提供更多信息。以下是观测到写入操作时产生的 `process_kprobe` 示例：

```json
{
  "process_kprobe": {
    "process": {
      "exec_id": "dGV0cmFnb24tZGV2LWNvbnRyb2wtcGxhbmU6MTY4MTc3MDUwMTI1NDI6NjQ3NDY=",
      "pid": 64746,
      "uid": 0,
      "cwd": "/",
      "binary": "/bin/vi",
      "arguments": "/etc/passwd",
      "flags": "execve rootcwd clone",
      "start_time": "2024-04-14T02:18:02.240856427Z",
      "auid": 4294967295,
      "pod": {
        "namespace": "default",
        "name": "file-access",
        "container": {
          "id": "containerd://6b742e38ee3a212239e6d48b2954435a407af44b9a354bdf540db22f460ab40e",
          "name": "file-access",
          "image": {
            "id": "docker.io/library/busybox@sha256:c3839dd800b9eb7603340509769c43e146a74c63dca3045a8e7dc8ee07e53966",
            "name": "docker.io/library/busybox:latest"
          },
          "start_time": "2024-04-14T02:17:46Z",
          "pid": 12
        },
        "pod_labels": {
          "run": "file-access"
        },
        "workload": "file-access",
        "workload_kind": "Pod"
      },
      "docker": "6b742e38ee3a212239e6d48b2954435",
      "parent_exec_id": "dGV0cmFnb24tZGV2LWNvbnRyb2wtcGxhbmU6MTY4MDE3MDQ3OTQyOTg6NjQ2MTU=",
      "refcnt": 1,
      "tid": 64746
    },
    "parent": {
      "exec_id": "dGV0cmFnb24tZGV2LWNvbnRyb2wtcGxhbmU6MTY4MDE3MDQ3OTQyOTg6NjQ2MTU=",
      "pid": 64615,
      "uid": 0,
      "cwd": "/",
      "binary": "/bin/sh",
      "flags": "execve rootcwd clone",
      "start_time": "2024-04-14T02:17:46.240638141Z",
      "auid": 4294967295,
      "pod": {
        "namespace": "default",
        "name": "file-access",
        "container": {
          "id": "containerd://6b742e38ee3a212239e6d48b2954435a407af44b9a354bdf540db22f460ab40e",
          "name": "file-access",
          "image": {
            "id": "docker.io/library/busybox@sha256:c3839dd800b9eb7603340509769c43e146a74c63dca3045a8e7dc8ee07e53966",
            "name": "docker.io/library/busybox:latest"
          },
          "start_time": "2024-04-14T02:17:46Z",
          "pid": 1
        },
        "pod_labels": {
          "run": "file-access"
        },
        "workload": "file-access",
        "workload_kind": "Pod"
      },
      "docker": "6b742e38ee3a212239e6d48b2954435",
      "parent_exec_id": "dGV0cmFnb24tZGV2LWNvbnRyb2wtcGxhbmU6MTY3OTgyOTA2MDc3NTc6NjQ1NjQ=",
      "tid": 64615
    },
    "function_name": "security_file_permission",
    "args": [
      {
        "file_arg": {
          "path": "/etc/passwd",
          "permission": "-rw-r--r--"
        }
      },
      {
        "int_arg": 2
      }
    ],
    "return": {
      "int_arg": 0
    },
    "action": "KPROBE_ACTION_POST",
    "policy_name": "file-monitoring",
    "return_action": "KPROBE_ACTION_POST"
  },
  "node_name": "tetragon-dev-control-plane",
  "time": "2024-04-14T02:18:14.376304204Z"
}
```

除 exec 事件中所含的 Kubernetes 身份和进程元数据外，`process_kprobe` 事件还包含所观测系统调用的参数。本例包括：

- `file_arg.path`：观测到的文件路径
- `int_arg`：操作类型（2 表示写入，4 表示读取）
- `return.int_arg`：允许操作时为 0

如需禁用 `TracingPolicy`，运行：

```bash
kubectl delete -f https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/filename_monitoring.yaml
```

要从交互式 Bash 会话退出，从而删除 `file-access` Pod，请输入：

```bash
exit
```

示例目录中还提供了一个[类似的策略](https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/filename_monitoring_filtered.yaml)。

## 内核兼容性 {#kernel-compatibility}

用来监控截断操作的 `security_path_truncate` 挂钩在 [Linux 6.2 中重构](https://github.com/torvalds/linux/commit/3350607dc5637be2563f484dcfe2fed456f3d4ff)，由 `security_file_truncate` 取代。在 6.2 及以上内核中，`security_path_truncate` 不再是可追踪的 kprobe 入口。它可能已被内联，或其可见性已改变。追踪策略引用运行中的内核不存在的挂钩时，整个策略都会加载失败，其他挂钩也不会生成读写等事件。

如果直接在较新的内核上使用示例策略 [`filename_monitoring.yaml`](https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/filename_monitoring.yaml)，它很可能因只包含旧挂钩而加载失败。下载示例策略后，可以将 `security_path_truncate` 替换为 `security_file_truncate`。如果需要兼容更多内核版本，可同时添加两个挂钩并使用 `ignore.callNotFound`：

```yaml
  # For kernels < 6.2
  - call: "security_path_truncate"
    # ...
    ignore:
      callNotFound: true
  # For kernels >= 6.2
  - call: "security_file_truncate"
    syscall: false
    return: true
    args:
    - index: 0
      type: "file" # (struct file *) used for getting the path
    # ...
    ignore:
      callNotFound: true
```

设置 `callNotFound: true` 后，Tetragon 会静默跳过当前内核中不存在的挂钩，其他策略配置仍可正常加载。

运行以下命令，检查内核上可用的挂钩：

```bash
# Inside the Tetragon pod (or on the host):
cat /sys/kernel/tracing/available_filter_functions | grep security_path_truncate
cat /sys/kernel/tracing/available_filter_functions | grep security_file_truncate
```

`security_file_truncate` 接收 `struct file *` 参数（类型为 `"file"`），`security_path_truncate` 接收的是 `struct path *`（类型为 `"path"`）。

##  限制 {#limitations}

策略按应用访问文件时使用的路径匹配。如果应用通过硬链接或另一个绑定挂载访问同一文件，策略不会生成事件。
