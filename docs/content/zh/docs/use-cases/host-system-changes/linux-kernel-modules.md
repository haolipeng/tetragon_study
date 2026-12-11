---
title: "监控 Linux 内核模块"
weight: 1
description: "监控 Linux 内核模块操作"
---

监控内核模块有助于识别加载模块的进程。这些进程可能在扩展操作系统功能、改变宿主机行为，或隐藏活动。通过监控可以回答以下问题：

> 哪个进程或容器正在改变内核？

> 哪个进程或容器正在集群中加载或卸载内核模块？

> 哪个进程或容器请求的功能触发了内核自动加载模块？

> 已加载的内核模块是否经过签名？

## 监控内核模块加载 {#monitor-loading-kernel-modules}

### Kubernetes 环境 {#kubernetes-environments}

部署 Tetragon 后，使用 [monitor-kernel-modules](https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/host-changes/monitor-kernel-modules.yaml) 追踪策略生成 [ProcessKprobe]({{< ref "/docs/reference/grpc-api#processkprobe" >}}) 事件，以追踪内核模块操作。

应用 [monitor-kernel-modules](https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/host-changes/monitor-kernel-modules.yaml) 追踪策略：
```shell
kubectl apply -f https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/host-changes/monitor-kernel-modules.yaml
```

使用 `tetra` CLI 开始监控事件：
```shell
kubectl exec -it -n kube-system ds/tetragon -c tetragon -- tetra getevents
```

使用 `insmod` 加载名为 `kernel_module_hello.ko` 的树外模块时，`tetra` CLI 会生成以下 [ProcessKprobe]({{< ref "/docs/reference/grpc-api#processkprobe" >}}) 事件：

<details><summary> 1. 从文件系统读取内核模块 </summary>
<p>

```json
{
  "process_kprobe": {
    "process": {
      "exec_id": "OjEzMTg4MTQwNDUwODkwOjgyMDIz",
      "pid": 82023,
      "uid": 0,
      "cwd": "/home/tixxdz/tetragon",
      "binary": "/usr/sbin/insmod",
      "arguments": "contrib/tester-progs/kernel_module_hello.ko",
      "flags": "execve clone",
      "start_time": "2023-08-30T11:01:22.846516679Z",
      "auid": 1000,
      "parent_exec_id": "OjEzMTg4MTM4MjY2ODQyOjgyMDIy",
      "refcnt": 1,
      "tid": 82023
    },
    "parent": {
      "exec_id": "OjEzMTg4MTM4MjY2ODQyOjgyMDIy",
      "pid": 82022,
      "uid": 1000,
      "cwd": "/home/tixxdz/tetragon",
      "binary": "/usr/bin/sudo",
      "arguments": "insmod contrib/tester-progs/kernel_module_hello.ko",
      "flags": "execve",
      "start_time": "2023-08-30T11:01:22.844332959Z",
      "auid": 1000,
      "parent_exec_id": "OjEzMTg1NTE3MTgzNDM0OjgyMDIx",
      "refcnt": 1,
      "tid": 0
    },
    "function_name": "security_kernel_read_file",
    "args": [
      {
        "file_arg": {
          "path": "/home/tixxdz/tetragon/contrib/tester-progs/kernel_module_hello.ko"
        }
      },
      {
        "int_arg": 2
      }
    ],
    "return": {
      "int_arg": 0
    },
    "action": "KPROBE_ACTION_POST"
  },
  "time": "2023-08-30T11:01:22.847554295Z"
}
```

除 exec 事件中所含的进程元数据外，[ProcessKprobe]({{< ref "/docs/reference/grpc-api#processkprobe" >}}) 事件还包含所观测调用的参数。本例包括：

- `security_kernel_read_file`：内核加载用户空间指定的文件时经过的安全挂钩。
- `file_arg`：内核模块在文件系统中的完整路径。

</p>
</details>

<details><summary> 2. 完成内核模块加载 </summary>
<p>

```json
{
  "process_kprobe": {
    "process": {
      "exec_id": "OjEzMTg4MTQwNDUwODkwOjgyMDIz",
      "pid": 82023,
      "uid": 0,
      "cwd": "/home/tixxdz/tetragon",
      "binary": "/usr/sbin/insmod",
      "arguments": "contrib/tester-progs/kernel_module_hello.ko",
      "flags": "execve clone",
      "start_time": "2023-08-30T11:01:22.846516679Z",
      "auid": 1000,
      "parent_exec_id": "OjEzMTg4MTM4MjY2ODQyOjgyMDIy",
      "refcnt": 1,
      "tid": 82023
    },
    "parent": {
      "exec_id": "OjEzMTg4MTM4MjY2ODQyOjgyMDIy",
      "pid": 82022,
      "uid": 1000,
      "cwd": "/home/tixxdz/tetragon",
      "binary": "/usr/bin/sudo",
      "arguments": "insmod contrib/tester-progs/kernel_module_hello.ko",
      "flags": "execve",
      "start_time": "2023-08-30T11:01:22.844332959Z",
      "auid": 1000,
      "parent_exec_id": "OjEzMTg1NTE3MTgzNDM0OjgyMDIx",
      "refcnt": 1,
      "tid": 0
    },
    "function_name": "do_init_module",
    "args": [
      {
        "module_arg": {
          "name": "kernel_module_hello",
          "tainted": [
            "TAINT_OUT_OF_TREE_MODULE",
            "TAINT_UNSIGNED_MODULE"
          ]
        }
      }
    ],
    "action": "KPROBE_ACTION_POST"
  },
  "time": "2023-08-30T11:01:22.847638990Z"
}
```

此 [ProcessKprobe]({{< ref "/docs/reference/grpc-api#processkprobe" >}}) 事件包含：

- `do_init_module`：最终加载模块的函数调用。
- [`module_arg`]({{< ref "/docs/reference/grpc-api#kernelmodule" >}})：内核模块信息，包含：
  - `name`：内核模块名称，类型为字符串。
  - [`tainted`]({{< ref "/docs/reference/grpc-api#taintedbitstype" >}})：模块将为内核设置的污染标志。本例表明正在加载树外、未签名的模块，可能损害系统完整性。

</p>
</details>

## 监控内核模块签名 {#monitor-kernel-modules-signature}

启用 [`CONFIG_MODULE_SIG`](https://docs.kernel.org/admin-guide/module-signing.html) 选项编译的内核会检查待加载模块的加密签名。这样可以确认：

* 如果待加载模块带有签名，内核拥有对应密钥，且签名验证通过。

* 系统或内核的完整性未受破坏。

{{< note >}}
模块签名有助于识别加载到内核的恶意模块，从而提高安全性。也可以在签名验证失败时拒绝加载模块。
{{< /note >}}

### Kubernetes 环境 {#kubernetes-environments-1}

部署 Tetragon 后，使用 [monitor-signed-kernel-modules](https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/host-changes/monitor-signed-kernel-modules.yaml) 追踪策略生成 [ProcessKprobe]({{< ref "/docs/reference/grpc-api#processkprobe" >}}) 事件，识别内核模块是否已签名。

应用 [monitor-signed-kernel-modules](https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/host-changes/monitor-signed-kernel-modules.yaml) 追踪策略：
```shell
kubectl apply -f https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/host-changes/monitor-signed-kernel-modules.yaml
```

首先将 [`test-pod`](https://raw.githubusercontent.com/cilium/tetragon/main/testdata/specs/testpod.yaml) 部署到 `demo-app` 命名空间。该 Pod 的安全上下文设为特权模式，因此可在其中挂载 `xfs` 文件系统进行演示，同时触发自动加载 `xfs` 内核模块。

{{< note >}}
本例已在 Ubuntu 宿主机上测试。
{{< /note >}}


```shell
kubectl create namespace demo-app
kubectl apply -n demo-app -f https://raw.githubusercontent.com/cilium/tetragon/main/testdata/specs/testpod.yaml
```

使用 `tetra` CLI 开始监控事件：
```shell
kubectl exec -it -n kube-system ds/tetragon -c tetragon -- tetra getevents
```

在另一终端中，通过 `kubectl exec` 进入 `test-pod`，运行以下命令创建 `xfs` 文件系统：
```shell
kubectl exec -it -n demo-app test-pod -- /bin/sh
apk update
dd if=/dev/zero of=loop.xfs bs=1 count=0 seek=32M
ls -lha loop.xfs
apk add xfsprogs
mkfs.xfs -q loop.xfs
mkdir /mnt/xfs.volume
mount -o loop -t xfs loop.xfs /mnt/xfs.volume/
losetup -a | grep xfs
```

此时，xfs 文件系统应挂载在 `/mnt/xfs.volume`。运行以下命令卸载文件系统并释放环回设备：
```shell
umount /mnt/xfs.volume/
```

`tetra` CLI 会生成以下事件：

<details><summary> 1. 自动加载内核模块 </summary>
<p>

首先，`mount` 命令触发内核自动加载 `xfs` 模块。

```json
{
  "process_kprobe": {
    "process": {
      "exec_id": "a2luZC1jb250cm9sLXBsYW5lOjQxMjc1NTA0OTk5NTcyOjEzMDg3Ng==",
      "pid": 130876,
      "uid": 0,
      "cwd": "/",
      "binary": "/bin/mount",
      "arguments": "-o loop -t xfs loop.xfs /mnt/xfs.volume/",
      "flags": "execve rootcwd clone",
      "start_time": "2023-09-09T23:27:42.732039059Z",
      "auid": 4294967295,
      "pod": {
        "namespace": "demo-app",
        "name": "test-pod",
        "container": {
          "id": "containerd://1e910d5cc8d8d68c894934170b162ef93aea5652867ed6bd7c620c7e3f9a10f1",
          "name": "test-pod",
          "image": {
            "id": "docker.io/cilium/starwars@sha256:f92c8cd25372bac56f55111469fe9862bf682385a4227645f5af155eee7f58d9",
            "name": "docker.io/cilium/starwars:latest"
          },
          "start_time": "2023-09-09T22:46:09Z",
          "pid": 45672
        },
        "workload": "test-pod"
      },
      "docker": "1e910d5cc8d8d68c894934170b162ef",
      "parent_exec_id": "a2luZC1jb250cm9sLXBsYW5lOjQxMjYyOTc1MjI1MDkzOjEzMDgwOQ==",
      "refcnt": 1,
      "tid": 130876
    },
    "parent": {
      "exec_id": "a2luZC1jb250cm9sLXBsYW5lOjQxMjYyOTc1MjI1MDkzOjEzMDgwOQ==",
      "pid": 130809,
      "uid": 0,
      "cwd": "/",
      "binary": "/bin/sh",
      "flags": "execve rootcwd clone",
      "start_time": "2023-09-09T23:27:30.202263472Z",
      "auid": 4294967295,
      "pod": {
        "namespace": "demo-app",
        "name": "test-pod",
        "container": {
          "id": "containerd://1e910d5cc8d8d68c894934170b162ef93aea5652867ed6bd7c620c7e3f9a10f1",
          "name": "test-pod",
          "image": {
            "id": "docker.io/cilium/starwars@sha256:f92c8cd25372bac56f55111469fe9862bf682385a4227645f5af155eee7f58d9",
            "name": "docker.io/cilium/starwars:latest"
          },
          "start_time": "2023-09-09T22:46:09Z",
          "pid": 45612
        },
        "workload": "test-pod"
      },
      "docker": "1e910d5cc8d8d68c894934170b162ef",
      "parent_exec_id": "a2luZC1jb250cm9sLXBsYW5lOjQxMjYyOTEwMjM3OTQ2OjEzMDgwMA==",
      "tid": 130809
    },
    "function_name": "security_kernel_module_request",
    "args": [
      {
        "string_arg": "fs-xfs"
      }
    ],
    "return": {
      "int_arg": 0
    },
    "action": "KPROBE_ACTION_POST"
  },
  "node_name": "kind-control-plane",
  "time": "2023-09-09T23:27:42.751151233Z"
}
```

除 exec 事件中所含的进程元数据外，[ProcessKprobe]({{< ref "/docs/reference/grpc-api#processkprobe" >}}) 事件还包含所观测调用的参数。本例包括：

- `security_kernel_module_request`：内核按需加载模块时经过的安全挂钩。
- `string_arg`：内核模块的名称。为保护安全，内核自动加载模块时会在名称前加上发起加载请求的子系统名称。本例由文件系统子系统发起请求，因此名称为 `fs-xfs`。

</p>
</details>

<details><summary> 2. 内核调用 modprobe 加载内核模块 </summary>
<p>

随后，内核调用用户空间的 `modprobe` 加载内核模块。

```json
{
  "process_exec": {
    "process": {
      "exec_id": "a2luZC1jb250cm9sLXBsYW5lOjQxMjc1NTI0MjYzMjIxOjEzMDg3Nw==",
      "pid": 130877,
      "uid": 0,
      "cwd": "/",
      "binary": "/sbin/modprobe",
      "arguments": "-q -- fs-xfs",
      "flags": "execve rootcwd clone",
      "start_time": "2023-09-09T23:27:42.751301124Z",
      "auid": 4294967295,
      "parent_exec_id": "a2luZC1jb250cm9sLXBsYW5lOjE6MA==",
      "tid": 130877
    },
    "parent": {
      "exec_id": "a2luZC1jb250cm9sLXBsYW5lOjE6MA==",
      "pid": 0,
      "uid": 0,
      "binary": "<kernel>",
      "flags": "procFS",
      "start_time": "2023-09-09T11:59:47.227037763Z",
      "auid": 0,
      "parent_exec_id": "a2luZC1jb250cm9sLXBsYW5lOjE6MA==",
      "tid": 0
    }
  },
  "node_name": "kind-control-plane",
  "time": "2023-09-09T23:27:42.751300984Z"
}
```

[ProcessExec]({{< ref "/docs/reference/grpc-api#processexec" >}}) 事件记录了 `modprobe` 尝试加载 `xfs` 模块。

{{< note >}}
本例中，`modprobe` 在容器命名空间之外，启动于 Linux 宿主机的初始命名空间。按需加载模块时，内核代表容器启动用户空间进程 `modprobe`，从宿主机文件系统查找并加载相应模块。进程由内核启动，所以继承了宿主机的 Linux 命名空间，包括文件系统所在的挂载命名空间。
{{< /note >}}

</p>
</details>

<details><summary> 3. 从文件系统读取内核模块 </summary>
<p>

`modprobe` 会从宿主机文件系统读取指定的 `xfs` 内核模块。

```json
{
  "process_kprobe": {
    "process": {
      "exec_id": "a2luZC1jb250cm9sLXBsYW5lOjQxMjc1NTI0MjYzMjIxOjEzMDg3Nw==",
      "pid": 130877,
      "uid": 0,
      "cwd": "/",
      "binary": "/sbin/modprobe",
      "arguments": "-q -- fs-xfs",
      "flags": "execve rootcwd clone",
      "start_time": "2023-09-09T23:27:42.751301124Z",
      "auid": 4294967295,
      "parent_exec_id": "a2luZC1jb250cm9sLXBsYW5lOjE6MA==",
      "refcnt": 1,
      "tid": 130877
    },
    "parent": {
      "exec_id": "a2luZC1jb250cm9sLXBsYW5lOjE6MA==",
      "pid": 0,
      "uid": 0,
      "binary": "<kernel>",
      "flags": "procFS",
      "start_time": "2023-09-09T11:59:47.227037763Z",
      "auid": 0,
      "parent_exec_id": "a2luZC1jb250cm9sLXBsYW5lOjE6MA==",
      "tid": 0
    },
    "function_name": "security_kernel_read_file",
    "args": [
      {
        "file_arg": {
          "path": "/usr/lib/modules/6.2.0-32-generic/kernel/fs/xfs/xfs.ko"
        }
      },
      {
        "int_arg": 2
      }
    ],
    "return": {
      "int_arg": 0
    },
    "action": "KPROBE_ACTION_POST"
  },
  "node_name": "kind-control-plane",
  "time": "2023-09-09T23:27:42.752425825Z"
}
```

此 [ProcessKprobe]({{< ref "/docs/reference/grpc-api#processkprobe" >}}) 事件包含：

- `security_kernel_read_file`：内核加载用户空间指定的文件时经过的安全挂钩。
- `file_arg`：内核模块在文件系统中的完整路径。

</p>
</details>

<details><summary> 4. 解析内核模块的签名和各段 </summary>
<p>

最后一条事件发生在内核解析模块各段时。所有检查通过后，模块即会加载。

```json
{
  "process_kprobe": {
    "process": {
      "exec_id": "a2luZC1jb250cm9sLXBsYW5lOjQxMjc1NTI0MjYzMjIxOjEzMDg3Nw==",
      "pid": 130877,
      "uid": 0,
      "cwd": "/",
      "binary": "/sbin/modprobe",
      "arguments": "-q -- fs-xfs",
      "flags": "execve rootcwd clone",
      "start_time": "2023-09-09T23:27:42.751301124Z",
      "auid": 4294967295,
      "parent_exec_id": "a2luZC1jb250cm9sLXBsYW5lOjE6MA==",
      "refcnt": 1,
      "tid": 130877
    },
    "parent": {
      "exec_id": "a2luZC1jb250cm9sLXBsYW5lOjE6MA==",
      "pid": 0,
      "uid": 0,
      "binary": "<kernel>",
      "flags": "procFS",
      "start_time": "2023-09-09T11:59:47.227037763Z",
      "auid": 0,
      "parent_exec_id": "a2luZC1jb250cm9sLXBsYW5lOjE6MA==",
      "tid": 0
    },
    "function_name": "find_module_sections",
    "args": [
      {
        "module_arg": {
          "name": "xfs",
          "signature_ok": true
        }
      }
    ],
    "action": "KPROBE_ACTION_POST"
  },
  "node_name": "kind-control-plane",
  "time": "2023-09-09T23:27:42.760880332Z"
}
```

此 [ProcessKprobe]({{< ref "/docs/reference/grpc-api#processkprobe" >}}) 事件包含模块参数。

- `find_module_sections`：内核解析模块各段时的函数调用。
- [`module_arg`]({{< ref "/docs/reference/grpc-api#kernelmodule" >}})：内核模块信息，包含：
  - `name`：内核模块名称，类型为字符串。
  - `signature_ok`：布尔值。`true` 表示内核已验证模块签名。`false` 或字段缺失表示未验证签名或可能验证失败，此时无法确认系统完整性。该字段依赖内核编译时启用 [`CONFIG_MODULE_SIG`](https://docs.kernel.org/admin-guide/module-signing.html)。

</p>
</details>


## 监控内核模块卸载 {#monitor-unloading-of-kernel-modules}

使用同一 [monitor-kernel-modules](https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/host-changes/monitor-kernel-modules.yaml) 追踪策略，可监控内核模块卸载。

此操作会生成以下 [ProcessKprobe]({{< ref "/docs/reference/grpc-api#processkprobe" >}}) 事件：

<details><summary> 内核模块卸载事件 </summary>
<p>

```json
{
  "process_kprobe": {
    "process": {
      "exec_id": "OjMzNzQ4NzY1MDAyNDk5OjI0OTE3NQ==",
      "pid": 249175,
      "uid": 0,
      "cwd": "/home/tixxdz/tetragon",
      "binary": "/usr/sbin/rmmod",
      "arguments": "kernel_module_hello",
      "flags": "execve clone",
      "start_time": "2023-08-30T16:44:03.471068355Z",
      "auid": 1000,
      "parent_exec_id": "OjMzNzQ4NzY0MjQ4MTY5OjI0OTE3NA==",
      "refcnt": 1,
      "tid": 249175
    },
    "parent": {
      "exec_id": "OjMzNzQ4NzY0MjQ4MTY5OjI0OTE3NA==",
      "pid": 249174,
      "uid": 1000,
      "cwd": "/home/tixxdz/tetragon",
      "binary": "/usr/bin/sudo",
      "arguments": "rmmod kernel_module_hello",
      "flags": "execve",
      "start_time": "2023-08-30T16:44:03.470314558Z",
      "auid": 1000,
      "parent_exec_id": "OjMzNzQ2MjA5OTUxODI4OjI0OTE3Mw==",
      "refcnt": 1,
      "tid": 0
    },
    "function_name": "free_module",
    "args": [
      {
        "module_arg": {
          "name": "kernel_module_hello",
          "tainted": [
            "TAINT_OUT_OF_TREE_MODULE",
            "TAINT_UNSIGNED_MODULE"
          ]
        }
      }
    ],
    "action": "KPROBE_ACTION_POST"
  },
  "time": "2023-08-30T16:44:03.471984676Z"
}
```

</p>
</details>

{{< note >}}
某些内核模块型 rootkit 会从内核的内部模块列表中移除自己的条目，同时继续在后台运行。监控模块加载操作有助于发现这种情况。
{{< /note >}}

如需禁用 [monitor-kernel-modules](https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/host-changes/monitor-kernel-modules.yaml) 策略，运行：

```shell
kubectl delete -f https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/host-changes/monitor-kernel-modules.yaml
```
