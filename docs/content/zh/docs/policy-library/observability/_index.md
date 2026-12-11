---
title: "Tetragon 可观测性策略"
weight: 3
description: >
  实现 Tetragon 可观测性功能的策略库。
---


## 索引 {#index}

### 安全敏感事件 {#security-sensitive-events}

- [在 /tmp 中执行二进制文件]({{< ref "#tmp-execs" >}})
- [监控 sudo]({{< ref "#sudo" >}})
- [通过执行 SUID 二进制文件提升权限]({{< ref "#privileges-suid" >}})
- [通过执行带文件能力的二进制文件提升权限]({{< ref "#privileges-fscaps" >}})
- [通过 setuid 系列系统调用提升权限]({{< ref "#privileges-setuid" >}})
- [通过非特权用户命名空间提升权限]({{< ref "#privileges-userns" >}})
- [通过 capset 系统调用更改权限]({{< ref "#privileges-capset" >}})
- [无文件执行]({{< ref "#exec-fileless" >}})
- [执行已删除的二进制文件]({{< ref "#exec-unlinked" >}})

### 系统活动 {#system-activity}

- [eBPF 子系统活动]({{< ref "#ebpf" >}})
- [内核模块审计记录]({{< ref "#kernel-module" >}})
- [共享库加载]({{< ref "#library" >}})

### 网络 {#networking}

- [SSH 守护进程的网络活动]({{< ref "#ssh-network" >}})
- [出站连接]({{< ref "#egress-connections" >}})

# 可观测性策略 {#observability-policies}

## 在 /tmp 中执行二进制文件 {#tmp-execs}

### 说明 {#description}

监控在 `/tmp` 目录中执行二进制文件的事件。

### 用例 {#use-case}

禁止执行 `/tmp` 中的可执行文件是一项常见的安全最佳实践，因为一些现成的漏洞利用程序会先向该目录写入恶意二进制文件，再执行这些文件。常见的防护方法是使用 `noexec` 选项挂载 `/tmp` 文件系统。此可观测性策略用于监控违反该限制的情况。

### 策略 {#policy}

使用默认的进程执行可观测性功能即可，无需加载额外策略。

### jq 过滤器示例 {#example-jq-filter}

```shell
jq 'select(.process_exec != null) | select(.process_exec.process.binary | contains("/tmp/")) | "\(.time) \(.process_exec.process.pod.namespace) \(.process_exec.process.pod.name) \(.process_exec.process.binary) \(.process_exec.process.arguments)"'
```

### 输出示例 {#example-output}

```shell
"2023-10-31T18:44:22.777962637Z default/xwing /tmp/nc ebpf.io 1234"
```

## 监控 sudo 调用 {#sudo}

### 说明 {#description-1}

监控 sudo 调用。

### 用例 {#use-case-1}

sudo 用于以特定权限运行可执行文件。记录 sudo 调用的审计日志是一项常见的最佳实践。

### 策略 {#policy-1}

使用默认的进程执行可观测性功能即可，无需加载额外策略。

### jq 过滤器示例 {#example-jq-filter-1}

```shell
jq 'select(.process_exec != null) | select(.process_exec.process.binary | contains("sudo")) | "\(.time) \(.process_exec.process.pod.namespace) \(.process_exec.process.binary) \(.process_exec.process.arguments)"'
```

### 输出示例 {#example-output-1}

```shell
"2023-10-31T19:03:35.273111185Z null /usr/bin/sudo -i"
```

## 通过执行 SUID 二进制文件提升权限 {#privileges-suid}

### 说明 {#description-2}

监控设置了 SUID（Set User ID）位的二进制文件的执行情况。

### 用例 {#use-case-2}

SUID（设置用户 ID）和 SGID（设置组 ID）是文件权限标志。当二进制文件设置了相应的标志时，它会以文件所有者或所属组的权限运行。常见用途是以较高权限运行程序完成特定任务。

监控 `setuid` 和 `setgid` 二进制文件的执行是一项常见的最佳实践。攻击者可能滥用已有的此类文件，也可能在利用漏洞期间留下此类文件，供后续执行。

### 前提条件 {#requirement}

Tetragon 必须启用进程凭据可见性。请参阅[启用进程凭据]({{< ref "docs/installation/configuration#enable-process-credentials" >}})。

### 策略 {#policy-2}

使用默认的进程执行可观测性功能即可，无需加载额外策略。

### jq 过滤器示例 {#example-jq-filter-2}

```shell
jq 'select(.process_exec != null) | select(.process_exec.process.binary_properties != null) | select(.process_exec.process.binary_properties.setuid != null or .process_exec.process.binary_properties.setgid != null) | "\(.time) \(.process_exec.process.pod.namespace) \(.process_exec.process.pod.name) \(.process_exec.process.binary) \(.process_exec.process.arguments) uid=\(.process_exec.process.process_credentials.uid) euid=\(.process_exec.process.process_credentials.euid)  gid=\(.process_exec.process.process_credentials.gid) egid=\(.process_exec.process.process_credentials.egid) binary_properties=\(.process_exec.process.binary_properties)"'
```

### 输出示例 {#example-output-2}

```shell
"2024-02-05T20:20:50.828208246Z null null /usr/bin/sudo id uid=1000 euid=0  gid=1000 egid=1000 binary_properties={\"setuid\":0,\"privileges_changed\":[\"PRIVILEGES_RAISED_EXEC_FILE_SETUID\"]}"
"2024-02-05T20:20:57.008655978Z null null /usr/bin/wall hello uid=1000 euid=1000  gid=1000 egid=5 binary_properties={\"setgid\":5}"
"2024-02-05T20:21:00.116297664Z null null /usr/bin/su --help uid=1000 euid=0  gid=1000 egid=1000 binary_properties={\"setuid\":0,\"privileges_changed\":[\"PRIVILEGES_RAISED_EXEC_FILE_SETUID\"]}"
```

## 通过执行带文件能力的二进制文件提升权限 {#privileges-fscaps}

### 说明 {#description-3}

监控带有文件能力（file capabilities）的二进制文件的执行情况。

### 用例 {#use-case-3}

文件能力让二进制文件在执行时获得完成特定任务所需的额外权限。它们保存在文件系统中该二进制文件的扩展属性里，可通过 [setcap](https://man7.org/linux/man-pages/man8/setcap.8.html) 工具设置。

更多信息见 [capabilities](https://man7.org/linux/man-pages/man7/capabilities.7.html) 手册页的 `File capabilities` 一节。

检测带有文件能力的二进制文件的执行是一项常见的最佳实践。此类文件跨越权限边界，可能成为攻击者的目标。攻击者成功利用漏洞后，也可能借助此类文件掩盖已获得的权限。

### 前提条件 {#requirement-1}

Tetragon 必须启用进程凭据可见性。请参阅[启用进程凭据]({{< ref "docs/installation/configuration#enable-process-credentials" >}})。

### 策略 {#policy-3}

使用默认的进程执行可观测性功能即可，无需加载额外策略。

### jq 过滤器示例 {#example-jq-filter-3}

```shell
jq 'select(.process_exec != null) | select(.process_exec.process.binary_properties != null) | select(.process_exec.process.binary_properties.privileges_changed != null) | "\(.time) \(.process_exec.process.pod.namespace) \(.process_exec.process.pod.name) \(.process_exec.process.binary) \(.process_exec.process.arguments) uid=\(.process_exec.process.process_credentials.uid) euid=\(.process_exec.process.process_credentials.euid)  gid=\(.process_exec.process.process_credentials.gid) egid=\(.process_exec.process.process_credentials.egid) caps=\(.process_exec.process.cap) binary_properties=\(.process_exec.process.binary_properties)"'
```

### 输出示例 {#example-output-3}

```shell
"2024-02-05T20:49:39.551528684Z null null /usr/bin/ping ebpf.io uid=1000 euid=1000  gid=1000 egid=1000 caps={\"permitted\":[\"CAP_NET_RAW\"],\"effective\":[\"CAP_NET_RAW\"]} binary_properties={\"privileges_changed\":[\"PRIVILEGES_RAISED_EXEC_FILE_CAP\"]}"
```

## 通过 setuid 系列系统调用提升权限 {#privileges-setuid}

### 说明 {#description-4}

监控对 [setuid()](https://www.man7.org/linux/man-pages/man2/setuid.2.html) 系列系统调用的调用情况。

### 用例 {#use-case-4}

[setuid()](https://www.man7.org/linux/man-pages/man2/setuid.2.html) 和 [setgid()](https://www.man7.org/linux/man-pages/man2/setgid.2.html) 系列系统调用可更改调用进程的有效用户 ID 或有效组 ID。

检测通过 [setuid()](https://www.man7.org/linux/man-pages/man2/setuid.2.html) 和 [setgid()](https://www.man7.org/linux/man-pages/man2/setgid.2.html) 将用户 ID 或组 ID 设为 root 的调用，是发现权限提升的常见做法。

### 策略 {#policy-4}

[privileges-raise.yaml](https://raw.githubusercontent.com/cilium/tetragon/main/examples/policylibrary/privileges/privileges-raise.yaml) 监控通过 `setuid()` 和 `setgid()` 的各种接口将 ID 设置为 root 的操作。

### jq 过滤器示例 {#example-jq-filter-4}

```shell
jq 'select(.process_kprobe != null) | select(.process_kprobe.policy_name | test("privileges-raise")) | select(.process_kprobe.function_name | test("__sys_")) | "\(.time) \(.process_kprobe.process.pod.namespace) \(.process_kprobe.process.pod.name) \(.process_kprobe.process.binary) \(.process_kprobe.process.arguments) \(.process_kprobe.function_name) \(.process_kprobe.args)"'
```

### 输出示例 {#example-output-4}

```shell
"2024-02-05T15:23:24.734543507Z null null /usr/local/sbin/runc --root /run/containerd/runc/k8s.io --log /run/containerd/io.containerd.runtime.v2.task/k8s.io/024daa4cc70eb683355f6f67beda3012c65d64f479d958e421cd209738a75392/log.json --log-format json --systemd-cgroup exec --process /tmp/runc-process2191655094 --detach --pid-file /run/containerd/io.containerd.runtime.v2.task/k8s.io/024daa4cc70eb683355f6f67beda3012c65d64f479d958e421cd209738a75392/2d56fcb136b07310685c9e188be7a49d32dc0e45a10d3fe14bc550e6ce2aa5cb.pid 024daa4cc70eb683355f6f67beda3012c65d64f479d958e421cd209738a75392 __sys_setuid [{\"int_arg\":0}]"
"2024-02-05T15:23:24.734550826Z null null /usr/local/sbin/runc --root /run/containerd/runc/k8s.io --log /run/containerd/io.containerd.runtime.v2.task/k8s.io/024daa4cc70eb683355f6f67beda3012c65d64f479d958e421cd209738a75392/log.json --log-format json --systemd-cgroup exec --process /tmp/runc-process2191655094 --detach --pid-file /run/containerd/io.containerd.runtime.v2.task/k8s.io/024daa4cc70eb683355f6f67beda3012c65d64f479d958e421cd209738a75392/2d56fcb136b07310685c9e188be7a49d32dc0e45a10d3fe14bc550e6ce2aa5cb.pid 024daa4cc70eb683355f6f67beda3012c65d64f479d958e421cd209738a75392 __sys_setgid [{\"int_arg\":0}]"
"2024-02-05T15:23:28.731719921Z null null /usr/bin/sudo id __sys_setresgid [{\"int_arg\":-1},{\"int_arg\":0},{\"int_arg\":-1}]"
"2024-02-05T15:23:28.731752014Z null null /usr/bin/sudo id __sys_setresuid [{\"int_arg\":-1},{\"int_arg\":0},{\"int_arg\":-1}]"
"2024-02-05T15:23:30.803946368Z null null /usr/bin/sudo id __sys_setgid [{\"int_arg\":0}]"
"2024-02-05T15:23:30.805118893Z null null /usr/bin/sudo id __sys_setresuid [{\"int_arg\":0},{\"int_arg\":0},{\"int_arg\":0}]"
```

## 通过非特权用户命名空间提升权限 {#privileges-userns}

### 说明 {#description-5}

监控非特权进程创建[用户命名空间](https://man7.org/linux/man-pages/man7/user_namespaces.7.html)的行为。

### 用例 {#use-case-5}

用户命名空间隔离与安全相关的标识符，例如用户 ID 和组 ID 等[凭据](https://man7.org/linux/man-pages/man7/credentials.7.html)，也隔离[能力](https://www.man7.org/linux/man-pages/man7/capabilities.7.html)。同一个进程可以在用户命名空间外拥有普通的非特权用户 ID，而在自己的用户命名空间内拥有特权用户 ID 0（root）。

非特权进程创建新的用户命名空间时，会在其中获得特权用户 ID 和完整的能力集。用户命名空间能够替代 `setuid` 和 `setgid` 二进制文件的部分用途，并让应用程序创建沙箱。它也会暴露很多通常仅限特权用户（root）访问的内核接口，扩大攻击面，某些情况下可被用于权限提升。

[Google 的一份报告](https://security.googleblog.com/2023/06/learnings-from-kctf-vrps-42-linux.html)显示，在所分析的漏洞利用中，有 44% 需要借助非特权用户命名空间完成权限提升链。因此，监控非特权进程创建用户命名空间的行为，是发现此类情况的常见做法。

### 策略 {#policy-5}

[privileges-raise.yaml](https://raw.githubusercontent.com/cilium/tetragon/main/examples/policylibrary/privileges/privileges-raise.yaml) 监控非特权进程创建用户命名空间的行为。

### jq 过滤器示例 {#example-jq-filter-5}

```shell
jq 'select(.process_kprobe != null) | select(.process_kprobe.policy_name | test("privileges-raise")) | select(.process_kprobe.function_name | test("create_user_ns")) | "\(.time) \(.process_kprobe.process.pod.namespace) \(.process_kprobe.process.pod.name) \(.process_kprobe.process.binary) \(.process_kprobe.process.arguments) \(.process_kprobe.function_name) \(.process_kprobe.process.process_credentials)"'
```

### 输出示例 {#example-output-5}

```shell
"2024-02-05T22:08:15.033035972Z null null /usr/bin/unshare -rUfp create_user_ns {\"uid\":1000,\"gid\":1000,\"euid\":1000,\"egid\":1000,\"suid\":1000,\"sgid\":1000,\"fsuid\":1000,\"fsgid\":1000}"
```

## 通过 capset 系统调用更改权限 {#privileges-capset}

### 说明 {#description-6}

监控 [capset()](https://www.man7.org/linux/man-pages/man2/capset.2.html) 系统调用。

### 用例 {#use-case-6}

[capset()](https://www.man7.org/linux/man-pages/man2/capset.2.html) 系统调用可以更改进程的[能力](https://www.man7.org/linux/man-pages/man7/capabilities.7.html)。

监控将有效、可继承和许可能力集设置为非零值的 [capset()](https://www.man7.org/linux/man-pages/man2/capset.2.html) 调用，是识别可能提高自身权限的进程的常见做法。

### 策略 {#policy-6}

[privileges-raise.yaml](https://raw.githubusercontent.com/cilium/tetragon/main/examples/policylibrary/privileges/privileges-raise.yaml) 监控没有放弃能力的 `capset()` 调用。

### jq 过滤器示例 {#example-jq-filter-6}

```shell
jq 'select(.process_kprobe != null) | select(.process_kprobe.policy_name | test("privileges-raise")) | select(.process_kprobe.function_name | test("capset")) | "\(.time) \(.process_kprobe.process.pod.namespace) \(.process_kprobe.process.pod.name) \(.process_kprobe.process.binary) \(.process_kprobe.process.arguments) \(.process_kprobe.function_name) \(.process_kprobe.args[3]) \(.process_kprobe.args[1])"'
```

### 输出示例 {#example-output-6}

```shell
"2024-02-05T21:12:03.579600653Z null null /usr/bin/sudo id security_capset {\"cap_permitted_arg\":\"000001ffffffffff\"} {\"cap_effective_arg\":\"000001ffffffffff\"}"
"2024-02-05T21:12:04.754115578Z null null /usr/local/sbin/runc --root /run/containerd/runc/k8s.io --log /run/containerd/io.containerd.runtime.v2.task/k8s.io/024daa4cc70eb683355f6f67beda3012c65d64f479d958e421cd209738a75392/log.json --log-format json --systemd-cgroup exec --process /tmp/runc-process2431693392 --detach --pid-file /run/containerd/io.containerd.runtime.v2.task/k8s.io/024daa4cc70eb683355f6f67beda3012c65d64f479d958e421cd209738a75392/9403a57a3061274de26cad41915bad5416d4d484c9e142b22193b74e19a252c5.pid 024daa4cc70eb683355f6f67beda3012c65d64f479d958e421cd209738a75392 security_capset {\"cap_permitted_arg\":\"000001ffffffffff\"} {\"cap_effective_arg\":\"000001ffffffffff\"}"
"2024-02-05T21:12:12.836813445Z null null /usr/bin/runc --root /var/run/docker/runtime-runc/moby --log /run/containerd/io.containerd.runtime.v2.task/moby/c7bc6bf80f07bf6475e507f735866186650137bca2be796d6a39e22b747b97e9/log.json --log-format json --systemd-cgroup create --bundle /run/containerd/io.containerd.runtime.v2.task/moby/c7bc6bf80f07bf6475e507f735866186650137bca2be796d6a39e22b747b97e9 --pid-file /run/containerd/io.containerd.runtime.v2.task/moby/c7bc6bf80f07bf6475e507f735866186650137bca2be796d6a39e22b747b97e9/init.pid c7bc6bf80f07bf6475e507f735866186650137bca2be796d6a39e22b747b97e9 security_capset {\"cap_permitted_arg\":\"00000000a80425fb\"} {\"cap_effective_arg\":\"00000000a80425fb\"}"
"2024-02-05T21:12:14.774175889Z null null /usr/local/sbin/runc --root /run/containerd/runc/k8s.io --log /run/containerd/io.containerd.runtime.v2.task/k8s.io/024daa4cc70eb683355f6f67beda3012c65d64f479d958e421cd209738a75392/log.json --log-format json --systemd-cgroup exec --process /tmp/runc-process2888400204 --detach --pid-file /run/containerd/io.containerd.runtime.v2.task/k8s.io/024daa4cc70eb683355f6f67beda3012c65d64f479d958e421cd209738a75392/d8b8598320fe3d874b901c70863f36233760b3e63650a2474f707cc51b4340f9.pid 024daa4cc70eb683355f6f67beda3012c65d64f479d958e421cd209738a75392 security_capset {\"cap_permitted_arg\":\"000001ffffffffff\"} {\"cap_effective_arg\":\"000001ffffffffff\"}"
```

## 无文件执行 {#exec-fileless}

### 说明 {#description-7}

监控执行仅存在于计算机内存中的二进制文件的行为。

### 用例 {#use-case-7}

攻击者有时执行只驻留在内存中的二进制文件，以减少留下的痕迹。在 Linux 中，[memfd_create()](https://man7.org/linux/man-pages/man2/memfd_create.2.html) 和[共享内存](https://man7.org/linux/man-pages/man7/shm_overview.7.html)可提供匿名文件。监控只驻留在 RAM 中或以易失性存储为后端的二进制文件的执行，是一项常见的最佳实践。

### 前提条件 {#requirement-2}

Tetragon 必须启用进程凭据可见性。请参阅[启用进程凭据]({{< ref "docs/installation/configuration#enable-process-credentials" >}})。

### 策略 {#policy-7}

使用默认的进程执行可观测性功能即可，无需加载额外策略。

### 示例事件 {#demo-to-reproduce}

下面的示例事件记录从内存执行 `/bin/true` 的情况。该事件中的可执行文件在文件系统中没有链接。

### jq 过滤器示例 {#example-jq-filter-7}

```shell
jq 'select(.process_exec != null) | select(.process_exec.process.binary_properties != null) | select(.process_exec.process.binary_properties.file) | "\(.time) \(.process_exec.process.pod.namespace) \(.process_exec.process.pod.name) \(.process_exec.process.binary) \(.process_exec.process.arguments) uid=\(.process_exec.process.process_credentials.uid) euid=\(.process_exec.process.process_credentials.euid) binary_properties=\(.process_exec.process.binary_properties)"'
```

### 输出示例 {#example-output-7}

```shell
"2024-02-14T15:17:48.758997159Z null null /proc/self/fd/3 null uid=1000 euid=1000 binary_properties={\"file\":{\"inode\":{\"number\":\"45021\",\"links\":0}}}"
```

输出显示，被执行的二进制文件由文件描述符 `/proc/self/fd/3` 引用，在文件系统中没有链接。[binary_properties]({{< ref "/docs/reference/grpc-api#binaryproperties" >}}) 中的 [inode]({{< ref "/docs/reference/grpc-api#inodeproperties" >}}) 链接数为零。

## 执行已删除的二进制文件 {#exec-unlinked}

### 说明 {#description-8}

监控执行已删除的二进制文件的行为。

### 用例 {#use-case-8}

恶意程序可能在已从文件系统删除的情况下继续被执行。这种行为可能掩盖痕迹，值得监控。

### 前提条件 {#requirement-3}

Tetragon 必须启用进程凭据可见性。请参阅[启用进程凭据]({{< ref "docs/installation/configuration#enable-process-credentials" >}})。

### 策略 {#policy-8}

使用默认的进程执行可观测性功能即可，无需加载额外策略。

### jq 过滤器示例 {#example-jq-filter-8}

```shell
jq 'select(.process_exec != null) | select(.process_exec.process.binary_properties != null) | select(.process_exec.process.binary_properties.file != null) | "\(.time) \(.process_exec.process.pod.namespace) \(.process_exec.process.pod.name) \(.process_exec.process.binary) \(.process_exec.process.arguments) uid=\(.process_exec.process.process_credentials.uid) euid=\(.process_exec.process.process_credentials.euid) binary_properties=\(.process_exec.process.binary_properties)"'
```

### 输出示例 {#example-output-8}

```shell
"2024-02-14T16:07:54.265540484Z null null /proc/self/fd/14 null uid=1000 euid=1000 binary_properties={\"file\":{\"inode\":{\"number\":\"4991635\",\"links\":0}}}"
```

输出显示，被执行的二进制文件由文件描述符 `/proc/self/fd/14` 引用，在文件系统中没有链接。[binary_properties]({{< ref "/docs/reference/grpc-api#binaryproperties" >}}) 中的 [inode]({{< ref "/docs/reference/grpc-api#inodeproperties" >}}) 链接数为零。

## eBPF 子系统交互 {#ebpf}

### 说明 {#description-9}

审计 BPF 程序加载和与 BPFFS 的交互。

### 用例 {#use-case-9}

了解集群中加载了哪些 BPF 程序，以及应用程序如何与这些程序交互，有助于发现缺陷和恶意或异常的 BPF 活动。

### 策略 {#policy-9}

[bpf.yaml](https://raw.githubusercontent.com/cilium/tetragon/main/examples/policylibrary/bpf.yaml)

### jq 过滤器示例 {#example-jq-filter-9}

```shell
jq 'select(.process_kprobe != null) | select(.process_kprobe.function_name | test("bpf_check")) | "\(.time) \(.process_kprobe.process.binary) \(.process_kprobe.process.arguments) programType:\(.process_kprobe.args[0].bpf_attr_arg.ProgType) programInsn:\(.process_kprobe.args[0].bpf_attr_arg.InsnCnt)"'
```

### 输出示例 {#example-output-9}

```shell
"2023-11-01T02:56:54.926403604Z /usr/bin/bpftool prog list programType:BPF_PROG_TYPE_SOCKET_FILTER programInsn:2"
```

### 内核兼容性 {#kernel-compatibility}

在 Linux 6.9 中，[`security_bpf_map_alloc` 挂钩重命名为 `security_bpf_map_create`](https://github.com/torvalds/linux/commit/a2431c7eabcf)。示例策略已包含这两个挂钩，并设置了 `ignore.callNotFound: true`，以兼容前后版本的内核。

## 内核模块审计记录 {#kernel-module}

### 说明 {#description-10}

审计内核模块的加载。

### 用例 {#use-case-10}

确切了解集群运行的内核模块，有助于评估攻击面，并发现恶意攻击者加载的意外模块。

### 策略 {#policy-10}

[modules.yaml](https://raw.githubusercontent.com/cilium/tetragon/main/examples/policylibrary/modules.yaml)

### jq 过滤器示例 {#example-jq-filter-10}

```shell
jq 'select(.process_kprobe != null) | select(.process_kprobe.function_name | test("security_kernel_module_request"))  | "\(.time) \(.process_kprobe.process.binary) \(.process_kprobe.process.arguments) module:\(.process_kprobe.args[0].string_arg)"'
```

### 输出示例 {#example-output-10}

```shell
"2023-11-01T04:11:38.390880528Z /sbin/iptables -A OUTPUT -m cgroup --cgroup 1 -j LOG module:ipt_LOG"
```

## 共享库加载 {#library}

### 说明 {#description-11}

监控库的加载。

### 用例 {#use-case-11}

了解二进制文件加载和使用的共享库的确切版本，有助于发现易受攻击或已弃用的库版本，以及共享库劫持等攻击。

### 策略 {#policy-11}

[library.yaml](https://raw.githubusercontent.com/cilium/tetragon/main/examples/policylibrary/library.yaml)

### jq 过滤器示例 {#example-jq-filter-11}

```shell
jq 'select(.process_loader != null) | "\(.time) \(.process_loader.process.pod.namespace) \(.process_loader.process.binary) \(.process_loader.process.arguments) \(.process_loader.path)"'
```

### 输出示例 {#example-output-11}

```shell
"2023-10-31T19:42:33.065233159Z default/xwing /usr/bin/curl https://ebpf.io /usr/lib/x86_64-linux-gnu/libssl.so.3"
```

## SSH 守护进程的网络活动 {#ssh-network}

### 说明 {#description-12}

监控连接到 sshd 的会话。

### 用例 {#use-case-12}

审计连接到提供 Shell 的服务器的远程连接是一项最佳实践。

### 策略 {#policy-12}

[sshd.yaml](https://raw.githubusercontent.com/cilium/tetragon/main/examples/policylibrary/sshd.yaml)

### jq 过滤器示例 {#example-jq-filter-12}

```shell
jq 'select(.process_kprobe != null) | select(.process_kprobe.function_name | test("tcp_close")) |  "\(.time) \(.process_kprobe.process.binary) \(.process_kprobe.process.arguments) \(.process_kprobe.args[0].sock_arg.family) \(.process_kprobe.args[0].sock_arg.type)  \(.process_kprobe.args[0].sock_arg.protocol) \(.process_kprobe.args[0].sock_arg.saddr):\(.process_kprobe.args[0].sock_arg.sport)"'
```

### 输出示例 {#example-output-12}

```shell
"2023-11-01T04:51:20.109146920Z /usr/sbin/sshd default/xwing AF_INET SOCK_STREAM IPPROTO_TCP 127.0.0.1:22"
```

## 出站连接 {#egress-connections}

### 说明 {#description-13}

监控集群的所有出口连接。

### 用例 {#use-case-13}

审计通往 Kubernetes 集群外部的连接，有助于发现意外或恶意的反向 Shell。

### 环境变量 {#environment-variables}

```shell
PODCIDR=`kubectl get nodes -o jsonpath='{.items[*].spec.podCIDR}'`
```

{{< tabpane lang=shell >}}

{{< tab GKE >}}
SERVICECIDR=$(gcloud container clusters describe ${NAME} --zone ${ZONE} | awk '/servicesIpv4CidrBlock/ { print $2; }')
{{< /tab >}}

{{< tab Kind >}}
SERVICECIDR=$(kubectl describe pod -n kube-system kube-apiserver-kind-control-plane | awk -F= '/--service-cluster-ip-range/ {print $2; }')
{{< /tab >}}

{{< /tabpane >}}

### 策略 {#policy-13}

[egress.yaml](https://raw.githubusercontent.com/cilium/tetragon/main/examples/policylibrary/egress.yaml)

### jq 过滤器示例 {#example-jq-filter-13}

```shell
jq 'select(.process_kprobe != null) | select(.process_kprobe.function_name | test("tcp_connect")) | "\(.time) \(.process_kprobe.process.binary) \(.process_kprobe.process.arguments) \(.process_kprobe.args[0].sock_arg.saddr):\(.process_kprobe.args[0].sock_arg.sport) -> \(.process_kprobe.args[0].sock_arg.daddr):\(.process_kprobe.args[0].sock_arg.dport)"'
```

### 输出示例 {#example-output-13}

```shell
"2023-11-01T05:25:14.837745007Z /usr/bin/curl http://ebpf.io 10.168.0.45:48272 -> 104.198.14.52:80"
```
