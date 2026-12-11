---
title: "常见问题"
weight: 99
description: "常见问题列表"
aliases: ["/docs/faq"]
---

### 运行 Tetragon 需要的最低 Linux 内核版本是多少？ {#what-is-the-minimum-linux-kernel-version-to-run-tetragon}

Tetragon 需要 Linux 4.19 或更高版本。

目前在 4.19、5.4、5.10、5.15 等长期支持内核及 bpf-next 上运行测试。最新情况请查看[测试工作流](https://github.com/cilium/tetragon/actions/workflows/vmtests.yml)。部分 Tetragon 功能在较旧的内核上无法使用。BPF 发展很快，建议尽量使用最新的稳定内核，充分利用 Tetragon 的功能。

{{< caution >}}
在 arm64 的 4.19 和 5.4 内核上，由于一个[内核缺陷](https://lore.kernel.org/stable/20230522203352.738576-1-jolsa@kernel.org/)，读取 exec 参数等功能可能无法正常工作。维护者没有将该修复纳入稳定内核。要在 arm64 上使用完整功能，建议使用 5.10 或更高版本。
{{< /caution >}}

Tetragon 需要 [BTF 支持]({{< ref "/docs/installation/faq#tetragon-failed-to-start-complaining-about-a-missing-btf-file">}})。较旧的内核可能需要额外配置。

### 运行 Tetragon 需要哪些 Linux 内核配置？ {#what-are-the-linux-kernel-configuration-options-needed-to-run-tetragon}

Tetragon 正常工作需要启用特定的内核配置。以下方法可检查内核配置和运行时能力。

#### 使用 `tetra probe config` 检查内核配置 {#check-kernel-configuration-with-tetra-probe-config}

首先运行 `tetra probe config` 检查内核配置。该命令会列出检测到的、与 Tetragon 有关的内核功能。缺少功能可能意味着内核配置有误。

```shell
tetra probe config
```

输出应类似如下：

```
ONFIG_AUDIT:y
CONFIG_AUDITSYSCALL:y
CONFIG_BPF:y
CONFIG_BPF_EVENTS:y
CONFIG_BPF_JIT:y
CONFIG_BPF_JIT_DEFAULT_ON:y
CONFIG_BPF_KPROBE_OVERRIDE:y
CONFIG_BPF_SYSCALL:y
CONFIG_CGROUPS:y
CONFIG_DEBUG_INFO_BTF:y
CONFIG_DEBUG_INFO_BTF_MODULES:y
CONFIG_FTRACE_SYSCALLS:y
CONFIG_HAVE_BPF_JIT:n
CONFIG_HAVE_EBPF_JIT:y
CONFIG_SECURITY:y
```

#### 使用 `tetra probe` 探测运行时功能 {#probe-features-at-runtime-with-tetra-probe}

运行 `tetra probe`，检查运行中的内核是否启用了足够的功能。该命令需要 root 权限，特别是加载用于探测的 BPF 程序时：

```shell
sudo tetra probe
```

也可以在 Kubernetes 集群节点上直接通过 Tetragon 容器镜像运行此命令。例如：

```shell
kubectl run bpf-probe --image=quay.io/cilium/tetragon-ci:latest \
    --privileged --restart=Never -it --rm --command -- tetra probe
```

输出应类似如下，其中布尔值取决于实际配置：

```
override_return: true
buildid: true
kprobe_multi: false
uprobe_multi false
fmodret: true
fmodret_syscall: true
signal: true
large: true
link_pin: true
lsm: false
missed_stats_kprobe_multi: false
missed_stats_kprobe: false
batch_update: true
uprobe_refctroff: true
audit_loginuid: true
probe_write_user: true
uprobe_regs_change: false
```

#### 必需的内核配置 {#list-of-required-kernel-configurations}

下列内核配置为必需项。随着 Tetragon 增加新功能，此列表可能很快变化：

```
# CORE BPF
CONFIG_BPF
CONFIG_BPF_JIT
CONFIG_BPF_JIT_DEFAULT_ON
CONFIG_BPF_EVENTS
CONFIG_BPF_SYSCALL
CONFIG_HAVE_BPF_JIT
CONFIG_HAVE_EBPF_JIT
CONFIG_FTRACE_SYSCALLS

# BTF
CONFIG_DEBUG_INFO_BTF
CONFIG_DEBUG_INFO_BTF_MODULES

# Enforcement
CONFIG_BPF_KPROBE_OVERRIDE

# CGROUP and Process tracking
CONFIG_CGROUPS=y        Control Group support
CONFIG_MEMCG=y          Memory Control group
CONFIG_BLK_CGROUP=y     Generic block IO controller
CONFIG_CGROUP_SCHED=y
CONFIG_CGROUP_PIDS=y    Process Control group
CONFIG_CGROUP_FREEZER=y Freeze and unfreeze tasks controller
CONFIG_CPUSETS=y        Manage CPUSETs
CONFIG_PROC_PID_CPUSET=y
CONFIG_CGROUP_DEVICE=Y  Devices Control group
CONFIG_CGROUP_CPUACCT=y CPU accouting controller
CONFIG_CGROUP_PERF=y
CONFIG_CGROUP_BPF=y     Attach eBPF programs to a cgroup
CGROUP_FAVOR_DYNMODS=y  (optional)  >= 6.0
  Reduces the latencies of dynamic cgroup modifications at the
  cost of making hot path operations such as forks and exits
  more expensive.
  Platforms with frequent cgroup migrations could enable this
  option as a potential alleviation for pod and containers
  association issues.
```

如果系统仍使用旧版 cgroup v1 接口，且运行的内核版本大于或等于 6.11，则需要以下内核配置：
```
# CGROUPv1 Process tracking on kernels >= 6.11
CONFIG_MEMCG_V1=y
CONFIG_CPUSETS_V1=y
```

### Tetragon 因缺少 BTF 文件而无法启动 {#tetragon-failed-to-start-complaining-about-a-missing-btf-file}

你可能遇到了以下问题：
```
level=info msg="BTF discovery: default kernel btf file does not exist" btf-file=/sys/kernel/btf/vmlinux
level=info msg="BTF discovery: candidate btf file does not exist" btf-file=/var/lib/tetragon/metadata/vmlinux-5.15.49-linuxkit
level=info msg="BTF discovery: candidate btf file does not exist" btf-file=/var/lib/tetragon/btf
[...]
level=fatal msg="Failed to start tetragon" error="tetragon, aborting kernel autodiscovery failed: Kernel version \"5.15.49-linuxkit\" BTF search failed kernel is not included in supported list. Please check Tetragon requirements documentation, then use --btf option to specify BTF path and/or '--kernel' to specify kernel version"
```

Tetragon 需要 [BTF（BPF 类型格式）](https://www.kernel.org/doc/html/latest/bpf/btf.html) 支持，才能通过 [CO-RE（一次编译，随处运行）](https://nakryiko.com/posts/bpf-core-reference-guide/)加载 BPF 程序。CO-RE 允许加载在其他内核版本上编译的 BPF 程序。不同版本的内核结构体可能发生变化，而 BPF 程序需要访问其中的字段。Tetragon 使用目标内核的 [BTF 文件](https://nakryiko.com/posts/btf-dedup/)识别结构体差异，修正访问字段的偏移量。这样可以让 BPF 程序跨内核版本运行，前提是目标内核已启用 BTF。

大多数[常见 Linux 发行版](https://github.com/libbpf/libbpf#bpf-co-re-compile-once--run-everywhere)已默认启用 BTF（内核选项 `CONFIG_DEBUG_INFO_BTF=y`），无须额外配置。要检查 Linux 系统是否启用 BTF 并查看 BTF 数据文件，请检查标准路径 `/sys/kernel/btf/vmlinux`。Tetragon 默认在该路径查找文件，对应上方日志的第一行。

如果内核不支持 BTF，可以：
- 从外部来源取得与内核版本匹配的 BTF 文件。
- 用内核调试符号生成 BTF 文件。使用 pahole 将 BTF 元数据添加到调试符号，再用 LLVM 缩减元数据体积。
- 将 `CONFIG_DEBUG_INFO_BTF` 设置为 `y` 并重新构建内核。

Tetragon 也会在 `/var/lib/tetragon/btf` 中查找 `vmlinux` 文件，对应上方日志的第三行。你也可以用 `--btf` 参数直接指定文件位置。

如果在 macOS 上使用 Docker Desktop 时遇到此问题，请参阅[能否在 Mac 上运行 Tetragon](#can-i-run-tetragon-on-mac-computers)。

### 能否以独立模式安装使用 Tetragon（在 Kubernetes 之外）？ {#can-i-install-and-use-tetragon-in-standalone-mode-outside-of-k8s}

可以。请参阅[容器]({{< ref "/docs/installation/container">}})或[软件包]({{< ref "/docs/installation/package">}})安装指南。

也可以运行 `make`，从源代码构建独立的二进制文件。请查阅[搭建开发环境](/docs/contribution-guide/development-setup/)了解构建要求，再运行 `sudo ./tetragon --bpf-lib bpf/objs` 启动 Tetragon。

### 能否在 Mac 上运行 Tetragon？ {#can-i-run-tetragon-on-mac-computers}

可以。在 Mac 上启动 Linux 虚拟机，即可在本地运行 Tetragon。

对于 amd64（Intel Mac）和 arm64（Apple 芯片 Mac），都有开源或商业虚拟机方案。以下是可用的开源项目：
- [Lima：Linux 虚拟机](https://github.com/lima-vm/lima)，官网 [lima-vm.io](https://lima-vm.io/)。
- [UTM：适用于 iOS 和 macOS 的虚拟机](https://github.com/utmapp/UTM)，官网 [mac.getutm.app](https://mac.getutm.app/)。
- [VirtualBox](https://www.virtualbox.org/browser)，官网 [virtualbox.org](https://www.virtualbox.org/)（arm64 仍处于开发者预览阶段）。

可使用这些方案运行[较新的 Linux 发行版](https://github.com/libbpf/libbpf#bpf-co-re-compile-once--run-everywhere)，以获得 BTF 调试信息支持。

在 macOS 上应使用较新的 Docker Desktop 版本，例如使用 `6.4.16-linuxkit` 内核的 `24.0.6`。旧版 Docker Desktop 随附的 Linux 虚拟机不支持 BTF 调试信息。[CO-RE](https://nakryiko.com/posts/bpf-portability-and-co-re/)加载 Tetragon 传感器时需要 BTF 调试信息。运行以下命令可确认当前 Docker Desktop 版本是否能使用 Tetragon：

```shell
# The Kernel needs to be compiled with CONFIG_DEBUG_INFO_BTF and
# CONFIG_DEBUG_INFO_BTF_MODULES support:
$ docker run -it --rm --privileged --pid=host ubuntu \
    nsenter -t 1 -m -u -n -i sh -c \
    'cat /proc/config.gz | gunzip | grep CONFIG_DEBUG_INFO_BTF'
CONFIG_DEBUG_INFO_BTF=y
CONFIG_DEBUG_INFO_BTF_MODULES=y

# "/sys/kernel/btf/vmlinux" should be present:
$ docker run -it --rm --privileged --pid=host ubuntu \
    nsenter -t 1 -m -u -n -i sh -c 'ls -la /sys/kernel/btf/vmlinux'
-r--r--r--    1 root     root       4988627 Nov 21 20:33 /sys/kernel/btf/vmlinux
```

### 为什么 Tetragon 加载 BPF 程序时报“operation not permitted”？ {#kernel-lockdown}

此错误表示 Linux 内核锁定（Kernel Lockdown）阻止了 BPF 程序加载。内核锁定是一项安全功能，连 root 用户也无法修改内核或读取其内部机密信息。它有两种模式：

- 完整性（Integrity）。阻止用户修改运行中的内核，例如禁止写入 `/dev/mem` 或加载未签名的内核模块。
- 机密性（Confidentiality）。在完整性保护的基础上，进一步阻止用户读取可能泄露机密的内核信息。

内核锁定处于 `confidentiality` 模式时，Tetragon 会因 `EPERM` 失败。可改用 `integrity` 模式。

可以在 Tetragon 的启动日志中确认内核锁定状态。启用 `confidentiality` 模式时会输出警告：

```
level=warn msg="Kernel Lockdown is in 'confidentiality' mode; Tetragon will fail to load BPF programs. See https://tetragon.io/docs/installation/faq/#kernel-lockdown for details."
level=info msg="Tetragon current security context" SELinux=unconfined AppArmor=unconfined Smack="" Lockdown=confidentiality
```

也可运行以下命令查看内核锁定状态：

```shell
cat /sys/kernel/security/lockdown
```
