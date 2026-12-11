---
title: "挂钩点"
weight: 2
description: "追踪策略中的挂钩点及参数说明"
---

Tetragon 可以用 `kprobes`、`fentry/fexit` 和 `tracepoints` 在内核中设置挂钩，也能用 `uprobes` 在用户空间程序中设置挂钩。用户可以在 `TracingPolicy` 规范（`.spec`）的对应配置段中定义这些挂钩点。挂钩点包含参数和返回值，可分别通过 `args` 和 `returnArg` 字段指定，详见以下各节。

{{< warning >}}
如果系统调用的相关参数指向用户空间内存，挂钩该调用可能引入检查到使用间（TOCTOU）竞态。挂钩执行后，到内核实际读取数据前，用户空间仍可能更改底层数据。可以改为挂钩调用链中较靠后的内核函数，例如 LSM 的 `security_` 挂钩。它处理的是从用户空间复制到内核后的数据，因此可避开此类竞态。
{{< /warning >}}

## Kprobes

kprobe 可以动态挂接任意内核函数并执行 BPF 代码。内核函数可能随版本变化，因此 kprobe 与内核版本紧密相关，可能无法在不同内核之间移植。

读取 `/proc/kallsyms` 可列出所有内核符号。例如，查找 `write` 系统调用对应的内核函数时，可以执行 `sudo grep sys_write /proc/kallsyms`。输出应与下例类似，前缀可能因架构而不同。

```
ffffdeb14ea712e0 T __arm64_sys_writev
ffffdeb14ea73010 T ksys_write
ffffdeb14ea73140 T __arm64_sys_write
ffffdeb14eb5a460 t proc_sys_write
ffffdeb15092a700 d _eil_addr___arm64_sys_writev
ffffdeb15092a740 d _eil_addr___arm64_sys_write
```

当前内核版本中，write 系统调用的确切符号名称是 `__arm64_sys_write`。在 `x86_64` 上，前缀为 `__x64_`。

{{< caution >}}
系统调用的内核符号带有架构特定的前缀。要使追踪策略在多种架构上运行，只需使用不含前缀的符号名称。

例如，将 `call: "__arm64_sys_write"` 或 `call: "__x64_sys_write"` 写成 `call: "sys_write"`，Tetragon 会根据底层机器架构补上正确前缀。目前输出事件仍会包含前缀。
{{< /caution >}}

下面用 `kprobe` 挂接内核函数 [`fd_install`](https://elixir.bootlin.com/linux/v6.1.9/source/fs/file.c#L602)。每当文件描述符加入进程的文件描述符表时，内核都会调用 `fd_install`，例如处理 `open` 或 `openat` 等系统调用时。挂钩 `fd_install` 有其优点和限制，本文不展开。

```yaml
spec:
  kprobes:
  - call: "fd_install"
    syscall: false
```

{{< note >}}
`syscall` 是 `kprobe` 规范专用字段，默认为 `false`。它告诉 Tetragon 要挂钩的是系统调用还是普通内核函数。系统调用和普通内核函数使用[不同的 ABI](https://gitlab.com/x86-psABIs/x86-64-ABI)，因此需要注明。
{{< /note >}}


可以在不同策略中独立定义 kprobe 调用，也可以在同一条追踪策略中定义多个 kprobe。
```yaml
spec:
  kprobes:
  - call: "sys_read"
    syscall: true
    # [...]
  - call: "sys_write"
    syscall: true
    # [...]
```

## Fentry/Fexit

fentry/fexit 程序通过 BTF（BPF 类型格式）附加到内核函数。它们依赖 ftrace 内核基础设施，由跳板代码直接调用 BPF 程序，因此通常比 kprobe 更快。

Tetragon 的 fentry 需要内核版本至少为 6.1，且内核编译时启用了 BTF（`CONFIG_DEBUG_INFO_BTF=y`）。可用下面的命令验证。

```shell
grep CONFIG_DEBUG_INFO_BTF /boot/config-$(uname -r)
```

与 kprobe 相比，fentry 目前有以下限制。

- 不支持 `Override` 或 `Signal` 等干预动作。
- 每个 fentry 规范只能附加到一个内核函数，目前没有与 multi kprobe 等效的多点附加机制。

下面的 `TracingPolicy` 使用 `fentries` 段追踪 `tcp_connect` 内核函数。

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "fentry-example"
spec:
  fentries:
  - call: "tcp_connect"
    syscall: false
    return: true
    args:
    - index: 0
      type: "sock"
    returnArg:
      index: 0
      type: "int"
```

`fentry` 程序附加在函数入口，`fexit` 则附加在函数退出处，此时可以读取返回值。设置 `return: true` 可附加 `fexit` 程序。`return` 和 `returnArg` 的详细信息见[返回值](#return-values)。

fentry 同样可以追踪系统调用。和 kprobe 一样，此时将 `syscall` 字段设为 `true`，让 Tetragon 使用系统调用 ABI 读取参数。上文 kprobe 的符号命名规则也适用。

和 kprobe 一样，同一个策略可定义多个 fentry 规范。

```yaml
spec:
  fentries:
  - call: "tcp_connect"
    syscall: false
    # [...]
  - call: "tcp_close"
    syscall: false
    # [...]
```

fentry 支持 kprobe 的 `args`、`returnArg` 和 `selectors` 字段，因此可以按同样的方法使用参数筛选和内核选择器。详见[选择器]({{< ref "/docs/concepts/tracing-policy/selectors" >}})文档。

## 追踪点 {#tracepoints}


追踪点在内核中静态定义，跨内核版本较稳定，因此比 kprobe 更易移植。

使用 `sudo ls /sys/kernel/tracing/events` 查看当前内核可用的追踪点。输出应与下例类似。

```
alarmtimer    ext4            iommu           page_pool     sock
avc           fib             ipi             pagemap       spi
block         fib6            irq             percpu        swiotlb
bpf_test_run  filelock        jbd2            power         sync_trace
bpf_trace     filemap         kmem            printk        syscalls
bridge        fs_dax          kvm             pwm           task
btrfs         ftrace          libata          qdisc         tcp
cfg80211      gpio            lock            ras           tegra_apb_dma
cgroup        hda             mctp            raw_syscalls  thermal
clk           hda_controller  mdio            rcu           thermal_power_allocator
cma           hda_intel       migrate         regmap        thermal_pressure
compaction    header_event    mmap            regulator     thp
cpuhp         header_page     mmap_lock       rpm           timer
cros_ec       huge_memory     mmc             rpmh          tlb
dev           hwmon           module          rseq          tls
devfreq       i2c             mptcp           rtc           udp
devlink       i2c_slave       napi            sched         vmscan
dma_fence     initcall        neigh           scmi          wbt
drm           interconnect    net             scsi          workqueue
emulation     io_uring        netlink         signal        writeback
enable        iocost          oom             skb           xdp
error_report  iomap           page_isolation  smbus         xhci-hcd
```

然后选定要追踪的子系统，查看所需追踪点及其数据格式。例如，选择 `net` 子系统的 `netif_receive_skb` 追踪点，可以用 `sudo cat /sys/kernel/tracing/events/net/netif_receive_skb/format` 读取其格式。输出应与下例类似。

```
name: netif_receive_skb
ID: 1398
format:
        field:unsigned short common_type;       offset:0;       size:2; signed:0;
        field:unsigned char common_flags;       offset:2;       size:1; signed:0;
        field:unsigned char common_preempt_count;       offset:3;       size:1; signed:0;
        field:int common_pid;   offset:4;       size:4; signed:1;

        field:void * skbaddr;   offset:8;       size:8; signed:0;
        field:unsigned int len; offset:16;      size:4; signed:0;
        field:__data_loc char[] name;   offset:20;      size:4; signed:0;

print fmt: "dev=%s skbaddr=%px len=%u", __get_str(name), REC->skbaddr, REC->len
```

与 kprobe 一样，追踪点也可以挂接系统调用。详见 `raw_syscalls` 和 `syscalls` 子系统。

下面是使用追踪点的 `TracingPolicy` 示例。它观测所有系统调用，并从索引为 4 的参数获取系统调用 ID。

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "raw-syscalls"
spec:
  tracepoints:
  - subsystem: "raw_syscalls"
    event: "sys_enter"
    args:
    - index: 4
      type: "int64"
```
## 原始追踪点 {#raw-tracepoints}

原始追踪点的附加方式与标准追踪点相同，但支持直接访问原始参数。标准追踪点则通过其数据格式提供参数访问。

原始追踪点直接附加，无须经过 perf 层，因此通常略快于标准追踪点。

内核中的追踪点以类似下面的语句定义。
```
TRACE_EVENT(sched_process_exec,

        TP_PROTO(struct task_struct *p, pid_t old_pid,
                 struct linux_binprm *bprm),
        ...
);
```

这段代码定义了 `sched:sched_process_exec` 追踪点及其参数。

在策略规范中设置 `raw` 可配置原始追踪点。
```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "rawtp"
spec:
  tracepoints:
    - subsystem: "sched"
      event: "sched_process_exec"
      raw: true
```

附加到原始追踪点后，可以直接访问上面的参数。

下例记录第三个参数。
```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "rawtp"
spec:
  tracepoints:
    - subsystem: "sched"
      event: "sched_process_exec"
      raw: true
      args:
        - index: 2
          type: "linux_binprm"
```

生成的事件将其表示为路径和权限数据。
```json
    "subsys": "sched",
    "event": "sched_process_exec",
    "args": [
      {
        "linux_binprm_arg": {
          "path": "/usr/bin/ls",
          "permission": "rwxr-xr-x"
        }
      }
```

还可以使用 `Resolve` 从参数中解析数据。
```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "rawtp"
spec:
  tracepoints:
    - subsystem: "sched"
      event: "sched_process_exec"
      raw: true
      args:
        - index: 0
          type: "int"
          resolve: "pid"
        - index: 2
          type: "linux_binprm"
```

上例从第一个 `task_struct` 参数中提取 `pid` 字段，并生成下列事件数据。
```json
    "subsys": "sched",
    "event": "sched_process_exec",
    "args": [
      {
        "int_arg": 938600
      },
      {
        "linux_binprm_arg": {
          "path": "/usr/bin/ls",
          "permission": "rwxr-xr-x"
        }
      }
```

## Uprobes

uprobe 和 kprobe 类似，但它可以动态挂接任意用户空间函数并执行 BPF 代码。uprobe 与用户空间程序的二进制版本相关，可能无法跨版本或架构使用。

使用 uprobe 时，需要指定可执行文件或库文件的路径，以及要探测的函数符号。可以用 `objdump`、`nm` 或 `readelf` 等工具查找二进制文件中的函数符号。例如，要用 `nm` 查找 `/bin/bash` 中的 readline 符号，可以运行以下命令。

```bash
nm -D /bin/bash | grep readline
```

输出应类似于下例，示例中省略了部分行。
```
[...]
000000000009f2b0 T pcomp_set_readline_variables
0000000000097e40 T posix_readline_initialize
00000000000d5690 T readline
00000000000d52f0 T readline_internal_char
00000000000d42d0 T readline_internal_setup
[...]
```
`nm` 输出首先列出符号值，再列出符号类型，最后列出符号名称。`readline` 的符号类型 `T` 表示它位于二进制文件的文本（代码）节。这说明 `/bin/bash` 二进制文件中存在 `readline` 符号，可尝试用 uprobe 挂接它。

可以在同一策略或不同策略中定义多个 uprobe。还可以将 uprobe、kprobe 和追踪点结合使用，全面观测系统行为。

下列策略为 Bash 可执行文件的 readline 函数定义了 uprobe，并将其应用到所有使用 Bash 二进制文件的进程。

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "example-uprobe"
spec:
  uprobes:
  - path: "/bin/bash"
    symbols:
    - "readline"
```

这个示例展示如何用 uprobe 挂接所有 Bash Shell 中运行的 readline 函数。

### 选择器 {#selectors}

uprobe 支持各类事件筛选选择器，包括 `matchArgs`、`matchReturnArgs`、`matchBinaries`、`matchNamespaces` 和 `matchCapabilities` 等。可以根据函数参数、返回值或进程上下文精确筛选 uprobe 事件。

下例仅在 `readline` 函数由指定的二进制程序调用，并返回以 “sudo” 开头的字符串时生成事件。

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-with-selectors"
spec:
  uprobes:
  - path: "/bin/bash"
    symbols:
    - "readline"
    return: true
    returnArg:
      index: 0
      type: "string"
    selectors:
    - matchBinaries:
      - operator: "In"
        values:
        - "/bin/bash"
        - "/usr/bin/bash"
      matchReturnArgs:
      - index: 0
        operator: "Prefix"
        values:
        - "sudo"
```

此策略只在 `readline` 由 `/bin/bash` 调用且返回以 “sudo” 开头的字符串时生成事件，可用于监控可能涉及敏感操作的命令输入。

可用选择器及其用法详见[选择器]({{< ref "/docs/concepts/tracing-policy/selectors" >}})文档。

### 目标二进制文件摘要验证 {#target-binary-digest-verification}

有些 uprobe 策略只适用于特定版本的二进制文件，附加到其他版本可能产生不良影响。

如果希望策略只应用于某个构建版本，可以为目标二进制文件指定摘要类型和值进行验证。下列策略演示了此功能。

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
    name: "uprobe-digest-example"
spec:
    uprobes:
    - path: "/bin/example-target-binary"
      symbols:
      - "main"
      ignore:
        digestVerificationFailure: true
      binaryDigests:
        - "sha256:1111111111111111111111111111111111111111111111111111111111111111"
        - "sha256:2222222222222222222222222222222222222222222222222222222222222222"
```
添加上述策略时，Tetragon 会计算 `/bin/example-target-binary` 的 SHA-256 哈希，并将其与配置的所有二进制文件摘要比较。如果没有匹配项，摘要验证失败，Tetragon 不会附加到该文件。

`ignore.digestVerificationFailure` 控制如何处理验证失败。设为 `true` 时，会跳过摘要验证失败的挂钩，并部分加载策略。未设置时，会拒绝整个策略，任何挂钩都不会附加。

如果策略未被拒绝，可以通过 Tetragon 的追踪策略状态 API（`TracingPolicyStatus`）查看各挂钩的状态，从而确定实际附加了哪些 uprobe 或挂钩。策略部分加载时，`TracingPolicyState` 还会设为 `TP_STATE_PARTIALLY_ENABLED`。

如上例所示，`binaryDigests` 列表中的条目采用 `<digest type>:<digest>` 格式。

支持以下摘要类型。
- sha1
- sha256
- sha384
- sha512
- build-id（位于名为 `.note.gnu.build-id` 的 ELF note 节）

{{< caution >}}
uprobe 附加后，内核通过目标文件的 inode 跟踪它。rpm、deb、install 或 tar 等安装软件宜在安装新版本前解除旧目标的链接。这样新二进制文件会采用新的 inode，原 uprobe 不会由新文件触发。

若更新时未解除链接，例如用 `cp` 覆盖或打开目标并就地更新，inode 会保留。这样 uprobe 仍会由更新后的二进制文件触发，可能引发意外行为。因此，使用此功能时，应确保安装方法不会保留待更新目标文件的 inode。

如果希望策略适用于安装后的新版本，必须在安装后重新加载策略，以附加到新版本的二进制文件。
{{< /caution >}}

## USDTs

Tetragon 支持附加并监控 USDT（用户级静态定义追踪）探针。

可查看 ELF 二进制文件的 `stapsdt` note，直接列出可用的 USDT 探针。
```shell
readelf -n ..../contrib/tester-progs/usdt
...
  stapsdt              0x00000024       NT_STAPSDT (SystemTap probe descriptors)
    Provider: test
    Name: usdt0
    Location: 0x000000000000115b, Base: 0x0000000000002004, Semaphore: 0x0000000000004030
    Arguments:
  stapsdt              0x00000043       NT_STAPSDT (SystemTap probe descriptors)
    Provider: test
    Name: usdt3
    Location: 0x0000000000001177, Base: 0x0000000000002004, Semaphore: 0x0000000000004032
    Arguments: -4@-12(%rbp) -8@-8(%rbp) 8@%rax
  stapsdt              0x00000084       NT_STAPSDT (SystemTap probe descriptors)
    Provider: test
    Name: usdt12
    Location: 0x000000000000120a, Base: 0x0000000000002004, Semaphore: 0x0000000000004034
    Arguments: -4@-12(%rbp) -4@%edi -8@-8(%rbp) -8@%r8 -4@$5 -8@%r9 8@%rax 8@%r10 -4@$-9 -2@%dx -2@%cx -1@%sil
```

也可以用 `tetra` 为可用 USDT 探针生成追踪策略。
```bash
tetra tracingpolicy generate usdts --binary ..../contrib/tester-progs/usdt
```

这会生成下列追踪策略。
```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  creationTimestamp: "2025-07-28T21:23:36Z"
  name: usdts
spec:
  usdts:
  - message: ""
    name: usdt0
    path: ./contrib/tester-progs/usdt
    provider: test
  - args:
    - index: 0
      label: -4@-12(%rbp)
      maxData: false
      resolve: ""
      returnCopy: false
      type: int32
    - index: 1
      label: -8@-8(%rbp)
      maxData: false
      resolve: ""
      returnCopy: false
      type: int64
    - index: 2
      label: 8@%rax
      maxData: false
      resolve: ""
      returnCopy: false
      type: uint64
```

每个 USDT 探针由二进制文件的 `Path` 以及 `Provider` 和 `Name` 标记共同定义。

可用 `Provider` 和 `Name` 的组合为 USDT 探针分组，通常每个应用都有自己的组合。

每个探针最多支持 5 个参数（Tetragon 的限制），采用与其他探针一致的标准参数定义。

## LSM BPF

通过 LSM BPF，拥有权限的用户可以在运行时对 LSM 挂钩插桩，使用 eBPF 实施系统级强制访问控制（MAC）和审计策略。

可插桩的 LSM 挂钩列表位于 `security/security.c`。

使用下列命令确认系统是否支持 BPF LSM。

```shell
cat /boot/config-$(uname -r) | grep BPF_LSM
```

如果支持 BPF LSM，输出应与下例类似。

```
CONFIG_BPF_LSM=y
```

满足上述条件后，可用下列命令检查是否已启用 BPF LSM。

```shell
cat /sys/kernel/security/lsm
```

输出可能如下。

```
bpf,lockdown,integrity,apparmor
```

输出包含 `bpf` 表示已启用 BPF LSM。否则可以修改 `/etc/default/grub`。

```
GRUB_CMDLINE_LINUX="lsm=lockdown,integrity,apparmor,bpf"
```

然后更新 GRUB 配置并重启系统。

下列 LSM BPF `TracingPolicy` 示例会监控 `/usr/bin/cat` 对 `/etc/passwd` 和 `/etc/shadow` 的访问。

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "lsm-file-open"
spec:
  lsmhooks:
  - hook: "file_open"
    args:
      - index: 0
        type: "file"
    selectors:
    - matchBinaries:
      - operator: "In"
        values:
        - "/usr/bin/cat"
      matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "/etc/passwd"
        - "/etc/shadow"
```

## 参数 {#arguments}

kprobe、uprobe 和追踪点都使用必要的 `args` 参数字段，列出要纳入追踪输出的参数。Tetragon 的 BPF 代码需要知道参数类型，才能正确读取、输出和筛选这些参数。用户需要在 `args` 段中提供此信息。[可用类型](https://github.com/cilium/tetragon/blob/v1.4.0/pkg/k8s/apis/cilium.io/client/crds/v1alpha1/cilium.io_tracingpolicies.yaml#L166-L208)见 [`TracingPolicy` CRD](https://github.com/cilium/tetragon/blob/main/pkg/k8s/apis/cilium.io/client/crds/v1alpha1/cilium.io_tracingpolicies.yaml)。

接着上面的示例，下面是定义参数的配置段。
```yaml
args:
- index: 0
  type: "int"
- index: 1
  type: "file"
```

每个参数都可以设置可选的 `label` 参数，标签会出现在输出中，便于注解、理解和处理参数。下例采用相同的定义，并为 int 参数添加了合适的标签。
```yaml
args:
- index: 0
  type: "int"
  label: "FD"
- index: 1
  type: "file"
```

为了正确挂接 `fd_install(unsigned int fd, struct file *file)` 并读取参数，上述 YAML 片段告诉 BPF 代码第一个参数是 `int`，第二个参数是 `file`，对应内核中的 [`struct file`](https://elixir.bootlin.com/linux/v6.13.7/source/include/linux/fs.h#L1035)。这样 BPF 代码及其格式化输出组件就能正确采集和打印参数。

参数按 `index` 字段指定的顺序排列，索引从 0 开始。`index: 0` 指函数的第一个参数，`index: 1` 指第二个参数，依此类推。

`char_buf` 和 `char_iovec` 等参数类型还支持 `returnCopy` 和 `sizeFromArgIndex` 字段。
- `returnCopy` 指示延后读取对应参数，直到该符号的 kretprobe 触发。函数入口处触发 kprobe 时，参数可能尚未填充。例如，传给 `read(2)` 的缓冲区要到触发 kretprobe 时才含有数据。
- `sizeFromArgIndex` 指定表示 `char_buf` 或 `iovec` 大小的参数索引。以 `write(2)` 为例，第三个参数 `size_t count` 是可从第二个参数 `const void *buf` 指向的内存中读取的 `char` 元素数量。对 `__x64_sys_writev(long, iovec *, vlen)` 系统调用也一样，`iovec` 的大小来自第三个参数 `vlen`。

这些标志可以组合使用，见下例。

```yaml
- call: "sys_write"
  syscall: true
  args:
  - index: 0
    type: "int"
  - index: 1
    type: "char_buf"
    returnCopy: true
    sizeFromArgIndex: 2
  - index: 2
    type: "size_t"
```

可以指定某个系统调用中要输出的参数。例如，只想看到写入的 `char_buf`，可以省去文件描述符（`index: 0` 处的第一个 `int` 参数），仅定义以下内容。

```yaml
args:
- index: 1
  type: "char_buf"
  returnCopy: true
  sizeFromArgIndex: 2
- index: 2
  type: "size_t"
```
这会让格式化输出组件跳过无须输出的 `int` 参数。

`char_buf` 类型最多存储 4096 字节。超出部分会截断，返回剩余字节。

对 `char_buf` 类型设置 `maxData` 标志，可以读取尽可能多的数据（目前为 327360 字节）。

```yaml
args:
- index: 1
  type: "char_buf"
  maxData: true
  sizeFromArgIndex: 2
- index: 2
  type: "size_t"
```

此字段仅用于 `char_buff` 数据。字段为 false 时（默认值），BPF 程序最多读取 4096 字节。在 5.4 及以上版本的内核上启用该标志后，Tetragon 最多可以读取 327360 字节。

`maxData` 目前不能与 `returnCopy` 同时使用，仅适用于读取数据时不依赖返回探针的系统调用或函数。

### 属性解析 {#attribute-resolution}

{{< caution >}}
- kprobe 从内核版本 5.4 开始支持。
- LSM 从内核版本 5.7 开始支持。
- uprobe 不支持此功能。
{{< /caution >}}

此功能可以动态提取作为参数传给 kprobe 和 LSM 挂钩的内核结构中的指定属性。例如，使用 `bprm_check_security` LSM 挂钩时，可以访问并显示索引 0 处参数 `struct linux_binprm *bprm` 的属性。该参数包含多种信息。设置 `resolve` 后，可以方便地访问 `mm.owner.real_parent.comm` 等字段。在此示例中，该字段提供父进程的 comm。

#### 工作原理 {#how-it-works}

下列追踪策略演示在执行二进制文件时如何使用 `resolve` 提取父进程的 comm。

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "lsm"
spec:
  lsmhooks:
  - hook: "bprm_check_security"
    args:
    - index: 0 # struct linux_binprm *bprm
      type: "string"
      resolve: "mm.owner.real_parent.comm"
    selectors:
    - matchActions:
      - action: Post
```
- `index` 标志。索引 0 处的参数是指向 `struct linux_binprm` 的指针。
- `resolve` 标志。策略使用此标志提取表示父进程 comm 的 `mm.owner.real_parent.comm` 字段。

{{< caution >}}
- 使用此功能时，需要阅读内核结构定义，查找挂钩参数中需要的属性。例如，要了解 `struct linux_binprm` 中有哪些字段，请查看 [include/linux/binfmts.h](https://elixir.bootlin.com/linux/v6.12.5/source/include/linux/binfmts.h#L18) 中的定义。
- 某些结构是动态的，可能在运行时发生变化。
{{< /caution >}}

Tetragon 也支持读取 `struct file`、`struct path` 等结构。只要参数属性包含这类结构，就可以提取整个结构。按下例设置相应的类型即可。

```yaml
...
  lsmhooks:
  - hook: "bprm_check_security"
    args:
      - index: 0 # struct linux_binprm *bprm
        type: "file"
        resolve: "file"
...
```
或者
```yaml
...
  lsmhooks:
  - hook: "bprm_check_security"
    args:
      - index: 0
        type: "path"
        resolve: "file.f_path"
...
```

下列追踪策略演示如何对嵌套指针使用 `resolve` 标志。例如，[security/security.c](https://elixir.bootlin.com/linux/v6.12.5/source/security/security.c#L2753) 中定义的 `security_inode_copy_up` 挂钩接收两个参数，分别是 `struct dentry *src` 和 `struct cred **new`。使用 `resolve` 可以直接访问这些嵌套结构中的字段。

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "lsm"
spec:
  kprobes:
  - call: "security_inode_copy_up"
    syscall: false
    args:
    - index: 0 # struct dentry *src
      type: "int64"
    - index: 1 # struct cred **new
      type: "int"
      resolve: "user.uid.val"
    selectors:
    - matchActions:
      - action: Post
```

也可以用方括号解析数组（`int arr[100]`）和动态数组（`int **dyn_arr`），方式如下。

```yaml
- index: 0
  resolve: some.field[12].some.subfield
  type: uint32
```

#### 初始 BTF 类型 {#initial-btf-type}

默认情况下，Tetragon 从挂钩参数的 BTF 类型开始执行 `resolve`。对于 kprobe、追踪点和 LSM 挂钩，类型来自内核 BTF 原型。对于 uprobe 和 USDT 探针，类型来自 `btfPath` 配置的 BTF 文件。

如果挂钩参数类型过于宽泛，或者解析字段前需要将参数转换为更具体的结构体，可以使用 `btfType`。`btfType` 的值为省略 `struct` 前缀的 BTF 结构体名称。

下例将 `security_socket_connect` 的第二个参数视为 `struct sockaddr_in`，以解析其中的字段。

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "socket-connect-address"
spec:
  kprobes:
  - call: "security_socket_connect"
    syscall: false
    args:
    - index: 1
      type: "uint16"
      label: "sockaddr_in.sin_port"
      btfType: "sockaddr_in"
      resolve: "sin_port"
    - index: 1
      type: "uint32"
      label: "sockaddr_in.sin_addr.s_addr"
      btfType: "sockaddr_in"
      resolve: "sin_addr.s_addr"
```

#### 内核模块的 BTF 类型 {#kernel-module-btf-types}

如果 kprobe 参数使用的结构由内核模块而非主内核 BTF 定义，请将 `btfTypeModule` 与 `btfType` 配合使用。模块名称应是内核模块名，省略 `.ko` 后缀。

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "af-alg-bind"
spec:
  kprobes:
  - call: "security_socket_bind"
    syscall: false
    args:
    - index: 1
      type: "uint16"
      label: "sockaddr_alg.salg_family"
      btfType: "sockaddr_alg_new"
      btfTypeModule: "af_alg"
      resolve: "salg_family"
    - index: 1
      type: "string"
      label: "sockaddr_alg.salg_name"
      btfType: "sockaddr_alg_new"
      btfTypeModule: "af_alg"
      resolve: "salg_name"
```

{{< caution >}}
设置 `btfTypeModule` 时，Tetragon 首先尝试从 `/sys/kernel/btf/<module>` 读取内核公开的模块 BTF。模块 BTF 不可用时，Tetragon 无法加载策略。
{{< /caution >}}

省略 `btfTypeModule` 时，Tetragon 优先在主内核 BTF 中查找。如果挂钩属于已加载的模块，Tetragon 也会尝试查找该模块的 BTF。

#### 路径语法 {#path-syntax}

本节定义 `resolve` 路径。语法采用扩展巴科斯范式（EBNF），`{ x }` 表示 `x` 重复零次或多次，`|` 分隔各备选项。

```text
path       = first-step { "." step } ;
first-step = step | index { index } ;
step       = field { index } ;
field      = identifier ;
index      = "[" uint32 "]" ;
```

`field` 是路径当前位置的结构体或联合体在 C 定义中的成员名称。`.` 还可以像 C 中的 `->` 一样解引用指针，例如 `mm.owner.comm` 依次通过 `mm` 和 `owner` 指针读取数据。参数本身指向数组时，路径可以从索引开始。例如，可在 `do_pipe2` 的 `int *fildes` 参数上使用 `[1]`。

一条路径最多支持 10 个字段与索引。

## 数据 {#data}

kprobe 支持定义 `data` 字段，并用 `matchData` 选择器对从内核当前任务对象中读取的数据进行筛选。

下例用数据字段从内核 `current_task` 对象读取 `comm` 字段。

```yaml
data:
- index: 0
  type: "string"
  source: "current_task"
  resolve: "comm"
selectors:
- matchData:
  - index: 0
    operator: "Equal"
    values:
    - "example"
```

所有数据字段都必须定义 `source`（目前仅支持 `current_task`）和基于内核 `struct task_struct` 对象的 `resolve` 字符串。

## 返回值 {#return-values}

`TracingPolicy` 规范可以要求追踪输出包含返回值。为此，需要把该调用的 `return` 参数设为 `true`，并在 `returnArg` 参数中指定返回参数的 `type`。示例如下。

```yaml
- call: "sk_alloc"
  syscall: false
  return: true
  args:
  - index: 1
    type: int
    label: "family"
  returnArg:
    index: 0
    type: sock
```

本例中的 `sk_alloc` 挂钩返回 `sock` 类型的值，即指向 `struct sock` 的指针。每次命中 `sk_alloc` 挂钩时，它会报告索引 1 处的 `family` 参数，并一并报告新创建的套接字。

### 用返回值追踪套接字 {#return-values-for-socket-tracking}

`sk_alloc` 等挂钩返回的 `sock` 有一个独特用途，可以追踪其指向的套接字。大部分网络栈挂钩并不在相关套接字所属进程的上下文中运行，因为网络处理是异步的，并非全部随进程同步执行。`sk_alloc` 挂钩则在发出套接字创建请求的进程上下文中触发，因此它看到的任务、PID 和 TGID 都属于该进程。

配置套接字追踪时，Tetragon 会记录套接字与进程 PID、TGID 的映射。当另一挂钩的 `sock` 参数引用同一个套接字时，会用此映射将当前上下文中的 PID 和 TGID 替换为实际拥有该套接字的进程标识。在调用中加入 `returnArgAction` 即可配置套接字追踪。用 `returnArg` 在事件输出中加入返回值。`returnArgAction` 仅用于套接字追踪操作 `TrackSock` 和 `UntrackSock`。详见 [`TrackSock`](/docs/concepts/tracing-policy/selectors/#tracksock-action) 和 [`UntrackSock`](/docs/concepts/tracing-policy/selectors/#untracksock-action)。

```yaml
- call: "sk_alloc"
  syscall: false
  return: true
  args:
  - index: 1
    type: int
    label: "family"
  returnArg:
    index: 0
    type: sock
  returnArgAction: TrackSock
```

#### 限制 {#limitations}

套接字追踪有以下限制。

- 内核版本。仅内核版本 5.3 及以上支持套接字追踪。

- LRU 映射溢出。套接字映射保存在内核中条目数有固定上限的 LRU（最近最少使用）哈希映射中。映射满时会逐出旧条目，为新条目腾出空间。如果短时间内创建了大量套接字，旧映射可能丢失，网络事件也可能被归到错误的进程。

- 进程间共享套接字。多个进程可通过 `fork()`（父子进程都保持文件描述符打开）或 IPC 文件描述符传递来共享套接字。Tetragon 会将所有套接字活动归因于最初创建它的进程。如果原进程退出后仍有其他进程继续使用该套接字，映射将指向已不存在的进程。

{{< warning >}}
LRU 映射溢出和套接字共享带来的归因限制会影响安全监控。映射溢出可能让部分活动无法归因，套接字的创建进程也未必是网络活动的实际发起者。
{{< /warning >}}


## 列表 {#lists}

可以定义函数列表，并在 kprobe 的 `call` 字段中使用。

下例追踪所有 `sys_dup[23]` 系统调用。


```yaml
spec:
  lists:
  - name: "dups"
    type: "syscalls"
    values:
    - "sys_dup"
    - "sys_dup2"
    - "sys_dup3"
  kprobes:
  - call: "list:dups"
```

它是下列策略的简写。

```yaml
spec:
  kprobes:
  - call: "sys_dup"
    syscall: true
  - call: "sys_dup2"
    syscall: true
  - call: "sys_dup3"
    syscall: true
```

后面的示例展示了此语法的主要用途，即为使用相同筛选条件的调用编写一份定义。

在 `lists` 字段下定义列表，并为 `name` 和 `values` 字段指定值。

```yaml
spec:
  lists:
  - name: "dups"
    type: "syscalls"
    values:
    - "sys_dup"
    - "sys_dup2"
    - "sys_dup3"
    ...
```

可以定义多个列表。

```yaml
spec:
  lists:
  - name: "dups"
    type: "syscalls"
    values:
    - "sys_dup"
    - "sys_dup2"
    - "sys_dup3"
    name: "another"
    - "sys_open"
    - "sys_close"
```

带 `sys_` 前缀的系统调用会转换为等价的 64 位函数名称。

若要指定采用其他 ABI 的系统调用，可使用 ABI 名称作前缀。示例如下。

```yaml
spec:
  lists:
  - name: "dups"
    type: "syscalls"
    values:
    - "sys_dup"
    - "i386/sys_dup"
    name: "another"
    - "sys_open"
    - "sys_close"
```

在 kprobe 的 `call` 字段中用 `"list:NAME"` 引用指定列表。

```yaml
spec:
  lists:
  - name: "dups"
  ...

  kprobes:
  - call: "list:dups"
```

kprobe 定义会为列表中的每一项创建探针，并复用其余配置。

列表还可以用 `type` 字段指定类型，以便对值进行额外检查（如 `syscall` 类型），或声明此列表由系统自动生成（见下文）。含有系统调用函数的列表必须指定 `syscall` 类型。列表中不能混合 `syscall` 函数和普通函数。

额外的选择器配置会共享给列表中的所有函数。下例创建三个使用同一 PID 筛选条件的 kprobe。


```yaml
spec:
  lists:
  - name: "dups"
    type: "syscalls"
    values:
    - "sys_dup"
    - "sys_dup2"
    - "sys_dup3"
  kprobes:
  - call: "list:dups"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        isNamespacePID: false
        values:
        - 12345
```

`list` 可以与参数筛选条件搭配使用。

列表中的所有函数均按所指定的参数类型读取参数。

下例为 dups 列表中所有函数增加第一个参数的筛选条件，匹配参数值 9999。

```yaml
spec:
  lists:
  - name: "dups"
    type: "syscalls"
    values:
    - "sys_dup"
    - "sys_dup2"
    - "sys_dup3"
  kprobes:
  - call: "list:dups"
    args:
    - index: 0
      type: int
    selectors:
    - matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - 9999
```

自动生成的列表还支持两种特殊类型。

`generated_syscalls` 类型列出当前系统支持的所有系统调用。

下例追踪 `/usr/bin/kill` 二进制程序发出的全部系统调用。

```yaml
spec:
  lists:
  - name: "all-syscalls"
    type: "generated_syscalls"
  kprobes:
  - call: "list:all-syscalls"
    selectors:
    - matchBinaries:
      - operator: "In"
        values:
        - "/usr/bin/kill"
```

`generated_ftrace` 类型根据指定条件，从 ftrace 的 `available_filter_functions` 文件生成函数列表。`pattern` 字段接收作为筛选条件的正则表达式。

下例追踪 `/usr/bin/kill` 二进制程序触发的所有内核 `ksys_*` 函数。

```yaml
spec:
  lists:
  - name: "ksys"
    type: "generated_ftrace"
    pattern: "^ksys_*"
  kprobes:
  - call: "list:ksys"
    selectors:
    - matchBinaries:
      - operator: "In"
        values:
        - "/usr/bin/kill"
```

如果在选择器中结合系统调用列表和 InMap 操作符，参数类型必须为 `syscall64`，如下所示。

```yaml
spec:
  lists:
  - name: "dups"
    type: "syscalls"
    values:
    - "sys_dup"
    - "i386/sys_dup"
  tracepoints:
  - subsystem: "raw_syscalls"
    event: "sys_enter"
    args:
    - index: 4
      type: "syscall64"
    selectors:
    - matchArgs:
      - index: 0
        operator: "InMap"
        values:
        - "list:dups"
```

## 选择器宏 {#selectors-macros}

`TracingPolicy` 规范可定义复用选择器配置的宏。`kprobes`、`tracepoints`、`uprobes`、`usdts` 和 `lsmhooks` 可通过名称在选择器中引用这些宏。Tetragon 会将宏内容展开到目标选择器中。

{{< caution >}}
同一个字段不能同时出现在宏定义和引用该宏的策略选择器中。详见[宏的限制](/docs/concepts/tracing-policy/hooks/#macros-limitations)。
{{< /caution >}}

假设要用追踪策略拦截内核函数 `call_1`、`call_2` 和 `call_3`，但目标二进制文件不能位于 `dir` 目录下。可以定义以下策略。
    
 ```yaml
 spec:
   kprobes:
   - call: <call_1>
     selectors:
     - matchBinaries:
       - operator: "NotPrefix"
         values:
         - "dir"
   - call: <call_2>
     selectors:
     - matchBinaries:
       - operator: "NotPrefix"
         values:
         - "dir"
   - call: <call_3>
     selectors:
     - matchBinaries:
       - operator: "NotPrefix"
         values:
         - "dir"
 ```

使用宏可以简化上述策略。

```yaml
spec:
  selectorsMacros:
    dir:
      matchBinaries:
      - operator: "NotPrefix"
        values:
        - "dir"
  kprobes:
  - call: <call_1>
    selectors:
    - macros: [ dir ]
  - call: <call_2>
    selectors:
    - macros: [ dir ]
  - call: <call_3>
    selectors:
    - macros: [ dir ]
```

再看一个更接近实际场景的示例。假设要拦截签名不同的 `open` 和 `openat` 系统调用。`pathname` 是 `open` 的第一个参数，也是 `openat` 的第二个参数。需要捕获 `pathname` 以 `passwd` 结尾的事件，同时排除来自二进制文件路径以 `/opt/myapp` 开头的事件，因为此应用读取 `passwd` 已被视为安全操作。由于系统调用签名不同，`pathname` 的索引也不同，无法在创建列表后复用相同的 `matchArgs` 选择器。

使用宏的策略如下。

```yaml
spec:
  selectorsMacros:
    myappExclusion:
      matchBinaries:
      - operator: "NotPrefix"
        values: "/opt/myapp"
  kprobes:
  - call: "sys_open"
    args:
    - index: 0
      type: "string"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Postfix"
        values:
        - "passwd"
      macros: ["myappExclusion"]
  - call: "sys_openat"
    args:
    - index: 1
      type: "string"
    selectors:
    - matchArgs:
      - index: 1
        operator: "Postfix"
        values:
        - "passwd"
      macros: ["myappExclusion"]
```

### 限制 {#macros-limitations}

如果挂钩选择器和宏定义中存在同一个字段，或者同一个选择器引用的不同宏定义了相同字段，都会报错。

下列策略**有误**，因为宏和策略选择器都包含 `matchArgs` 字段。
```yaml
spec:
  selectorsMacros:
    argMacro:
      matchArgs:
        - index: 0
          operator: "NotEqual"
          values:
            - <value-1>
  kprobes:
  - call: <call>
    args:
      - index: 0
        type: int
    selectors:
    - macros: [ argMacro ]
      matchArgs:
        - index: 0
          operator: "NotEqual"
          values:
            - <value-1>
```

下列策略**有误**，因为同一选择器引用的不同宏均包含 `matchArgs` 字段。
```yaml
spec:
  selectorsMacros:
    argMacro1:
      matchArgs:
        - index: 0
          operator: "NotEqual"
          values:
            - <value-1>
    argMacro2:
      matchArgs:
        - index: 0
          operator: "NotEqual"
          values:
            - <value-2>
  kprobes:
  - call: <call>
    args:
      - index: 0
        type: int
    selectors:
    - macros: [ argMacro1, argMacro2 ]
```
