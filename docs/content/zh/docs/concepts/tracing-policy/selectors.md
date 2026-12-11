---
title: "选择器"
weight: 3
description: "使用 BPF 在内核中筛选事件并执行操作"
---

选择器让每个挂钩都能在内核中使用 BPF 筛选事件和执行操作。每个选择器定义一组筛选条件，还可以指定符合条件时应执行的操作。每个挂钩最多可包含 5 个选择器。如果挂钩没有定义选择器，就执行默认操作 `Post`（发布事件）。


每个选择器都包含一组筛选条件。
- [`matchArgs`](#arguments-filter) 按参数值筛选。
- [`matchCmdArgs`](#command-line-arguments-filter) 按进程的命令行参数筛选。
- [`matchData`](#data-filter) 按数据字段值筛选。
- [`matchReturnArgs`](#return-args-filter) 按返回值筛选。
- [`matchPIDs`](#pids-filter) 按 PID 筛选。
- [`matchBinaries`](#binaries-filter) 按二进制文件路径筛选。
- [`matchParentBinaries`](#parent-binaries-filter) 按父进程的二进制文件路径筛选。
- [`matchNamespaces`](#namespaces-filter) 按 Linux 命名空间筛选。
- [`matchCapabilities`](#capabilities-filter) 按 Linux 能力（capability）筛选。
- [`matchNamespaceChanges`](#namespace-changes-filter) 按 Linux 命名空间变化筛选。
- [`matchCapabilityChanges`](#capability-changes-filter) 按 Linux 能力变化筛选。
- [`matchWorkloads`](#workloads-filter) 按 Kubernetes 工作负载筛选。
- [`matchCEL`](#matchcel) 按 CEL 表达式的求值结果筛选。
- [`matchUserCallers`](#matchusercallers) 按挂钩函数的用户空间调用栈筛选。
- [`matchStates`](#matchstates) 按状态条目的值筛选。

满足指定条件后，将执行选择器指定的一组操作。
- [`matchActions`](#actions-filter) 在选择器匹配时执行操作。
- [`matchReturnActions`](#return-actions-filter) 在返回值选择器匹配时执行操作。

只有满足选择器的全部筛选条件才算匹配（逻辑与）。未定义筛选条件的选择器始终匹配。一处挂钩定义多个选择器时，只会执行第一个匹配项中定义的操作（短路逻辑或）。选择器未定义操作时，将执行默认操作 `Post`。

比如，下列策略在 `/usr/bin/mount` 以外的二进制程序执行 `sys_mount` 系统调用时生成事件。

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "mount-example"
spec:
  kprobes:
  - call: "sys_mount"
    syscall: true
    selectors:
      # first selector
      - matchBinaries:
        - operator: In
          values:
          - "/usr/bin/mount"
        matchActions:
        - action: NoPost
      # second selector
      - matchActions:
        - action: Post

```

## 参数筛选 {#arguments-filter}

在 `matchArgs` 字段中指定筛选规则，即可按函数的参数值筛选。

可以在 `index` 或 `args` 字段中指定参数。`index` 表示参数在函数参数列表中的位置，`args` 表示参数在策略规范参数列表中的位置。两个字段均从 0 开始计数。定义 `args` 字段时，它优先于 `index` 字段。

`args` 字段可指定多个参数。目前仅 `CapabilitiesGained` 操作符支持多个参数。

下例在选择器中定义了 `matchArgs` 条件，让 BPF 代码只处理第二个参数（索引为 1）涉及 `/etc/passwd` 或 `/etc/shadow` 的函数调用。该条件使用 `Equal` 操作符匹配参数值。

参数类型为 `file` 时，可以直接匹配路径。

```yaml
selectors:
- matchArgs:
  - index: 1
    operator: "Equal"
    values:
    - "/etc/passwd"
    - "/etc/shadow"
```
下例在选择器中定义了 `matchArgs` 条件，让 BPF 代码只处理策略规范中第二个参数值为 `0xcoffee` 的函数调用。`args` 为 `[1]`，这个参数对应函数的第一个参数，即 `index` 为 `0`。

```yaml
- args:
  - index: 2
    type: "int"
    label: "arg0-index2"
  - index: 0
    type: "int"
    label: "arg1-index1"
  - index: 1
    type: "int"
    label: "arg2-index0"
  selectors:
  - matchArgs:
    - args: [1]
      operator: "Equal"
      values:
      - "0xcoffee"
```
在 `matchArgs` 选择器定义中可以混用 `index` 和 `arg` 字段。

`matchArgs` 支持以下操作符。
- `Equal`
- `NotEqual`
- `Prefix`
- `Postfix`
- `Mask`
- `FileType`
- `NotFileType`

{{< warning >}}
`MatchArgs` 的 `CelExpr` 操作符已弃用。请改用 `MatchCEL` 选择器。
{{< /warning >}}

**更多示例**

上例使用 `Equal` 操作符。也可以用 `Prefix` 操作符匹配 `/etc` 下的所有文件。
```yaml
selectors:
- matchArgs:
  - index: 1
    operator: "Prefix"
    values:
    - "/etc"
```
这样，每当进程尝试访问 `/etc` 下的文件时，都会生成事件。

还可以匹配第一个参数，仅检测使用文件描述符 4 的事件。它通常是进程中排在标准输入、标准输出和标准错误之后的第一个文件描述符。此条件可以和上例组合使用。

```yaml
- matchArgs:
  - index: 0
    operator: "Equal"
    values:
    - "3"
  - index: 1
    operator: "Prefix"
    values:
    - "/etc"
```

### 文件类型筛选 {#file-type-filtering}

`FileType` 和 `NotFileType` 操作符支持按文件类型筛选，例如普通文件、管道、套接字等。这些操作符只能用于 `file` 或 `path` 类型的参数。

支持匹配以下文件类型。
- `sock` 或 `socket` 指套接字
- `lnk` 或 `link` 指符号链接
- `reg` 或 `regular` 指普通文件
- `blk` 或 `block` 指块设备
- `dir` 指目录
- `chr` 或 `char` 指字符设备
- `fifo` 或 `pipe` 指 FIFO（命名管道）

下例只监控对普通文件调用的 `vfs_write`。

```yaml
selectors:
- matchArgs:
  - index: 0
    operator: "FileType"
    values:
    - "reg"
```


## 命令行参数筛选 {#command-line-arguments-filter}

在 `matchCmdArgs` 字段中指定命令行参数筛选条件。`matchArgs` 筛选传给挂钩的参数，`matchCmdArgs` 则筛选当前进程启动时传入的参数。

`index` 字段用于选择命令行参数。索引从 0 开始，不包含由进程二进制文件表示的 `argv[0]`。例如，进程以 `curl --output /tmp/result` 启动时，索引 `0` 选择 `--output`。

```yaml
selectors:
- matchBinaries:
  - operator: In
    values:
    - "/usr/bin/curl"
  matchCmdArgs:
  - index: 0
    operator: Equal
    values:
    - "--output"
  - index: 1
    operator: Prefix
    values:
    - "/tmp/"
```

`matchCmdArgs` 支持以下操作符。

- `Equal`
- `NotEqual`
- `Prefix`
- `NotPrefix`
- `Postfix`
- `NotPostfix`

一个选择器最多可包含五条 `matchCmdArgs` 筛选条件，每个 `index` 可取 0 到 31，所有条件都必须匹配。Tetragon 最多缓存命令行参数的前 256 个字节，包括分隔参数的 NUL 字节。超出限制的数据会截断，只有完整落在缓存中的参数才能匹配。

{{< caution >}}
命令行参数由用户控制，可以重新排序或混淆。用此筛选条件强制执行策略时，需要考虑参数的其他写法。
{{< /caution >}}

`matchCmdArgs` 筛选条件需要内核支持较大的 BPF 程序，通常要求 Linux 内核版本为 5.3 或以上。

## 数据筛选 {#data-filter}

在 `matchData` 字段中指定筛选条件，即可按指定 `data` 字段的值筛选。

`data` 块可使用内核数据结构的字段筛选事件。例如，如果挂钩没有接收凭据参数，可以通过内核数据结构获取当前任务的 UID。`data` 块中的每个条目均包含下列信息。

- `source` 指数据来源。支持 `current_task`（进程的 `task_struct`）和 `pt_regs`（挂钩点的寄存器状态）。
- `resolve` 指需要读取的来源结构字段。
- `type` 指定如何解释解析出的值。

`matchData` 选择器以 `index` 引用 `data` 条目，再应用操作符。

下例从 `current_task` 中提取 `pid` 值，匹配除 `1` 以外的所有值。

```yaml
data:
- index: 0
  type: "int"
  source: "current_task"
  resolve: "pid"
selectors:
- matchData:
  - index: 0
    operator: "NotEqual"
    values:
    - "1"
```

如[属性解析]({{< ref "/docs/concepts/tracing-policy/hooks#attribute-resolution" >}})所述，用 `.` 分隔符可访问嵌套字段。下例在进程凭据提交后调用的 LSM 挂钩 `security_bprm_committed_creds` 处，通过 `cred.uid.val` 提取当前任务的 UID，并筛选非系统用户（UID 大于 `1000`）。

```yaml
kprobes:
- call: "security_bprm_committed_creds"
  syscall: false
  data:
  - index: 0
    type: "int"
    source: "current_task"
    resolve: "cred.uid.val"
  selectors:
  - matchData:
    - index: 0
      operator: "GreaterThan"
      values:
      - "1000"
```

非整数类型也可用同样的方法。下例从 `comm`（`task_struct` 的一个字符串字段）中读取进程名，并匹配指定值。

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
    - "cat"
```

`matchData` 支持的操作符与[参数筛选](#arguments-filter)列出的一致。操作符依据相应 `data` 条目声明的 `type` 应用。

## 返回值筛选 {#return-args-filter}

在 `returnMatchArgs` 字段下指定筛选条件，可按函数的返回值进行筛选，例如判断内核调用成功、失败或返回何值。

```yaml
matchReturnArgs:
- operator: "NotEqual"
  values:
  - 0
```

`matchReturnArgs` 支持以下操作符。
- `Equal`
- `NotEqual`
- `Prefix`
- `Postfix`

可用它来检测访问某些文件失败的情况，例如 `/etc/shadow`。普通用户执行 `cat /etc/shadow` 时，`openat` 系统调用将因无法访问而返回 `-1`。

## PID 筛选 {#pids-filter}

在 `matchPIDs` 字段下指定筛选条件，即可按进程在宿主机上的 PID 筛选。下列 `matchPIDs` 规则让 BPF 代码只观测宿主机 PID 为 `pid1`、`pid2` 或 `pid3` 的挂钩。

```yaml
- matchPIDs:
  - operator: "In"
    followForks: true
    values:
    - "pid1"
    - "pid2"
    - "pid3"
```

`matchPIDs` 支持以下操作符。
- `In`
- `NotIn`

**更多示例**

还可以收集与容器初始化进程（PID 为 1）无关的所有进程，从而检测容器内是否执行了 `kubectl exec`。`kubectl exec` 创建的进程不是 PID 1 的子进程。
```yaml
- matchPIDs:
  - operator: NotIn
    followForks: false
    isNamespacePID: true
    values:
    - 1
```

## 二进制文件筛选 {#binaries-filter}

在 `matchBinaries` 字段下指定筛选条件，即可按二进制文件名称筛选。例如，下列 `matchBinaries` 选择器让 BPF 代码只处理来自 `cat` 或 `tail` 的系统调用和内核函数。

```yaml
- matchBinaries:
  - operator: "In"
    values:
    - "/usr/bin/cat"
    - "/usr/bin/tail"
```

`matchBinaries` 支持以下操作符。
- `In`
- `NotIn`
- `Prefix`
- `NotPrefix`
- `Postfix`
- `NotPostfix`

`values` 字段必须是字符串映射。

### 跟踪子进程 {#follow-children}

将 `followChildren` 设为 `true`，可以让 `matchBinaries` 筛选条件同时应用于匹配进程的子进程。

```yaml
- matchBinaries:
  - operator: "In"
    values:
    - "/usr/sbin/sshd"
    followChildren: true
```

使用 `followChildren` 时有以下限制。
- 无法匹配策略安装前已经创建的子进程。
- `followChildren: true` 的 `matchBinaries` 配置最多可有 64 组。
- `operator` 可以是 `In` 或 `NotIn`。


**更多示例**

一种用法是监控来自 `/usr/sbin/sshd` 及其子进程、写入 `stdin/stdout/stderr` 的所有 `sys_write` 系统调用。

这样就能监控不同用户在不同 SSH 会话中写入控制台的内容。这里的 `matchBinaries` 选择器如下。
```yaml
- matchBinaries:
  - operator: "In"
    values:
    - "/usr/sbin/sshd"
    followChildren: true
```

完整的 `kprobe` 调用如下。
```yaml
- call: "sys_write"
  syscall: true
  args:
  - index: 0
    type: "int"
  - index: 1
    type: "char_buf"
    sizeFromArgIndex: 2
  - index: 2
    type: "size_t"
  selectors:
  # match to /sbin/sshd
  - matchBinaries:
    - operator: "In"
      values:
      - "/usr/sbin/sshd"
      followChildren: true
  # match to stdin/stdout/stderr
    matchArgs:
    - index: 0
      operator: "Equal"
      values:
      - "1"
      - "2"
      - "3"
```


### 带 shebang 的脚本 {#scripts-with-shebangs}

{{< caution >}}
`matchBinaries` 匹配的是解释器路径。
{{< /caution >}}

执行带 shebang（例如 `#!/usr/bin/python3`）的脚本时，Linux 会运行解释器，并把脚本作为参数传给它。目前 `matchBinaries` 按解释器路径（例如 `/usr/bin/python3`）筛选，因此脚本名称（例如 `/opt/scripts/my_script.py`）无法作为匹配目标。

下列写法无法匹配。

```yaml
- matchBinaries:
  - operator: "In"
    values:
    - "/opt/scripts/my_script.py"
```

按下列方式匹配解释器。

```yaml
- matchBinaries:
  - operator: "In"
    values:
    - "/usr/bin/python3"
```

## 父进程二进制文件筛选 {#parent-binaries-filter}

{{< warning >}}
`matchParentBinaries` 选择器只有在启用 `parents_map` BPF 映射（选项 `--parents-map-enabled`）后才能使用。这会带来额外的内存开销。
{{< /warning >}}

父进程二进制文件筛选通过 `matchParentBinaries` 字段配置。用法类似 `matchBinaries`，筛选时依据当前进程的父进程二进制文件路径。下例只在从 `zsh`、`bash` 或 `sh` 等交互式 Shell 中执行 `cat` 时匹配。

```yaml
- matchParentBinaries:
  - operator: "In"
    values:
    - "/usr/bin/bash"
    - "/usr/bin/sh"
    - "/usr/bin/zsh"
  matchBinaries:
  - operator: "In"
    values:
    - "/usr/bin/cat"
```

`matchParentBinaries` 支持以下操作符。
- `In`
- `NotIn`
- `Prefix`
- `NotPrefix`
- `Postfix`
- `NotPostfix`

`values` 字段必须是字符串映射。

### 跟踪子进程 {#follow-children-1}

将 `followChildren` 设为 `true`，可以让 `matchParentBinaries` 筛选条件同时匹配符合条件的父进程的后代进程。

```yaml
- matchParentBinaries:
  - operator: "In"
    values:
    - "/usr/bin/bash"
    followChildren: true
```

如果某个进程的父进程或任意一级祖先进程是 `bash`，它就符合此策略。

使用 `followChildren` 时有以下限制。
- 无法匹配策略安装前已创建的子进程。
- `followChildren: true` 的 `matchParentBinaries` 配置最多可有 64 组。
- 仅支持 `In/NotIn` 操作符。

## 命名空间筛选 {#namespaces-filter}

在 `matchNamespaces` 字段下按 Linux 命名空间筛选调用。可以指定命名空间的 inode，也可以使用特殊关键字 `host_ns`，详见下例和相关说明。

语法示例如下。
```yaml
- matchNamespaces:
  - namespace: Pid
    operator: In
    values:
    - "4026531836"
    - "4026531835"
```

当 `Pid` 命名空间是 `4026531836` 或 `4026531835` 时匹配。

- `namespace` 可为 `Uts`、`Ipc`、`Mnt`、`Pid`、`PidForChildren`、`Net`、`Cgroup` 或 `User`。Linux 5.6 及以上还支持 `Time` 和 `TimeForChildren`。
- `operator` 可取 `In` 或 `NotIn`。
- `values` 可以是原始数值（例如由 `lsns` 获取），也可以是 `"host_ns"`。后者会自动转换为对应的值。

**限制**

1. 每个 `namespace` 最多可以设置 4 个 `values` 条目，其中可同时包含数值和 `host_ns`。
2. Linux 内核低于 5.3 时，`matchNamespaces` 最多支持 4 个 `namespace` 条目。Linux 5.3 及以上最多支持 10 个，即现代内核提供的命名空间类型上限。

**更多示例**

可以设置多个命名空间筛选条件。
```yaml
selectors:
- matchNamespaces:
  - namespace: Pid
    operator: In
    values:
    - "4026531836"
    - "4026531835"
  - namespace: Mnt
    operator: In
    values:
    - "4026531833"
    - "4026531834"
```
当 `Pid` 命名空间是 `4026531836` 或 `4026531835`，并且 `Mnt` 命名空间是 `4026531833` 或 `4026531834` 时匹配。


**用例**

> 如果 `/bin/cat` 打开 `/etc/shadow`，
> 且可以访问宿主机的 `Net` 或 `Mnt` 命名空间，则生成 kprobe 事件。

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "example_ns_1"
spec:
  kprobes:
    - call: "fd_install"
      syscall: false
      args:
        - index: 0
          type: int
        - index: 1
          type: "file"
      selectors:
        - matchBinaries:
          - operator: "In"
            values:
            - "/bin/cat"
          matchArgs:
          - index: 1
            operator: "Equal"
            values:
            - "/etc/shadow"
          matchNamespaces:
          - namespace: Mnt
            operator: In
            values:
            - "host_ns"
        - matchBinaries:
          - operator: "In"
            values:
            - "/bin/cat"
          matchArgs:
          - index: 1
            operator: "Equal"
            values:
            - "/etc/shadow"
          matchNamespaces:
          - namespace: Net
            operator: In
            values:
            - "host_ns"
```

此例有 2 个选择器。注意，每个选择器都以 `-` 开头。

选择器 1
```yaml
        - matchBinaries:
          - operator: "In"
            values:
            - "/bin/cat"
          matchArgs:
          - index: 1
            operator: "Equal"
            values:
            - "/etc/shadow"
          matchNamespaces:
          - namespace: Mnt
            operator: In
            values:
            - "host_ns"
```
选择器 2
```yaml
        - matchBinaries:
          - operator: "In"
            values:
            - "/bin/cat"
          matchArgs:
          - index: 1
            operator: "Equal"
            values:
            - "/etc/shadow"
          matchNamespaces:
          - namespace: Net
            operator: In
            values:
            - "host_ns"
```

此处的匹配逻辑为“选择器 1 或选择器 2”。每个选择器均包含三个筛选条件（`matchBinaries`、`matchArgs` 和 `matchNamespaces`），其中的参数各不相同。在筛选条件开头添加 `-` 会创建新选择器。

所以上一条 CRD 实例的匹配条件如下。

`[`binary == /bin/cat `AND` arg1 == /etc/shadow `AND` MntNs == host`]` `OR` `[`binary == /bin/cat `AND` arg1 == /etc/shadow `AND` NetNs is host`]`

可按下列方式调整上例。

> 如果 `/bin/cat` 打开 `/etc/shadow`，
> 且可以访问宿主机的 `Net` 和 `Mnt` 命名空间，则生成 kprobe 事件。

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "example_ns_2"
spec:
  kprobes:
    - call: "fd_install"
      syscall: false
      args:
        - index: 0
          type: int
        - index: 1
          type: "file"
      selectors:
        - matchBinaries:
          - operator: "In"
            values:
            - "/bin/cat"
          matchArgs:
          - index: 1
            operator: "Equal"
            values:
            - "/etc/shadow"
          matchNamespaces:
          - namespace: Mnt
            operator: In
            values:
            - "host_ns"
          - namespace: Net
            operator: In
            values:
            - "host_ns"
```

这里使用单个选择器。此 CRD 实例的匹配条件如下。

`[`binary == /bin/cat `AND` arg1 == /etc/shadow `AND` `(`MntNs == host `AND` NetNs == host`)` `]`

## 能力筛选 {#capabilities-filter}

在 `matchCapabilities` 字段下，可以按指定能力集合中的 Linux 能力筛选调用。

语法示例如下。
```yaml
- matchCapabilities:
  - type: Effective
    operator: In
    values:
    - "CAP_CHOWN"
    - "CAP_NET_RAW"
```

如果 `Effective` 能力集合包含 `CAP_CHOWN` 或 `CAP_NET_RAW`，则匹配。

- `type` 可取 `Effective`、`Inheritable` 或 `Permitted`。
- `operator` 可取 `In` 或 `NotIn`。
- `values` 支持任何已受支持的能力。完整列表位于 `/usr/include/linux/capability.h`。

**限制**

1. `values` 支持任意数量的能力条目。
2. `matchCapabilities` 下只能指定一个 `type` 字段。

## 命名空间变化筛选 {#namespace-changes-filter}

在 `matchNamespaceChanges` 字段下，可以筛选会改变 Linux 命名空间的调用。它适合跟踪新命名空间内执行的代码，也可检测伴随命名空间变化的容器逃逸。

例如，非特权进程创建新的用户命名空间后，会在其中获得完整权限。进程在该命名空间内就能执行一些原本只有特权 root 用户才能执行的操作。此筛选条件适合跟踪命名空间创建，因为不受信任的进程可能滥用这一机制。

为了跟踪变化，Tetragon 会在 `process_exec` 发生时记录进程所在的命名空间。处理带有 `matchNamespaceChanges` 筛选条件的事件时，Tetragon 会将记录与事件发生时的命名空间比较。

```yaml
matchNamespaceChanges:
- operator: In
  values:
  - "Mnt"
```

可以通过 `unshare` 创建测试命名空间来验证此功能。`nsenter` 在宿主机命名空间内运行进程时，同样可能触发变化事件。

## 能力变化筛选 {#capability-changes-filter}

在 `matchCapabilityChanges` 字段下，可以筛选改变 Linux 能力的调用。

为了跟踪变化，Tetragon 会在 `process_exec` 发生时记录进程能力。处理带有 `matchCapabilityChanges` 筛选条件的事件时，Tetragon 会将记录与事件发生时的能力比较。

```yaml
matchCapabilityChanges:
- type: Effective
  operator: In
  isNamespaceCapability: false
  values:
  - "CAP_SETUID"
```

可参阅这一功能的[演示示例](https://github.com/cilium/tetragon/blob/main/examples/tracingpolicy/fd_install_cap_changes.yaml)。

## 工作负载筛选 {#workloads-filter}

在 `matchWorkloads` 字段下，可以按 Kubernetes 工作负载筛选。用户可在 `matchWorkloads` 中定义 `hostSelector`、`podSelector` 和 `containerSelector`。

其工作方式与 `spec.hostSelector`、`spec.podSelector` 和 `spec.containerSelector` 等全局工作负载选择器类似。详见[筛选语义]({{< ref "/docs/concepts/tracing-policy/k8s-filtering/#filtering-semantics" >}})。

与全局工作负载选择器一样，在 Kubernetes 之外加载含 `matchWorkloads` 的追踪策略会失败。

下例匹配宿主机工作负载和 `kube-system` 命名空间中的 Pod。

```yaml
matchWorkloads:
  hostSelector: {}
  podSelector:
    matchExpressions:
    - key: "k8s:io.kubernetes.pod.namespace"
      operator: In
      values:
      - "kube-system"
```

## matchCEL

`matchCEL` 选择器支持在内核中求值的 [CEL](https://cel.dev/overview/cel-overview) 筛选表达式。

下面是一条示例策略。

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-lseek"
spec:
  kprobes:
  - call: "sys_lseek"
    syscall: true
    data:
    - source: current_task
      index: 0
      type: int
      resolve: pid
    args:
    - index: 2
      type: "int"
      label: "whence"
    - index: 0
      type: "int"
      label: "fd"
    selectors:
    - matchActions:
      - action: Post
      MatchCel:
        expr: "arg1 == int32(-1) && data0 == arg0 + int32(42)"
```

`args:` 数组中指定的参数可以通过 CEL 表达式中的 `argX` 引用，其中 `X` 是该参数在数组中从 0 开始计数的索引。`data:` 列表中的数据项也采用同样的规则。

在上例中，标记为 `whence` 的参数是 `arg0`，标记为 `fd` 的参数是 `arg1`，进程的 PID 是 `data0`。

可以通过以下方式触发策略。
```shell-session
python3 -c "import os; os.lseek(-1, 0, os.getpid() - 42)"
```

`MatchCEL` 目前支持以下操作。
* 加法（`+`）、减法（`-`）、乘法（`*`）和除法（`/`）
* 逻辑与（`&&`）、逻辑或（`||`）和逻辑非（`!`）
* 比较操作符（`==`、`!=`、`<`、`<=`、`>`、`>=`）
* 转换为 32 位整数（`int32()`、`uint32()`）
* 按位运算（`and()`、`or()`、`xor()`、`not()`、`lsh()`、`rsh()`）
* 在主机字节序与网络字节序之间转换。`uint16` 使用 `htons()` 和 `ntohs()`，`uint32` 使用 `htonl()` 和 `ntohl()`，`uint64` 使用 `htonll()` 和 `ntohll()`。例如，`ntohs(arg0) == uint16(80u)` 匹配以网络字节序存储的端口。

移位运算（`lsh()`、`rsh()`）会根据操作数的位宽掩码处理移位量，相当于用移位量对操作数位宽取模。

例如，`lsh(uint8(16u), uint8(9u))` 与 `lsh(uint8(16u), uint8(1u))` 等价。因为使用 `uint8` 位宽减 1 得到掩码 7，有 `9 & 7 = 1`，也可按位宽取模得到 `9 % 8 = 1`。

## matchUserCallers

`matchUserCallers` 选择器可按挂钩函数的用户空间调用栈筛选。

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-caller"
spec:
  uprobes:
  - path: test
    symbols:
    - "func2"
    selectors:
    - matchUserCallers:
      - depth: "2"
        symbol: "main"
```

在此示例策略中，只有当 `func2` 函数的用户空间调用栈在深度 2 处包含符号 `main` 时，`uprobe` 才会触发。下面的调用栈可匹配该选择器。

```plaintext
func2 <-- 0 (uprobe)
func1 <-- 1
main  <-- 2
```

也可以用调用方函数的 `startRange` 和 `endRange` 指定范围。其值必须是从可执行文件或共享对象开头计算的偏移量。可以定义 `symbol`，也可以同时定义 `startRange` 和 `endRange`，两种方式互斥。

如果调用方函数与挂钩函数位于不同的二进制文件中，可以用 `path` 指定调用方的二进制文件路径。

`depth` 可取 1 到 15。深度未知时，可把 `depth` 设为 `"any"`，在调用栈的前 15 个栈帧中查找调用方。

`matchUserCallers` 最多可包含 5 个条目。所有条目都匹配时，选择器才算匹配。

**限制**
1. 调用栈中涉及的二进制文件及所有链接库都必须启用帧指针。
2. `matchUserCallers` 选择器仅支持 `uprobes`。
3. 在 amd64 平台上，要匹配直接调用方，需要内核包含提交 [`cfa7f3d2c526`（perf,x86：避免 uprobe 捕获的栈回溯缺少调用方地址）](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=cfa7f3d2c526c224a6271cc78a4a27a0de06f4f0)（内核版本至少为 6.12）。若二进制文件启用了 CFI，编译内核时还必须启用 `CONFIG_X86_KERNEL_IBT`。缺少该提交时，`depth` 可以设为 `any`，但无法匹配直接调用方。
4. arm64 不支持将 `depth` 设为 1 来匹配直接调用方。`depth` 可以设为 `any`，但无法匹配直接调用方。
5. 要支持第一个 note 节中缺少 buildID 的二进制文件，需要内核版本至少为 5.9。

## matchStates

将 `matchStates` 字段与 `UpdateState` 操作配合使用，可定义有状态策略。在 `matchStates` 中引用状态前，须先在 TracingPolicy 对象的 `spec.state` 字段中声明状态。

状态不存在时，只匹配 `NotEqual` 等取反操作符。

下例用诱饵密钥检测可疑活动后触发策略的干预动作，例如访问 `/run/secrets/` 中的所有文件。标签为 `app: canary-demo` 的 Pod 打开 `/run/secrets/decoy-key` 时，`canary` 会设为 `1`。同一节点上，匹配的 Pod 随后发出的 `connect(2)` 调用将被拒绝，并收到 `EPERM`，以阻碍密钥外泄。

通过 `matchActions` 设置和删除状态的详细信息，见 [UpdateState 操作](#updatestate-action)。

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "canary-block-connect"
spec:
  podSelector:
    matchLabels:
      app: "canary-demo"
  state:
  - name: "canary"
  kprobes:
  - call: "security_file_open"
    syscall: false
    args:
    - index: 0
      type: "file"
    selectors:
    - matchArgs:
      - index: 0
        operator: Equal
        values:
        - "/run/secrets/decoy-key"
      matchActions:
      - action: UpdateState
        state:
          name: "canary"
          operator: Set
          value: "1"
      - action: Post
  - call: "sys_connect"
    syscall: true
    selectors:
    - matchStates:
      - name: "canary"
        operator: Equal
        value: "1"
      matchActions:
      - action: Override
        argError: -1
```

{{< caution >}}
此示例仅供演示，仍有明显的覆盖缺口。
{{< /caution >}}

`matchStates` 目前支持 `Equal` 和 `NotEqual` 操作符。

`value` 支持 `u64` 整数。

## 操作筛选 {#actions-filter}

在 `matchActions` 下定义选择器匹配后要执行的操作列表。当前支持以下 `action` 类型。
- [Sigkill 操作](#sigkill-action)
- [Signal 操作](#signal-action)
- [Override 操作](#override-action)
- [GetUrl 操作](#geturl-action)
- [DnsLookup 操作](#dnslookup-action)
- [Post 操作](#post-action)
- [NoPost 操作](#nopost-action)
- [TrackSock 操作](#tracksock-action)
- [UntrackSock 操作](#untracksock-action)
- [Notify Enforcer 操作](#notify-enforcer-action)
- [Set 操作](#set-action)
- [UpdateState 操作](#updatestate-action)

{{< note >}}
`Sigkill`、`Override`、`Post`、`TrackSock`、`UntrackSock` 和 `UpdateState` 由内核 BPF 代码直接执行。`GetUrl` 和 `DnsLookup` 则在收到事件后于用户空间执行。
{{< /note >}}


### Sigkill 操作 {#sigkill-action}

`Sigkill` 从内核同步终止发出匹配调用的进程。下例中，如果 PID 既不是 1 也不是 0 的进程通过 `sys_write` 尝试写入 `/etc/passwd`，该进程就会终止。`kubectl exec` 会在容器的 PID 命名空间中启动一个新进程，该进程并非 PID 1 的子进程。`Sigkill` 操作需要内核支持较大的 BPF 程序，通常要求 Linux 内核版本为 5.3 或以上。

```yaml
- call: "sys_write"
  syscall: true
  args:
  - index: 0
    type: "fd"
  - index: 1
    type: "char_buf"
    sizeFromArgIndex: 2
  - index: 2
    type: "size_t"
  selectors:
  - matchPIDs:
    - operator: NotIn
      followForks: true
      isNamespacePID: true
      values:
      - 0
      - 1
    matchArgs:
    - index: 0
      operator: "Prefix"
      values:
      - "/etc/passwd"
    matchActions:
    - action: Sigkill
```

{{< caution >}}
如需使用此操作强制执行策略，请参阅[策略执行]({{<ref "/docs/concepts/enforcement" >}})。
{{< /caution >}}

### Signal 操作 {#signal-action}

`Signal` 操作向当前进程发送由 `argSig` 指定编号的信号。`Signal` 操作需要内核支持较大的 BPF 程序，通常要求 Linux 内核版本为 5.3 或以上。

下例与上面的 Sigkill 示例效果相同，这里改用 Signal 操作发送 `SIGKILL(9)` 信号。

```yaml
- call: "sys_write"
  syscall: true
  args:
  - index: 0
    type: "fd"
  - index: 1
    type: "char_buf"
    sizeFromArgIndex: 2
  - index: 2
    type: "size_t"
  selectors:
  - matchPIDs:
    - operator: NotIn
      followForks: true
      isNamespacePID: true
      values:
      - 0
      - 1
    matchArgs:
    - index: 0
      operator: "Prefix"
      values:
      - "/etc/passwd"
    matchActions:
    - action: Signal
      argSig: 9
```

{{< caution >}}
如需使用此操作强制执行策略，请参阅[策略执行]({{<ref "/docs/concepts/enforcement" >}})。
{{< /caution >}}


### Override 操作 {#override-action}

kprobe、uprobe 和 lsmhooks 的选择器都支持 Override 操作。各挂钩支持的参数不同。
| 挂钩 | 参数 |
| ------ | --------- |
| kprobe | `argError` |
| uprobe | `argError,argRegs,argNewSymbol,argNewAddr,argNewOffset` |
| lsmhooks | `argError` |

#### kprobe 和 lsmhooks 的 Override 操作 {#override-action-for-kprobe-and-lsmhooks}

`Override` 操作可修改调用的返回值。`Sigkill` 会终止发出调用的整个进程。`Override` 会替代原来受探测的函数运行，并返回 `argError` 字段指定的值。随后由处理该返回值的代码路径或用户空间进程决定是否继续执行。

例如，可以创建一个 `TracingPolicy` 来拦截 `sys_symlinkat`，每当第一个参数等于字符串 `/etc/passwd` 时让它返回 `-1`。

```yaml
kprobes:
- call: "sys_symlinkat"
  syscall: true
  args:
  - index: 0
    type: "string"
  - index: 1
    type: "int"
  - index: 2
    type: "string"
  selectors:
  - matchArgs:
    - index: 0
      operator: "Equal"
      values:
      - "/etc/passwd\0"
    matchActions:
    - action: Override
      argError: -1
```

{{< note >}}
`Override` 依赖内核的错误注入框架，只能用于编译时启用了 `CONFIG_BPF_KPROBE_OVERRIDE` 的内核。

覆盖系统调用是主要用例。其他一些内核函数也支持错误注入。这些函数在内核源码中用 `ALLOW_ERROR_INJECTION()` 标注，可通过读取 `/sys/kernel/debug/error_injection/list` 确认。

内核从 `5.7` 开始也支持覆盖 `security_` 挂钩。由于 `fmod_ret` 将返回值 `0` 解释为“调用函数”，用它覆盖 `security_` 挂钩时，`argError` 必须为非零值。
{{< /note >}}

{{< caution >}}
如果你是内核开发者，希望内核函数支持覆盖，请确保函数符合[支持错误注入的函数](https://docs.kernel.org/fault-injection/fault-injection.html#error-injectable-functions)指南。
{{< /caution >}}

#### uprobe 的 Override 操作 {#override-action-for-uprobe}

{{< warning >}}
请谨慎操作。这项功能很容易使被追踪的应用崩溃。
{{< /warning >}}

和 kprobe 类似，uprobe 的 `Override` 操作可以使用 `argError` 参数修改用户空间调用的返回值。

```yaml
uprobes:
- path: "test"
  symbols:
  - "func"
  selectors:
  - matchActions:
    - action: Override
      argError: 123
```

仅在满足以下条件时此操作才能成功。
- uprobe 附加到用户空间函数的起始位置。
- 用户空间函数通过 `call` 指令调用。
- 用户空间函数的返回类型是 `int`。
- 内核支持操作原始寄存器（6.18 及以上版本）。

也可以用对新符号的调用覆盖被追踪的符号。
```yaml
uprobes:
- path: "test"
  symbols:
  - "malloc"
  selectors:
  - matchActions:
    - action: Override
      argNewSymbol: "malloc_patched"
```

还可以指定新符号的偏移或地址。
```yaml
uprobes:
- path: "test"
  symbols:
  - "malloc"
  selectors:
  - matchActions:
    - action: Override
      argNewOffset: 0x0000115c
```

或者使用以下方式。

```yaml
uprobes:
- path: "test"
  symbols:
  - "malloc"
  selectors:
  - matchActions:
    - action: Override
      argNewAddr: 0x00001137
```

此方式有如下限制。
- uprobe 附加到用户空间函数的起始位置。
- 只能重定向一个 uprobe 符号。
- 用户空间函数通过 `call` 指令调用。
- 内核支持操作原始寄存器（6.18 及以上版本）。
- 新符号必须已经存在于二进制文件中。
- 新符号必须与原符号的签名一致。

{{< warning >}}
Tetragon 不校验最后一项，签名不一致可能使被追踪的应用崩溃。
{{< /warning >}}

可以使用 `sopath` 字段指定一个包含替代符号的共享对象。共享对象会被动态加载到被追踪的二进制程序中，对原符号的函数调用会重定向至新加载库中的符号。

{{< warning >}}
`sopath` 是实验性功能，未来可能移除。与其他 uprobe 覆盖操作一样，它也可能使被追踪的应用崩溃或行为异常。
{{< /warning >}}

在这种情况下，应将 `sopath` 指定为共享对象的路径。
```yaml
uprobes:
- path: "test"
  symbols:
  - "malloc"
  selectors:
  - matchActions:
    - action: Override
      argNewSymbol: "malloc_patched"
      sopath: "/home/test/mymalloc.so"
```

也可直接提供共享对象内符号的 `argNewAddr` 或 `argNewOffset`。

此方式有以下限制。
- uprobe 附加到用户空间函数的起始位置。
- 用户空间函数通过 `call` 指令调用。
- 内核支持操作原始寄存器（6.18 及以上版本）。
- 可执行文件必须动态链接 libc.so.6。
- libc.so.6 必须包含 libdl 并提供 `dlopen` 函数（[libc.so.6 >= 2.34](https://lists.gnu.org/archive/html/info-gnu/2021-08/msg00001.html)）。
- 不支持 Intel CET（控制流强制实施技术）和 AMD Shadow Stack（影子栈）。
- 不支持带有浮点参数的函数。
- 新符号必须与原符号的签名一致。

{{< warning >}}
Tetragon 不校验最后一项，签名不一致可能使被追踪的应用崩溃。
{{< /warning >}}

使用 `argRegs` 参数可以为指定寄存器设置任意值。

```yaml
uprobes:
- path: "test"
  symbols:
  - "func"
  data:
  - index: 0
    type: "int64"
    source: "pt_regs"
    resolve: "rdi"
  selectors:
  - matchActions:
    - action: Override
      argRegs:
      - "rax=11"
      - "rbp=(%rsp)"
      - "rip=8(%rsp)"
      - "rsp=8%rsp"
      - "rdi=cel(data0 + 1)"
```

`argRegs` 参数是字符串数组。每个字符串以目标寄存器名称开头，后接 `=` 和赋值表达式。支持以下类型。

- 常量 `rax=11`
- 寄存器 `rbp=%rsp`
- 寄存器加偏移 `rip=8%rsp`
- 解引用寄存器 `rbp=(%rsp)`
- 解引用寄存器加偏移 `rsp=8(%rsp)`
- CEL 表达式 `rdi=cel(data0 + 1)`

{{< note >}}
此接口未来可能会变更。
{{< /note >}}

CEL 表达式可构造寄存器赋值，使用多个寄存器的值并参与算术运算。支持的语法见 [matchCEL](#matchcel)，将寄存器值加载到 `dataN` 的方法见[数据筛选](#data-filter)。此处与 `matchCEL` 的一个区别是，CEL 运算必须返回有符号或无符号的 64 位整数。

整个策略中的 `cel()` 赋值与 `matchCEL` 选择器共用最多八个已编译表达式的配额。

在同一个选择器中，`Set` 操作不能写入 `Override` 操作会写入的寄存器。详见 [Set 操作](#set-action)。

### GetUrl 操作 {#geturl-action}

`GetUrl` 操作可用于远程交互，比如触发 Thinkst 金丝雀陷阱或任何通过 URL 请求触发的系统。它通过 GET 方法请求 `argUrl` 字段指定的 URL。

```yaml
matchActions:
- action: GetUrl
  argUrl: http://ebpf.io
```

### DnsLookup 操作 {#dnslookup-action}

`DnsLookup` 操作可用于远程交互，比如触发 Thinkst 金丝雀陷阱或任何通过 DNS 查询触发的系统。`argFqdn` 字段指定要查询的域名。

```yaml
matchActions:
- action: DnsLookup
  argFqdn: ebpf.io
```

### Post 操作 {#post-action}

`Post` 操作将事件从内核空间传送给用户空间的代理。默认情况下，所有 `TracingPolicy` 挂钩都会通过 `Post` 操作创建事件。以下情况会抑制事件发布。
- `matchActions` 指定了 `NoPost` 操作。
- 设置了限速参数，详见下文。

可以为 `Post` 操作指定以下参数。

#### 限速 {#rate-limiting}

`Post` 接受时间型参数 `rateLimit`，默认单位为秒，后缀 `m` 或 `h` 分别表示分钟或小时。指定此参数后，操作会检查是否在这一时间窗口内，由同一个线程以相同的待检查参数触发过相同操作。每个待检查参数只取前 40 个字节参与匹配。需要内核版本 5.3 或以上。

例如，添加下列操作及其参数，可让选择器每 5 分钟最多生成一次事件。

```yaml
matchActions:
- action: Post
  rateLimit: 5m
```

默认按线程限速，同一线程反复触发的操作才会受限。将 `rateLimitScope` 设为 `"process"` 可对整个进程的所有线程限速，设为 `"global"` 则对所有进程限速。

#### 栈回溯 {#stack-traces}

对于 kprobe，`Post` 操作支持 `kernelStackTrace` 和 `userStackTrace` 参数。任一参数设为 `true` 时，就会在挂钩点记录对应的栈回溯。uprobe 仅支持 `userStackTrace`。

例如，可以用下列 kprobe 挂钩获取 `kfree_skb_reason` 的内核栈。内核调用该函数来释放内核套接字缓冲区。

```yaml
kprobes:
  - call: kfree_skb_reason
    selectors:
    - matchActions:
      - action: Post
        kernelStackTrace: true
        userStackTrace: true
```

下列 uprobe 挂钩会在系统 C 库中的 `sleep` 被调用时记录用户空间栈。库路径可能因发行版而异。

```yaml
uprobes:
- path: /lib64/libc.so.6
  symbols:
  - sleep
  selectors:
  - matchActions:
    - action: Post
      userStackTrace: true
```

{{< caution >}}
Tetragon 默认不公开内核空间或用户空间的线性地址。启用 `--expose-stack-addresses` 标志后，输出才会包含地址。

Tetragon 代理利用自身权限读取内核符号及其地址。内核符号地址可能泄露内核地址空间布局随机化（KASLR）要隐藏的信息，因此只有特权用户才能启用此功能，以及读取含有栈回溯的事件。用户空间进程的地址同样涉及权限限制，因为栈回溯中的地址可能泄露地址空间布局随机化（ASLR）要隐藏的信息。
{{< /caution >}}

加载这些策略后，生成的事件会包含相应的 `kernel_stack_trace` 或 `user_stack_trace` 字段。输出示例如下。

```
{
  "address": "18446744072119856613",
  "offset": "5",
  "symbol": "kfree_skb_reason"
},
{
  "address": "18446744072119769755",
  "offset": "107",
  "symbol": "__sys_connect_file"
},
{
  "address": "18446744072119769989",
  "offset": "181",
  "symbol": "__sys_connect"
},
[...]
```

`address` 是内核函数地址，`offset` 是在函数机器指令内的偏移，`symbol` 是函数符号名称。

`process_kprobe` 事件的 `user_stack_trace` 字段包含用户空间栈回溯，格式如下。

```
{
  "address": "140498967885099",
  "offset": "1209643",
  "symbol": "__connect",
  "module": "/usr/lib/x86_64-linux-gnu/libc.so.6"
},
{
  "address": "140498968021470",
  "offset": "1346014",
  "symbol": "inet_pton",
  "module": "/usr/lib/x86_64-linux-gnu/libc.so.6"
},
{
  "address": "140498971185511",
  "offset": "106855",
  "module": "/usr/lib/x86_64-linux-gnu/libcurl.so.4.7.0"
},
```
`address` 是函数地址，`offset` 是从二进制模块起始位置到函数的偏移，`module` 是该地址所在二进制文件的绝对路径，`symbol` 是函数符号名称。二进制文件去除符号后，`symbol` 可能缺失。

{{< note >}}
用户栈地址的符号解析使用 `procfs`（`/proc/<pid>/maps`）中的信息。地址提取与符号解析是异步的。解析栈回溯时，进程可能已终止，`/proc/<pid>/maps` 文件也可能已经不存在。因此，运行时间极短的进程可能无法采集到用户栈回溯。

在 Linux 5.15 之前的内核上，用户栈回溯可能不完整，缺少部分条目。
{{< /note >}}

使用 `tetra getevents -o compact` 命令可获得更易读的输出。该命令默认在紧凑的事件输出中一并打印栈回溯。

```
❓ syscall /usr/bin/curl kfree_skb_reason
Kernel:
   0xffffffffa13f2de5: kfree_skb_reason+0x5
   0xffffffffa13dda9b: __sys_connect_file+0x6b
   0xffffffffa13ddb85: __sys_connect+0xb5
   0xffffffffa13ddbd8: __x64_sys_connect+0x18
   0xffffffffa1714bd8: do_syscall_64+0x58
   0xffffffffa18000e6: entry_SYSCALL_64_after_hwframe+0x6e
User space:
   0x7f878cf2752b: __connect (/usr/lib/x86_64-linux-gnu/libc.so.6+0x12752b)
   0x7f878cf489de: inet_pton (/usr/lib/x86_64-linux-gnu/libc.so.6+0x1489de)
   0x7f878d1b6167:  (/usr/lib/x86_64-linux-gnu/libcurl.so.4.7.0+0x1a167)
```

内核栈回溯的输出格式为 `"0x%x: %s+0x%x", address, symbol, offset`。用户栈回溯的输出格式为 `"0x%x: %s (%s+0x%x)", address, symbol, module, offset`。

{{< note >}}
紧凑输出会将缺失地址显示为 `0x0`。详见上面关于 `--expose-stack-addresses` 的说明。
{{< /note >}}

#### 通过 IMA 采集文件哈希 {#file-hash-collection-with-ima}

`Post` 接受 `imaHash` 参数。设为 `true`（默认为 `false`）后，LSM 事件中会加入由 Linux 完整性子系统计算的文件哈希。支持以下 LSM 挂钩。

- bprm_check_security
- bprm_committed_creds
- bprm_committing_creds
- bprm_creds_from_file
- file_ioctl
- file_lock
- file_open
- file_post_open
- file_receive
- mmap_file

首先，确认已[启用](https://tetragon.io/docs/concepts/tracing-policy/hooks/#lsm-bpf) LSM BPF。

使用以下命令确认 IMA 度量是否可用。

```shell
cat /boot/config-$(uname -r) | grep "CONFIG_IMA\|CONFIG_INTEGRITY"
```

如果系统支持 IMA 度量，输出应类似于下面的示例。

```
CONFIG_INTEGRITY=y
CONFIG_IMA=y
```

满足上述条件后，可以修改 `/etc/deault/grub` 启用 IMA 度量。

```
GRUB_CMDLINE_LINUX="lsm=integrity,bpf ima_policy=tcb"
```

然后更新 GRUB 配置并重启系统。

`ima_policy=` 定义要度量哪些文件。`tcb` 度量所有运行过的可执行文件、为执行而使用 mmap 映射的文件（例如共享库），以及所有加载的内核模块和固件。root 打开以读取的文件也会被度量。可以多次指定 `ima_policy=`，最终取各策略的并集。更多信息见 [ima_policy 文档](https://ima-doc.readthedocs.io/en/latest/ima-policy.html)。

{{< note >}}
使用 IMA 子系统和 LSM BPF 计算哈希需要内核版本至少为 5.11。在低于 6.1 的内核上，建议用 `iversion` 挂载文件系统，以便 IMA 在文件未变化时跳过哈希计算。内核从 6.1 开始默认启用 `iversion`。在内核 6.1 及以上版本中，Tetragon 可以直接计算哈希，即使系统没有启用 IMA。不过，即使文件没有变化，也会重新计算哈希。详见 `bpf_ima_file_hash` 辅助函数的实现。
{{< /note >}}

下面的 `TracingPolicy` 示例采集来自 `zsh` 和 `bash` 解释器的已执行二进制文件哈希。

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
spec:
  lsmhooks:
  - hook: "bprm_check_security"
    args:
      - index: 0
        type: "linux_binprm"
    selectors:
    - matchBinaries:
      - operator: "In"
        values:
        - "/usr/bin/zsh"
        - "/usr/bin/bash"
      matchActions:
        - action: Post
          imaHash: true
```

带文件哈希的 LSM 事件示例如下。

```json
{
  "process_lsm": {
    "process": {
        ...
    },
    "parent": {
        ...
    },
    "function_name": "bprm_check_security",
    "policy_name": "file-integrity-monitoring",
    "args": [
      {
        "linux_binprm_arg": {
          "path": "/usr/bin/grep",
          "permission": "-rwxr-xr-x"
        }
      }
    ],
    "action": "KPROBE_ACTION_POST",
    "ima_hash": "sha256:73abb4280520053564fd4917286909ba3b054598b32c9cdfaf1d733e0202cc96"
  },
}
```

`ima_hash` 字段包含哈希算法和哈希值，中间以 `:` 分隔。

使用 `tetra getevents -e PROCESS_LSM -o compact` 可以获得更易读的输出。

```
🔒 LSM     user-nix /usr/bin/zsh bprm_check_security
   /usr/bin/cat sha256:dd5526c5872cce104a80f4d4e7f787c56ab7686a5b8dedda0ba4e8b36a3c084c
🔒 LSM     user-nix /usr/bin/zsh bprm_check_security
   /usr/bin/grep sha256:73abb4280520053564fd4917286909ba3b054598b32c9cdfaf1d733e0202cc96
```

### NoPost 操作 {#nopost-action}

`NoPost` 操作可以抑制事件生成，同时依然会执行定义的全部操作。

只关心操作结果时，可使用此操作省去对应事件。

下例会覆盖针对 `"/etc/passwd"` 的 openat 系统调用，并抑制对应的事件。


```yaml
- call: "sys_openat"
  return: true
  syscall: true
  args:
  - index: 0
    type: int
  - index: 1
    type: "string"
  - index: 2
    type: "int"
  returnArg:
    index: 0
    type: "int"
  selectors:
  - matchPIDs:
    matchArgs:
    - index: 1
      operator: "Equal"
      values:
      - "/etc/passwd"
    matchActions:
    - action: Override
      argError: -2
    - action: NoPost
```

### TrackSock 操作 {#tracksock-action}

`TrackSock` 通过 BPF 映射建立套接字和进程之间的对应关系。它需要正确维护状态，详见配套的 [`UntrackSock`](#untracksock-action) 操作。

套接字追踪通常会按上文描述，针对 `sk_alloc` 的返回值进行。

套接字追踪需要内核版本至少为 5.3。

### UntrackSock 操作 {#untracksock-action}

`UntrackSock` 从函数调用获取 struct sock 指针，从 BPF 映射中删除此前由 `TrackSock` 加入的对应条目。

见下例。
```yaml
- call: "__sk_free"
  syscall: false
  args:
    - index: 0
      type: sock
  selectors:
    - matchActions:
      - action: UntrackSock
        argSock: 0
```

和 `TrackSock` 一样，在 `argSock` 下指定套接字参数的索引。
```yaml
- matchActions:
  - action: UntrackSock
    argSock: 0
```

本例中 `argSock` 为 0。每次执行 `__sk_free` 时，都会从 BPF 映射中删除 `__sk_free` 调用中 `index: 0` 参数对应的条目。
```yaml
- index: 0
  type: "sock"
```

{{< caution >}}
使用 `TrackSock` 块追踪套接字时，必须配套使用 `UntrackSock` 块，否则 BPF 映射会失去一致性。
{{< /caution >}}

套接字追踪需要内核版本至少为 5.3。

### Notify Enforcer 操作 {#notify-enforcer-action}

`NotifyEnforcer` 通知强制执行程序终止或覆盖系统调用。

此操作适用于无法用 multi kprobe 快速附加多个 kprobe 的内核。强制执行传感器通过原始系统调用追踪点，将轻量程序附加到需要终止或覆盖的系统调用上。

规范必须定义 `enforcer` 程序，指示 Tetragon 加载该程序，并将其附加到指定的系统调用。

```yaml
spec:
  enforcers:
  - calls:
    - "list:dups"
```

`syscalls` 接受系统调用列表或指向列表的 `list:XXX` 引用。

目前只允许定义一个强制执行程序。


`NotifyEnforcer` 操作接受两个参数。

```yaml
matchActions:
- action: "NotifyEnforcer"
  argError: -1
  argSig: 9
```

指定 `argError` 时，会将它传给 `bpf_override_return` 辅助函数来覆盖系统调用返回值。指定 `argSig` 时，会将它传给 `bpf_send_signal` 辅助函数发送信号。

下列规范在 `/usr/bin/bash` 调用 `sys_dup` 或 `sys_dup2` 系统调用时终止该程序。

```yaml
spec:
  lists:
  - name: "dups"
    type: "syscalls"
    values:
    - "sys_dup"
    - "sys_dup2"
  enforcers:
  - calls:
    - "list:dups"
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
      matchBinaries:
      - operator: "In"
        values:
        - "/usr/bin/bash"
      matchActions:
      - action: "NotifyEnforcer"
        argSig: 9
```

如上所述，仅当内核无法快速附加多个 kprobe（即不支持 `kprobe_multi` 链接）时，才需要配合强制执行程序使用 `NotifyEnforcer`。

如果支持 `kprobe_multi` 链接，可以将上例替换为下列规范。

```yaml
spec:
  lists:
  - name: "syscalls"
    type: "syscalls"
    values:
    - "sys_dup"
    - "sys_dup2"
  kprobes:
  - call: "list:syscalls"
    selectors:
    - matchBinaries:
      - operator: "In"
        values:
        - "/usr/bin/bash"
      matchActions:
      - action: "Sigkill"
```

### Set 操作 {#set-action}

`Set` 操作专用于 USDT 和 uprobe 探针，接受下列参数。

- `argIndex` 指定参数位置。
- `argValue` 指定要写入的值。

#### Uprobe

对于 uprobe，`Set` 操作可设置指定索引位置的参数值。参数需要满足以下条件。

- 参数必须为整数类型（`argValue` 保存 `uint64` 值）。
- 在 amd64 上，`argIndex` 取 0 到 5。在 arm64 上取 0 到 7。
- `argIndex` 指被追踪函数中的参数位置，从 0 开始计数。

策略示例如下。
```yaml
spec:
  uprobes:
  - path: my-binary
    symbols:
    - "pizza"
    selectors:
    - matchActions:
      - action: Set
        argIndex: 0
        argValue: 42
```
此策略将 `pizza()` 函数的第一个参数设为 `42`。

同一选择器内，`Set` 操作不能写入其他 `Set` 或 `Override` 操作也会写入的寄存器。此类策略会在加载时被拒绝。

`Override` 未指定 `argRegs` 或新目标时，会写入返回值寄存器。在 `arm64` 上，此寄存器为 `x0`，与 `argIndex: 0` 使用的是同一个寄存器。例如，下列策略会在 `arm64` 上被拒绝，但可在 `amd64` 上加载。

```yaml
spec:
  uprobes:
  - path: my-binary
    symbols:
    - "pizza"
    selectors:
    - matchActions:
      - action: Set
        argIndex: 0
        argValue: 42
      - action: Override
        argError: 7
```

#### USDT

对于 USDT 探针，`Set` 操作可向配置的探针参数写入一个值。参数必须满足以下条件。

- 以 `USDT deref` 参数形式存储在内存中。
- 参数大小为 4 字节。

下列命令显示二进制文件的 ELF note，其中包含定义的所有 USDT 探针。

```bash
$ readelf -n ./usdt-override
...
Displaying notes found in: .note.stapsdt
  Owner                Data size        Description
  stapsdt              0x0000003e       NT_STAPSDT (SystemTap probe descriptors)
    Provider: tetragon
    Name: test
    Location: 0x0000000000001135, Base: 0x0000000000002004, Semaphore: 0x0000000000000000
    Arguments: -4@-4(%rsp) -4@$1 -4@$2
```

- 注意，第一个参数的读取表达式 `-4@-4(%rsp)` 是 `USDT deref`。
- `-4@-4(%rsp)` 中开头的 `-4` 表示有符号的 4 字节类型。

下列 C 示例是上文 `usdt-override` 的源代码。它定义了带有三个参数的 USDT 探针，其中第一个参数符合 USDT 返回值条件。

```c
int main(int argc, char **argv)
{
    volatile int ret = 0;
    int arg_1, arg_2;

    ...

    USDT(tetragon, test, ret, arg_1, arg_2);

    if (ret)
        return -1;

    ...

```

`ret` 变量使用了 `volatile`，确保 USDT 探针通过内存解引用访问它。

接下来，可以用下列 Tetragon 策略追踪此 USDT 探针，并在执行 `Set` 操作时将输出参数强制设为 `1`。


```yaml
spec:
  usdts:
  - path: ".../usdt-override"
    provider: "tetragon"
    name: "test"
    args:
    - index: 0
      type: "int32"
    - index: 1
      type: "int32"
    - index: 2
      type: "int32"
    selectors:
      - matchActions:
        - action: Set
          argIndex: 0
          argValue: 1
```

### UpdateState 操作 {#updatestate-action}

使用 `UpdateState` 操作设置或删除 TracingPolicy 对象中 `spec.state` 字段声明的状态。在操作的 `state` 对象中，通过 `name` 引用已声明的状态，并以 `operator` 选择具体操作。

`Set` 操作符给状态赋予一个无符号 64 位整数。

```yaml
matchActions:
- action: UpdateState
  state:
    name: "deny_open"
    operator: Set
    value: "1"
```

`Delete` 操作符删除状态。

```yaml
matchActions:
- action: UpdateState
  state:
    name: "deny_open"
    operator: Delete
```

`Set` 操作符要求提供 `value`，`Delete` 操作符则不接受该字段。

{{< caution >}}
Tetragon 对每个状态的更新都是原子的。多个探针并发更新同一状态时，更新顺序没有保证。

此外，在某个探针完成 `matchStates` 求值并尝试更新状态之前，另一探针可能已经修改了状态。
{{< /caution >}}

## 选择器语义 {#selector-semantics}

`CiliumTracingPolicy` 的 `selector` 语义遵循 Kubernetes 标准语义，以及 Cilium 用于统一策略定义的原则。

下面通过一个示例深入说明其结构和匹配逻辑。
```yaml
selectors:
- matchPIDs:
  - operator: In
    followForks: true
    values:
    - pid1
    - pid2
    - pid3
  matchArgs:
  - index: 0
    operator: "Equal"
    values:
    - fdString1
```

在上述 YAML 中，`matchPIDs` 与 `matchArgs` 通过逻辑与 `AND` 组合，得到如下表达式。
```yaml
(pid in {pid1, pid2, pid3} AND arg0=fdstring1)
```

### 多个值 {#multiple-values}

提供多个值时，对它们应用逻辑或 `OR`。如果 `matchPIDs` 选择器有多个候选值，只要给定 PID 与 `pid1`、`pid2` 或 `pid3` 之一匹配，就接受该事件。
```yaml
pid==pid1 OR pid==pid2 OR pid==pid3
```

例如，可以用下列方式筛选来自容器初始化进程和 Pod 主进程之外、试图读取 `/etc/passwd` 文件的 `sys_read()` 系统调用。
```yaml
selectors:
- matchPIDs:
  - operator: NotIn
    followForks: true
    values:
    - 0
    - 1
  matchArgs:
  - index: 0
    operator: "Equal"
    values:
    - "/etc/passwd"
```

同样，可以在 `matchArgs` 选择器下指定多个值。
```yaml
(pid in {pid1, pid2, pid3} AND arg0={fdstring1, fdstring2})
```
只要值符合 `fdstring1` 或 `fdstring2`，即 `(string==fdstring1 OR string==fdstring2)`，就接受该事件。

例如，可以监控访问 `/etc/passwd` 或 `/etc/shadow` 的 `sys_read()` 系统调用。
```yaml
selectors:
- matchPIDs:
  - operator: NotIn
    followForks: true
    values:
    - 0
    - 1
  matchArgs:
  - index: 0
    operator: "Equal"
    values:
    - "/etc/passwd"
    - "/etc/shadow"
```

### 多个操作符 {#multiple-operators}

`matchPIDs` 或 `matchArgs` 支持配置多个操作符时，各条件按逻辑与 `AND` 组合。以下是在 `matchPIDs` 下使用多个操作符的示例。

```yaml
selectors:
  - matchPIDs:
    - operator: In
      followForks: true
      values:
      - pid1
    - operator: NotIn
      followForks: true
      values:
      - pid2
```
在 BPF 侧会得到以下表达式。
```yaml
(pid == 0[following forks]) && (pid != 1[following forks])
```

下面是包含多个 `matchArgs` 条目的示例。
```yaml
selectors:
- matchPIDs:
  - operator: In
    followForks: true
    values:
    - pid1
    - pid2
    - pid3
  matchArgs:
  - index: 0
    operator: "Equal"
    values:
    - 1
  - index: 2
    operator: "lt"
    values:
    - 500
```

在 BPF 侧会得到以下表达式。
```yaml
(pid in {pid1, pid2, pid3} AND arg0=1 AND arg2 < 500)
```

#### 操作符类型 {#operator-types}

各筛选字段支持的操作符类型不同。`matchArgs` 支持以下操作符。

* Equal
* NotEqual
* Prefix
* Postfix
* Mask
* GreaterThan（又称 GT）
* LessThan（又称 LT）
* SPort 匹配源端口
* NotSPort 排除源端口
* SPortPriv 匹配特权源端口（0–1023）
* NotSPortPriv 匹配 0–1023 以外的源端口
* DPort 匹配目标端口
* NotDPort 排除目标端口
* DPortPriv 匹配特权目标端口（0–1023）
* NotDPortPriv 匹配 0–1023 以外的目标端口
* SAddr 匹配源地址，支持 IPv4/IPv6 地址或 IPv4/IPv6 CIDR，例如 1.2.3.4/24 或 2a1:56::1/128
* NotSAddr 排除源地址
* DAddr 匹配目标地址
* NotDAddr 排除目标地址
* Protocol
* Family
* State
* InRange 匹配区间内的值
* NotInRange 匹配区间外的值
* SubString 匹配子字符串（需要 6.17 及以上版本和 `bpf_strnstr` kfunc）
* SubStringIgnoreCase 匹配子字符串，忽略大小写（需要 6.19 及以上版本和 `bpf_strncasestr` kfunc）

`Equal` 和 `NotEqual` 用于检查系统调用的指定参数是否等于自定义资源（CR）中定义的值。

例如，下列 YAML 片段会在索引 0 处的参数等于 `/etc/passwd` 时匹配。

```yaml
      matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "/etc/passwd"
```

`Equal` 和 `NotEqual` 都是集合操作。指定多个值时，`Equal` 以逻辑或 `OR` 组合各条件，`NotEqual` 以逻辑与 `AND` 组合各条件。

例如，用 `Equal` 时，下列 YAML 片段会在索引 0 处的参数属于集合 `{arg0, arg1, arg2}` 时匹配。
```yaml
matchArgs:
- index: 0
  operator: "Equal"
  values:
  - "arg0"
  - "arg1"
  - "arg2"
```
上述条件在内核中按下列表达式执行。
```yaml
arg == arg0 OR arg == arg1 OR arg == arg2
```

用 `NotEqual` 时，下列 YAML 片段会在索引 0 处的参数不属于集合 `{arg0, arg1}` 时匹配。
```yaml
matchArgs:
- index: 0
  operator: "NotEqual"
  values:
  - "arg0"
  - "arg1"
```
上述条件在内核中按下列表达式执行。
```yaml
arg != arg0 AND arg != arg1
```

`Mask` 对参数值和定义的值执行按位与操作。参数必须使用受支持的值类型之一。

例如，下列 YAML 片段检查第二个参数的第 1 和第 9 位（`0x200`）。也可以使用单个值 `0x201`。

```yaml
matchArgs:
- index: 2
  operator: "Mask"
  values:
  - 1
  - 0x200
```

上述条件在内核中按下列表达式执行。
```yaml
arg & 1 OR arg & 0x200
```

值可用十六进制（前缀 `0x`）、八进制（前缀 `0`）或十进制（无前缀）表示。

`Prefix` 检查指定参数是否以定义值开头，`Postfix` 检查参数是否以定义值结尾。

端口、地址和协议操作符适用于 sock、skb、sockaddr 和 socket 类型。端口操作符接受 `min:max` 格式的端口范围或单个端口列表。地址操作符接受 IPv4/IPv6 CIDR 范围或单个地址列表。

`Protocol` 操作符接受用于匹配的整数值或等价的 IPPROTO_ 枚举。例如，UDP 可表示为 `IPPROTO_UDP` 或 17，TCP 可表示为 `IPPROTO_TCP` 或 6。

`Family` 操作符接受用于匹配的整数值或等价的 AF_ 枚举。例如，IPv4 可表示为 `AF_INET` 或 2，IPv6 可表示为 `AF_INET6` 或 10。

`State` 操作符接受用于匹配的整数值或等价的 TCP_ 枚举。例如，已建立连接的套接字可用 `TCP_ESTABLISHED` 或 1 匹配，已关闭的套接字可用 `TCP_CLOSE` 或 7 匹配。

`InRange` 和 `NotInRange` 分别匹配指定范围内和范围外的整数值。用 `:` 分隔最小值和最大值，范围包含这两个端点。

例如，下列 YAML 片段匹配除 `1,2,3,4 or 5` 以外的所有值。

```yaml
matchArgs:
- index: 2
  operator: "NotInRange"
  values:
  - 1:5
```

`matchPIDs` 支持以下操作符。

* In
* NotIn

`In` 和 `NotIn` 检查系统调用的 PID 是否位于自定义资源的 `values` 列表中。两者都是集合操作。指定多个值时，`In` 以逻辑或 `OR` 组合各条件，`NotIn` 以逻辑与 `AND` 组合各条件。

例如，使用 `In` 时，若某个系统调用的 PID 属于 `{0, 1}`，下列 YAML 片段就会匹配。
```yaml
- matchPIDs:
  - operator: In
    followForks: true
    isNamespacePID: true
    values:
    - 0
    - 1
```
上述条件在内核中按下列表达式执行。
```yaml
pid == 0 OR pid == 1
```

例如，使用 `NotIn` 时，若某个系统调用的 PID 不属于 `{0, 1}`，下列 YAML 片段就会匹配。
```yaml
- matchPIDs:
  - operator: NotIn
    followForks: true
    isNamespacePID: true
    values:
    - 0
    - 1
```
上述条件在内核中按下列表达式执行。
```yaml
pid != 0 AND pid != 1
```

`matchBinaries` 支持以下操作符。

* In

`In` 操作符检查发起系统调用的二进制文件名称是否在指定的 `values` 列表中。例如，如果某个系统调用对应的二进制文件名称在 `{binary0, binary1, binary2}` 中，下列 YAML 片段就会匹配。

```yaml
- matchBinaries:
  - operator: "In"
    values:
    - "binary0"
    - "binary1"
    - "binary2"
```

### 多个选择器 {#multiple-selectors}

配置多个选择器时，以逻辑或 `OR` 组合它们。
```yaml
selectors:
- matchPIDs:
  - operator: In
    followForks: true
    values:
    - pid1
    - pid2
    - pid3
  matchArgs:
  - index: 0
    operator: "Equal"
    values:
    - 1
  - index: 2
    operator: "lt"
    values:
    -  500
- matchPIDs:
  - operator: In
    followForks: true
    values:
    - pid1
    - pid2
    - pid3
  matchArgs:
  - index: 0
    operator: "Equal"
    values:
    - 2
```

上述条件在内核中按下列表达式执行。
```yaml
(pid in {pid1, pid2, pid3} AND arg0=1 AND arg2 < 500) OR
(pid in {pid1, pid2, pid3} AND arg0=2)
```

### 限制 {#limitations}

BPF 程序必须有明确的执行上限，因此需要限制选择器数量。

- 最多有 5 个选择器。
- 每个选择器最多匹配 4 个 PID 值。
- 每个选择器最多有 5 个 MatchArgs，每个索引可用一个。
- 每个 MatchArgs 最多匹配 4 个参数值，例如使用 `Equal`、`NotEqual`、`GT`、`LT` 等操作符时。
- 文件匹配值（使用 `fd` 或 `file` 参数）在内核 ≥ 5.3 上最多支持 8 个，在内核 < 5.3 上最多支持 2 个。
- 字符串前缀最长 256 个字符。
- 字符串后缀在内核 ≥ 5.3 上最长 127 个字符，在内核 < 5.3 上最长 87 个字符。

对于较大的取值集合，可考虑用 `InMap` 或 `NotInMap` 把取值存入 BPF 映射。集合大小只受可用内存限制。

{{< caution >}}
`InMap` 和 `NotInMap` 也支持 `InRange` 使用的范围表示法。不过，它们会将范围内的值逐个加入映射，因此更耗内存。范围较大时，优先使用 `InRange`。
{{< /caution >}}


## 返回操作筛选 {#return-actions-filter}

返回操作筛选是返回值选择器匹配时执行的一组操作。操作定义在 `matchReturnActions` 下，目前支持[操作筛选](#actions-filter)中的所有 `action` 类型。

`matchReturnArgs` 和 `matchReturnActions` 要求设置 `return: true`。如果挂钩没有返回探针，使用这两个字段会导致策略无法加载。只有 kprobe、fentry 和 uprobe 支持这些字段。LSM 挂钩、追踪点和 USDT 会拒绝它们。

挂钩含有返回探针时，每个选择器的筛选条件会在两处检查。调用函数时检查其入口条件，例如 `matchArgs` 或 `matchBinaries`，函数返回时检查 `matchReturnArgs`。

- 函数调用时，执行首个符合入口筛选条件的选择器的 `matchActions`。此时返回值未知，直到函数返回才能确定带有 `matchReturnArgs` 的选择器是否是首个匹配项。因此，同一个挂钩不能同时使用 `matchActions` 与 `matchReturnArgs`，即使两者位于不同的选择器中。依赖返回值的操作应使用 `matchReturnActions`。
- 函数返回时，执行首个同时符合入口筛选条件和 `matchReturnArgs` 的选择器的 `matchReturnActions`。入口筛选条件不匹配的选择器在返回时不会使用。

对于 kprobe 和 fentry，`matchReturnActions` 中的 `Override` 会被拒绝。返回探针运行时函数已经返回，无法实施覆盖。请在 `matchActions` 中使用 `Override`。

对于 uprobe，`matchReturnActions` 中的 `Override` 会在返回筛选条件匹配后，用 `argError` 替换返回值。它保留调用方的指令指针和栈，并要求内核支持更改 uprobe 寄存器。在返回时执行的 Override 只支持 `argError`。寄存器赋值和函数重定向选项会被拒绝。例如，下列选择器会在返回的字符串恰好为 `"*"` 时，将返回指针置为 NULL。

```yaml
return: true
returnArg:
  index: 0
  type: string
selectors:
- matchReturnArgs:
  - index: 0
    operator: Equal
    values: ["*"]
  matchReturnActions:
  - action: Override
    argError: 0
```

对于 uprobe，`matchActions` 中的 `Override` 不能和 `return: true` 一起使用。它会跳过函数的其余部分，导致返回探针无法运行，也不会发布事件。请在 `matchReturnActions` 中使用 `Override`。
