---
title: "gRPC API"
description: >
  本参考文档根据 Protocol Buffers 规范生成，
  介绍 Tetragon 的 gRPC API。
weight: 3
---

{{< comment >}}
本页由 github.io/cilium/tetragon/api/export-doc.sh 生成，
请勿直接编辑。
{{< /comment >}}

Tetragon API 是独立的 Go 模块，位于 Tetragon 仓库的
[api](https://github.com/cilium/tetragon/tree/main/api) 目录下。
此 API 的第 1 版定义在
[github.com/cilium/tetragon/api/v1/tetragon](https://github.com/cilium/tetragon/tree/main/api/v1/tetragon) 中。

## tetragon/bpf.proto

<a name="tetragon-BpfCmd"></a>

### BpfCmd

| 名称 | 编号 | 说明 |
| ---- | ------ | ----------- |
| BPF_MAP_CREATE | 0 | 创建映射并返回指向该映射的文件描述符。 |
| BPF_MAP_LOOKUP_ELEM | 1 | 在文件描述符 `map_fd` 指向的映射中查找具有指定键的元素。 |
| BPF_MAP_UPDATE_ELEM | 2 | 在指定映射中创建或更新元素（键值对）。 |
| BPF_MAP_DELETE_ELEM | 3 | 按键查找并删除指定映射中的元素。 |
| BPF_MAP_GET_NEXT_KEY | 4 | 在指定映射中按键查找元素并返回下一个元素的键，可用于遍历映射中的所有元素。 |
| BPF_PROG_LOAD | 5 | 验证并加载 eBPF 程序，返回与该程序关联的新文件描述符。 |
| BPF_OBJ_PIN | 6 | 将 `bpf_fd` 指向的 eBPF 程序或映射固定到文件系统的指定路径。 |
| BPF_OBJ_GET | 7 | 为固定在指定路径的 eBPF 对象打开文件描述符。 |
| BPF_PROG_ATTACH | 8 | 在 `attach_type` 指定的挂钩上，将 eBPF 程序附加到 `target_fd`。 |
| BPF_PROG_DETACH | 9 | 从 `attach_type` 指定的挂钩上分离与 `target_fd` 关联的 eBPF 程序。 |
| BPF_PROG_TEST_RUN | 10 | 以给定的程序上下文 `ctx_in` 和数据 `data_in`，重复运行与 `prog_fd` 关联的 eBPF 程序。返回修改后的程序上下文 `ctx_out`、数据 `data_out`（例如数据包）、执行结果 `retval` 以及测试耗时。 |
| BPF_PROG_GET_NEXT_ID | 11 | 获取当前已加载到内核的下一个 eBPF 程序。 |
| BPF_MAP_GET_NEXT_ID | 12 | 获取当前已加载到内核的下一个 eBPF 映射。 |
| BPF_PROG_GET_FD_BY_ID | 13 | 为 `prog_id` 对应的 eBPF 程序打开文件描述符。 |
| BPF_MAP_GET_FD_BY_ID | 14 | 为 `map_id` 对应的 eBPF 映射打开文件描述符。 |
| BPF_OBJ_GET_INFO_BY_FD | 15 | 获取 `bpf_fd` 对应的 eBPF 对象的信息。 |
| BPF_PROG_QUERY | 16 | 获取与 `attach_type` 指定的挂钩关联的 eBPF 程序的信息。 |
| BPF_RAW_TRACEPOINT_OPEN | 17 | 将 eBPF 程序附加到名为 *name* 的追踪点，从而访问该追踪点的原始内核参数。 |
| BPF_BTF_LOAD | 18 | 验证 BPF 类型格式（BTF）元数据并将其加载到内核，返回与该元数据关联的新文件描述符。 |
| BPF_BTF_GET_FD_BY_ID | 19 | 为 `btf_id` 对应的 BPF 类型格式（BTF）打开文件描述符。 |
| BPF_TASK_FD_QUERY | 20 | 获取与 `pid` 和 `fd` 标识的目标进程关联的 eBPF 程序的信息。 |
| BPF_MAP_LOOKUP_AND_DELETE_ELEM | 21 | 在文件描述符 `fd` 指向的映射中查找具有指定键的元素，找到后将其删除。 |
| BPF_MAP_FREEZE | 22 | 冻结指定映射的权限。 |
| BPF_BTF_GET_NEXT_ID | 23 | 获取当前已加载到内核的下一个 BPF 类型格式（BTF）对象。 |
| BPF_MAP_LOOKUP_BATCH | 24 | 遍历并获取映射中的多个元素。 |
| BPF_MAP_LOOKUP_AND_DELETE_BATCH | 25 | 遍历并删除映射中的所有元素。 |
| BPF_MAP_UPDATE_BATCH | 26 | 按键更新映射中的多个元素。 |
| BPF_MAP_DELETE_BATCH | 27 | 按键删除映射中的多个元素。 |
| BPF_LINK_CREATE | 28 | 在 `attach_type` 指定的挂钩上，将 eBPF 程序附加到 `target_fd`，返回用于管理链接的文件描述符句柄。 |
| BPF_LINK_UPDATE | 29 | 将指定链接 `link_fd` 中的 eBPF 程序更新为 `new_prog_fd` 指向的程序。 |
| BPF_LINK_GET_FD_BY_ID | 30 | 为 `link_id` 对应的 eBPF 链接打开文件描述符。 |
| BPF_LINK_GET_NEXT_ID | 31 | 获取当前已加载到内核的下一个 eBPF 链接。 |
| BPF_ENABLE_STATS | 32 | 启用 eBPF 运行时统计信息收集。 |
| BPF_ITER_CREATE | 33 | 根据指定的 `link_fd`（先前使用 `BPF_LINK_CREATE` 创建）创建迭代器，返回可用于触发遍历的文件描述符。 |
| BPF_LINK_DETACH | 34 | 强制将指定的 `link_fd` 从相应附加点分离。 |
| BPF_PROG_BIND_MAP | 35 | 将映射的生命周期绑定到 eBPF 程序。 |
| BPF_TOKEN_CREATE | 36 | 创建 BPF 令牌，其中记录可作为额外参数传给各类 `bpf()` 系统调用命令的信息，以便向非特权进程授予 BPF 子系统功能。 |

<a name="tetragon-BpfProgramType"></a>

### BpfProgramType

| 名称 | 编号 | 说明 |
| ---- | ------ | ----------- |
| BPF_PROG_TYPE_UNSPEC | 0 |  |
| BPF_PROG_TYPE_SOCKET_FILTER | 1 |  |
| BPF_PROG_TYPE_KPROBE | 2 |  |
| BPF_PROG_TYPE_SCHED_CLS | 3 |  |
| BPF_PROG_TYPE_SCHED_ACT | 4 |  |
| BPF_PROG_TYPE_TRACEPOINT | 5 |  |
| BPF_PROG_TYPE_XDP | 6 |  |
| BPF_PROG_TYPE_PERF_EVENT | 7 |  |
| BPF_PROG_TYPE_CGROUP_SKB | 8 |  |
| BPF_PROG_TYPE_CGROUP_SOCK | 9 |  |
| BPF_PROG_TYPE_LWT_IN | 10 |  |
| BPF_PROG_TYPE_LWT_OUT | 11 |  |
| BPF_PROG_TYPE_LWT_XMIT | 12 |  |
| BPF_PROG_TYPE_SOCK_OPS | 13 |  |
| BPF_PROG_TYPE_SK_SKB | 14 |  |
| BPF_PROG_TYPE_CGROUP_DEVICE | 15 |  |
| BPF_PROG_TYPE_SK_MSG | 16 |  |
| BPF_PROG_TYPE_RAW_TRACEPOINT | 17 |  |
| BPF_PROG_TYPE_CGROUP_SOCK_ADDR | 18 |  |
| BPF_PROG_TYPE_LWT_SEG6LOCAL | 19 |  |
| BPF_PROG_TYPE_LIRC_MODE2 | 20 |  |
| BPF_PROG_TYPE_SK_REUSEPORT | 21 |  |
| BPF_PROG_TYPE_FLOW_DISSECTOR | 22 |  |
| BPF_PROG_TYPE_CGROUP_SYSCTL | 23 |  |
| BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE | 24 |  |
| BPF_PROG_TYPE_CGROUP_SOCKOPT | 25 |  |
| BPF_PROG_TYPE_TRACING | 26 |  |
| BPF_PROG_TYPE_STRUCT_OPS | 27 |  |
| BPF_PROG_TYPE_EXT | 28 |  |
| BPF_PROG_TYPE_LSM | 29 |  |
| BPF_PROG_TYPE_SK_LOOKUP | 30 |  |
| BPF_PROG_TYPE_SYSCALL | 31 |  |
| BPF_PROG_TYPE_NETFILTER | 32 |  |

<a name="tetragon_capabilities-proto"></a>

## tetragon/capabilities.proto

<a name="tetragon-CapabilitiesType"></a>

### CapabilitiesType

| 名称 | 编号 | 说明 |
| ---- | ------ | ----------- |
| CAP_CHOWN | 0 | 在定义了 [_POSIX_CHOWN_RESTRICTED] 选项的系统中，绕过修改文件所有者和所属组的限制。 |
| DAC_OVERRIDE | 1 | 绕过所有自主访问控制（DAC）检查。如果定义了 [_POSIX_ACL]，也绕过 ACL 执行权限检查。`CAP_LINUX_IMMUTABLE` 所涵盖的检查除外。 |
| CAP_DAC_READ_SEARCH | 2 | 绕过文件和目录的读取和搜索操作所受的 DAC 限制。如果定义了 [_POSIX_ACL]，也绕过这类 ACL 限制。`CAP_LINUX_IMMUTABLE` 所涵盖的检查除外。 |
| CAP_FOWNER | 3 | 绕过文件操作中要求文件所有者 ID 与用户 ID 一致的限制。`CAP_FSETID` 适用的情况除外。此能力不会绕过 MAC 或 DAC 限制。 |
| CAP_FSETID | 4 | 绕过以下限制：设置文件的 `S_ISUID` 和 `S_ISGID` 位时，有效用户 ID 必须与文件所有者 ID 一致。设置文件的 `S_ISGID` 位时，有效组 ID 或某个附加组 ID 必须与文件所有者 ID 一致。`chown(2)` 成功返回时清除 `S_ISUID` 和 `S_ISGID` 位（未实现）。 |
| CAP_KILL | 5 | 绕过以下信号发送限制：发送进程的实际或有效用户 ID 必须与接收进程的实际或有效用户 ID 匹配。 |
| CAP_SETGID | 6 | 允许在套接字凭据传递中伪造 GID。 |
| CAP_SETUID | 7 | 允许在套接字凭据传递中伪造 PID。 |
| CAP_SETPCAP | 8 | VFS 不支持能力时，可将自身许可集中的任意能力传给任意 PID，也可从任意 PID 移除自身许可集中的任意能力。VFS 支持能力时，以上两项不适用，但可将当前能力边界集中的任意能力添加到当前进程的可继承集，从能力边界集中移除能力位，以及修改进程的安全位。 |
| CAP_LINUX_IMMUTABLE | 9 | 允许修改文件的 `S_IMMUTABLE` 和 `S_APPEND` 属性。 |
| CAP_NET_BIND_SERVICE | 10 | 允许绑定小于 32 的 ATM 虚通道标识符（VCI）。 |
| CAP_NET_BROADCAST | 11 | 允许广播和侦听组播。 |
| CAP_NET_ADMIN | 12 | 允许启用 ATM 控制套接字。 |
| CAP_NET_RAW | 13 | 允许为透明代理绑定任意地址。`CAP_NET_ADMIN` 也可提供此权限。 |
| CAP_IPC_LOCK | 14 | 允许调用 `mlock` 和 `mlockall`，这两个调用与 IPC 无关。 |
| CAP_IPC_OWNER | 15 | 绕过 IPC 所有权检查。 |
| CAP_SYS_MODULE | 16 | 允许加载和卸载内核模块，从而不受限制地修改内核。 |
| CAP_SYS_RAWIO | 17 | 允许通过 `/dev/bus/usb` 向任意 USB 设备发送消息。 |
| CAP_SYS_CHROOT | 18 | 允许调用 `chroot()`。 |
| CAP_SYS_PTRACE | 19 | 允许用 `ptrace()` 跟踪任意进程。 |
| CAP_SYS_PACCT | 20 | 允许配置进程记账。 |
| CAP_SYS_ADMIN | 21 | 为向后兼容，允许执行 `CAP_BPF` 和 `CAP_PERFMON` 所涵盖的全部操作。 |
| CAP_SYS_BOOT | 22 | 允许调用 `reboot()`。 |
| CAP_SYS_NICE | 23 | 允许设置其他进程的 CPU 亲和性。 |
| CAP_SYS_RESOURCE | 24 | 允许控制内存回收行为。 |
| CAP_SYS_TIME | 25 | 允许设置实时时钟。 |
| CAP_SYS_TTY_CONFIG | 26 | 允许对 TTY 调用 `vhangup()`。 |
| CAP_MKNOD | 27 | 允许执行 `mknod()` 中需要特权的操作。 |
| CAP_LEASE | 28 | 允许获取文件租约。 |
| CAP_AUDIT_WRITE | 29 | 允许通过单播 Netlink 套接字写入审计日志。 |
| CAP_AUDIT_CONTROL | 30 | 允许通过单播 Netlink 套接字配置审计。 |
| CAP_SETFCAP | 31 | 允许设置或移除文件能力。 |
| CAP_MAC_OVERRIDE | 32 | 绕过强制访问控制（MAC）。基础内核不执行 MAC 策略。如果 LSM 执行 MAC 策略，并实现基于能力的策略绕过机制，应使用此能力。 |
| CAP_MAC_ADMIN | 33 | 允许修改 MAC 配置或状态。基础内核不要求配置 MAC。如果 LSM 执行 MAC 策略，并对策略及其维护数据的修改执行基于能力的检查，应使用此能力。 |
| CAP_SYSLOG | 34 | 允许配置内核的 syslog，即 `printk` 的行为。 |
| CAP_WAKE_ALARM | 35 | 允许设置可唤醒系统的事件。 |
| CAP_BLOCK_SUSPEND | 36 | 允许阻止系统挂起。 |
| CAP_AUDIT_READ | 37 | 允许通过组播 Netlink 套接字读取审计日志。 |
| CAP_PERFMON | 38 | 允许使用 `perf_events`、`i915_perf` 及其他内核子系统执行需要特权的系统性能监控和观测操作。 |
| CAP_BPF | 39 | `CAP_BPF` 允许创建各类 BPF 映射，使用验证器高级功能（包括间接变量访问、有界循环、BPF 函数间调用、标量精度跟踪、更高的复杂度限制、死代码消除等），加载 BPF 类型格式（BTF）数据，获取 BPF 程序转换后的代码和 JIT 编译代码，并使用辅助函数 `bpf_spin_lock()`。`CAP_PERFMON` 进一步放宽验证器检查：BPF 程序可以将指针转换为整数，跳过针对推测执行攻击的加固检查，并可使用 `bpf_probe_read` 读取任意内核内存、使用 `bpf_trace_printk` 打印内核内存。使用 `bpf_probe_write_user` 需要 `CAP_SYS_ADMIN`。遍历系统范围内已加载的程序、映射、链接和 BTF 对象并将其 ID 转换为文件描述符，也需要 `CAP_SYS_ADMIN`。加载追踪程序需要 `CAP_PERFMON` 和 `CAP_BPF`，加载网络程序需要 `CAP_NET_ADMIN` 和 `CAP_BPF`。 |
| CAP_CHECKPOINT_RESTORE | 40 | 允许写入 `ns_last_pid`。 |

<a name="tetragon-ProcessPrivilegesChanged"></a>

### ProcessPrivilegesChanged
进程权限发生变化的原因。

| 名称 | 编号 | 说明 |
| ---- | ------ | ----------- |
| PRIVILEGES_CHANGED_UNSET | 0 |  |
| PRIVILEGES_RAISED_EXEC_FILE_CAP | 1 | 因执行具有文件能力集的二进制文件而提权。内核支持通过 `setcap` 命令将能力集与可执行文件关联。文件能力集存储在名为 `security.capability` 的扩展属性中，详见 https://man7.org/linux/man-pages/man7/xattr.7.html 。文件能力集和进程的能力集共同决定调用 `execve` 后进程的能力和权限。详情参见能力手册 https://man7.org/linux/man-pages/man7/capabilities.7.html 中的 `File capability extended attribute versioning` 和 `Namespaced file capabilities` 两节。`process` 对象可列出新授予的能力。 |
| PRIVILEGES_RAISED_EXEC_FILE_SETUID | 2 | 因执行将用户 ID 设置为 root 的二进制文件而提权。当用户 ID 非零的进程执行 set-user-ID 为 root 的程序（也称 suid-root 程序）时，内核将有效用户 ID 改为 0（root），从而授予对 root 所有资源的访问权。有效用户 ID 位于 `process` 对象的 `process_credentials` 中。详见 https://man7.org/linux/man-pages/man7/capabilities.7.html 的 `Capabilities and execution of programs by root` 一节。随后，内核重新计算进程的能力集，授予许可集和有效集中的所有能力，能力边界集屏蔽的能力除外。如果二进制文件也带有文件能力集，内核将遵循这些位，进程只获得文件能力集授予的能力。详见同一手册的 `Set-user-ID-root programs that have file capabilities` 一节。`process` 对象可列出新授予的能力。set-user-ID 为 root 的程序获得所有能力的规则还有一种例外：设置安全位 `SecBitNoRoot` 时，内核不授予任何能力。详见该手册的 `The securebits flags: establishing a capabilities-only environment` 一节。 |
| PRIVILEGES_RAISED_EXEC_FILE_SETGID | 3 | 因执行将组 ID 设置为 root 的二进制文件而提权。当组 ID 非零的进程执行 set-group-ID 为 root 的程序时，内核将有效组 ID 改为 0（root），从而授予对 root 组所拥有资源的访问权。有效组 ID 位于 `process` 对象的 `process_credentials` 中。 |

<a name="tetragon-SecureBitsType"></a>

### SecureBitsType

| 名称 | 编号 | 说明 |
| ---- | ------ | ----------- |
| SecBitNotSet | 0 |  |
| SecBitNoRoot | 1 | 设置此位后，UID 0 不具有特殊权限。未设置时，兼容模式支持继承 root 权限和 suid-root 可执行文件的权限。如果新进程的有效 UID 为 0，则提高可执行文件的有效位掩码和可继承位掩码。如果实际 UID 为 0，则提高可执行文件的有效位（旧版行为）。 |
| SecBitNoRootLocked | 2 | 将第 0 位 `SecBitNoRoot` 锁定为不可修改。 |
| SecBitNoSetUidFixup | 4 | 设置此位时，通过 `setuid` 切换为 UID 0 或从 UID 0 切换不会触发能力的自动调整。未设置时，切换为 UID 0 或从 UID 0 切换会获得或丢失能力，以兼容依赖 `set*uid` 获得或丢失权限的旧程序。 |
| SecBitNoSetUidFixupLocked | 8 | 将第 2 位 `SecBitNoSetUidFixup` 锁定为不可修改。 |
| SecBitKeepCaps | 16 | 设置此位后，进程切换为非 root 用户仍可保留其能力，第 2 位会抑制 UID 切换导致的调整。进程调用 `exec()` 时会清除第 4 位。第 4、5 位同时设置时，执行 `exec()` 的子进程将无法再次使用此功能。 |
| SecBitKeepCapsLocked | 32 | 将第 4 位 `SecBitKeepCaps` 锁定为不可修改。 |
| SecBitNoCapAmbientRaise | 64 | 设置此位后，进程无法向环境能力集添加新能力。 |
| SecBitNoCapAmbientRaiseLocked | 128 | 将第 6 位 `SecBitNoCapAmbientRaise` 锁定为不可修改。 |

<a name="tetragon_eventlogservice-proto"></a>

## tetragon/eventlogservice.proto

<a name="tetragon-GetEventLogParamsRequest"></a>

### GetEventLogParamsRequest

<a name="tetragon-GetEventLogParamsResponse"></a>

### GetEventLogParamsResponse

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| max_size | [int32](#int32) |  |  |
| rotation_interval | [string](#string) |  |  |
| max_backups | [int32](#int32) |  |  |

<a name="tetragon-SetEventLogParamsRequest"></a>

### SetEventLogParamsRequest

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| max_size | [int32](#int32) | optional |  |
| rotation_interval | [string](#string) | optional |  |
| max_backups | [int32](#int32) | optional |  |

<a name="tetragon-SetEventLogParamsResponse"></a>

### SetEventLogParamsResponse

<a name="tetragon-EventLogService"></a>

### EventLogService

| 方法名称 | 请求类型 | 响应类型 | 说明 |
| ----------- | ------------ | ------------- | ------------|
| SetEventLogParams | [SetEventLogParamsRequest](#tetragon-SetEventLogParamsRequest) | [SetEventLogParamsResponse](#tetragon-SetEventLogParamsResponse) |  |
| GetEventLogParams | [GetEventLogParamsRequest](#tetragon-GetEventLogParamsRequest) | [GetEventLogParamsResponse](#tetragon-GetEventLogParamsResponse) |  |

<a name="tetragon_tetragon-proto"></a>

## tetragon/tetragon.proto

<a name="tetragon-BinaryProperties"></a>

### BinaryProperties

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| setuid | [google.protobuf.UInt32Value](#google-protobuf-UInt32Value) |  | 若设置，则为执行时使用的 set-user-ID。 |
| setgid | [google.protobuf.UInt32Value](#google-protobuf-UInt32Value) |  | 若设置，则为执行时使用的 set-group-ID。 |
| privileges_changed | [ProcessPrivilegesChanged](#tetragon-ProcessPrivilegesChanged) | repeated | 执行该二进制文件导致权限变化的原因。通常发生在进程执行 set-user-ID 为 root 或具有文件能力集的二进制文件时。最终授予的权限可列在 `process` 对象的 `process_credentials` 或能力字段中。 |
| file | [FileProperties](#tetragon-FileProperties) |  | 已执行二进制文件的属性，适用于匿名共享内存文件（https://man7.org/linux/man-pages/man7/shm_overview.7.html ）、通过 memfd API 获取的匿名文件（https://man7.org/linux/man-pages/man2/memfd_create.2.html ），或已从文件系统删除的文件。 |

<a name="tetragon-Capabilities"></a>

### Capabilities

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| permitted | [CapabilitiesType](#tetragon-CapabilitiesType) | repeated | 许可集表示进程可以使用的能力。它规定线程可拥有的有效能力的上限。线程的有效集中没有 `CAP_SETPCAP` 时，它也规定可添加到可继承集的能力上限。 |
| effective | [CapabilitiesType](#tetragon-CapabilitiesType) | repeated | 有效集表示进程中实际生效的能力。内核使用此能力集对线程进行权限检查。 |
| inheritable | [CapabilitiesType](#tetragon-CapabilitiesType) | repeated | 可继承集表示当前进程以 root 用户身份运行时将继承的能力。 |

<a name="tetragon-Container"></a>

### Container

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| id | [string](#string) |  | 容器标识符。 |
| name | [string](#string) |  | 容器名称。 |
| image | [Image](#tetragon-Image) |  | 容器镜像。 |
| start_time | [google.protobuf.Timestamp](#google-protobuf-Timestamp) |  | 容器启动时间。 |
| pid | [google.protobuf.UInt32Value](#google-protobuf-UInt32Value) |  | 容器命名空间中的进程标识符。 |
| maybe_exec_probe | [bool](#bool) |  | 如果为 `true`，则该进程可能来自 Kubernetes exec 探针。必须同时满足两个条件：第一，`binary` 字段与存活探针或就绪探针的 exec 命令列表中的第一项匹配，比较时忽略目录部分，例如 `"/bin/ls"` 和 `"ls"` 视为匹配。第二，`arguments` 字段与 exec 命令列表的剩余项完全匹配。 |
| security_context | [SecurityContext](#tetragon-SecurityContext) |  | 容器的安全上下文。 |

<a name="tetragon-CreateContainer"></a>

### CreateContainer
`CreateContainer` 通知代理某个容器已创建。
它可由 OCI 挂钩及其他调用方使用，对应 OCI 的
`CreateContainer` 挂钩：
https://github.com/opencontainers/runtime-spec/blob/main/config.md#createcontainer-hooks.

为方便使用，`containerName`、`containerID`、`podName`、`podUID` 和 `podNamespace` 字段从注解中获取。
找不到对应注解时，这些字段可以留空。


| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| cgroupsPath | [string](#string) |  | 容器的 cgroup 路径，应是相对于 cgroup 挂载点的路径。参见 https://github.com/opencontainers/runtime-spec/blob/58ec43f9fc39e0db229b653ae98295bfde74aeab/specs-go/config.go#L174 。 |
| rootDir | [string](#string) |  | 容器根目录的绝对路径。参见 https://github.com/opencontainers/runtime-spec/blob/main/specs-go/config.go#L174 。 |
| annotations | [CreateContainer.AnnotationsEntry](#tetragon-CreateContainer-AnnotationsEntry) | repeated | 容器的运行时注解。参见 https://github.com/opencontainers/runtime-spec/blob/main/config.md#annotations 。 |
| containerName | [string](#string) |  | 容器名称。 |
| containerID | [string](#string) |  | 容器 ID。 |
| podName | [string](#string) |  | Pod 名称。 |
| podUID | [string](#string) |  | Pod UID。 |
| podNamespace | [string](#string) |  | Pod 的命名空间。 |
| containerImage | [string](#string) |  | 容器镜像的完整地址（仓库与镜像名）。 |
| mounts | [Mount](#tetragon-Mount) | repeated | 在 `Root` 之外配置额外挂载。 |

<a name="tetragon-CreateContainer-AnnotationsEntry"></a>

### CreateContainer.AnnotationsEntry

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| key | [string](#string) |  |  |
| value | [string](#string) |  |  |

<a name="tetragon-EnvVar"></a>

### EnvVar
环境变量。

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| Key | [string](#string) |  |  |
| Value | [string](#string) |  |  |

<a name="tetragon-FileProperties"></a>

### FileProperties

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| inode | [InodeProperties](#tetragon-InodeProperties) |  | 文件的 inode。 |
| path | [string](#string) |  | 文件路径。 |

<a name="tetragon-GetHealthStatusRequest"></a>

### GetHealthStatusRequest

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| event_set | [HealthStatusType](#tetragon-HealthStatusType) | repeated |  |

<a name="tetragon-GetHealthStatusResponse"></a>

### GetHealthStatusResponse

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| health_status | [HealthStatus](#tetragon-HealthStatus) | repeated |  |

<a name="tetragon-HealthStatus"></a>

### HealthStatus

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| event | [HealthStatusType](#tetragon-HealthStatusType) |  |  |
| status | [HealthStatusResult](#tetragon-HealthStatusResult) |  |  |
| details | [string](#string) |  |  |

<a name="tetragon-Image"></a>

### Image

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| id | [string](#string) |  | 容器镜像标识，由镜像仓库路径和 SHA-256 摘要组成。 |
| name | [string](#string) |  | 容器镜像名称，由镜像仓库路径和标签组成。 |

<a name="tetragon-InodeProperties"></a>

### InodeProperties

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| number | [uint64](#uint64) |  | inode 编号。 |
| links | [google.protobuf.UInt32Value](#google-protobuf-UInt32Value) |  | 此 inode 在文件系统上的链接数。为 0 时表示文件仅位于内存中。 |

<a name="tetragon-KernelModule"></a>

### KernelModule

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| name | [string](#string) |  | 内核模块名称。 |
| signature_ok | [google.protobuf.BoolValue](#google-protobuf-BoolValue) |  | 为 `true` 时表示模块签名验证成功。要求内核编译时启用 `CONFIG_MODULE_SIG`，详见 https://www.kernel.org/doc/Documentation/admin-guide/module-signing.rst 。 |
| tainted | [TaintedBitsType](#tetragon-TaintedBitsType) | repeated | 加载模块时将应用到内核的污染标志。详见 https://docs.kernel.org/admin-guide/tainted-kernels.html 。 |

<a name="tetragon-KprobeArgument"></a>

### KprobeArgument

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| string_arg | [string](#string) |  |  |
| int_arg | [int32](#int32) |  |  |
| skb_arg | [KprobeSkb](#tetragon-KprobeSkb) |  |  |
| size_arg | [uint64](#uint64) |  |  |
| bytes_arg | [bytes](#bytes) |  |  |
| path_arg | [KprobePath](#tetragon-KprobePath) |  |  |
| file_arg | [KprobeFile](#tetragon-KprobeFile) |  |  |
| truncated_bytes_arg | [KprobeTruncatedBytes](#tetragon-KprobeTruncatedBytes) |  |  |
| sock_arg | [KprobeSock](#tetragon-KprobeSock) |  |  |
| cred_arg | [KprobeCred](#tetragon-KprobeCred) |  |  |
| long_arg | [int64](#int64) |  |  |
| bpf_attr_arg | [KprobeBpfAttr](#tetragon-KprobeBpfAttr) |  |  |
| perf_event_arg | [KprobePerfEvent](#tetragon-KprobePerfEvent) |  |  |
| bpf_map_arg | [KprobeBpfMap](#tetragon-KprobeBpfMap) |  |  |
| uint_arg | [uint32](#uint32) |  |  |
| user_namespace_arg | [KprobeUserNamespace](#tetragon-KprobeUserNamespace) |  | **已弃用。** |
| capability_arg | [KprobeCapability](#tetragon-KprobeCapability) |  |  |
| process_credentials_arg | [ProcessCredentials](#tetragon-ProcessCredentials) |  |  |
| user_ns_arg | [UserNamespace](#tetragon-UserNamespace) |  |  |
| module_arg | [KernelModule](#tetragon-KernelModule) |  |  |
| kernel_cap_t_arg | [string](#string) |  | 以十六进制表示的能力。 |
| cap_inheritable_arg | [string](#string) |  | 派生进程继承的能力，以十六进制表示。 |
| cap_permitted_arg | [string](#string) |  | 当前许可的能力，以十六进制表示。 |
| cap_effective_arg | [string](#string) |  | 实际生效的能力，以十六进制表示。 |
| linux_binprm_arg | [KprobeLinuxBinprm](#tetragon-KprobeLinuxBinprm) |  |  |
| net_dev_arg | [KprobeNetDev](#tetragon-KprobeNetDev) |  |  |
| bpf_cmd_arg | [BpfCmd](#tetragon-BpfCmd) |  |  |
| syscall_id | [SyscallId](#tetragon-SyscallId) |  |  |
| sockaddr_arg | [KprobeSockaddr](#tetragon-KprobeSockaddr) |  |  |
| bpf_prog_arg | [KprobeBpfProg](#tetragon-KprobeBpfProg) |  |  |
| error_arg | [KprobeError](#tetragon-KprobeError) |  |  |
| sockaddrun_arg | [KprobeSockaddrUn](#tetragon-KprobeSockaddrUn) |  |  |
| label | [string](#string) |  |  |

<a name="tetragon-KprobeBpfAttr"></a>

### KprobeBpfAttr

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| ProgType | [string](#string) |  |  |
| InsnCnt | [uint32](#uint32) |  |  |
| ProgName | [string](#string) |  |  |

<a name="tetragon-KprobeBpfMap"></a>

### KprobeBpfMap

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| MapType | [string](#string) |  |  |
| KeySize | [uint32](#uint32) |  |  |
| ValueSize | [uint32](#uint32) |  |  |
| MaxEntries | [uint32](#uint32) |  |  |
| MapName | [string](#string) |  |  |

<a name="tetragon-KprobeBpfProg"></a>

### KprobeBpfProg

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| ProgType | [string](#string) |  |  |
| InsnCnt | [uint32](#uint32) |  |  |
| ProgName | [string](#string) |  |  |

<a name="tetragon-KprobeCapability"></a>

### KprobeCapability

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| value | [google.protobuf.Int32Value](#google-protobuf-Int32Value) |  |  |
| name | [string](#string) |  |  |

<a name="tetragon-KprobeCred"></a>

### KprobeCred

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| permitted | [CapabilitiesType](#tetragon-CapabilitiesType) | repeated |  |
| effective | [CapabilitiesType](#tetragon-CapabilitiesType) | repeated |  |
| inheritable | [CapabilitiesType](#tetragon-CapabilitiesType) | repeated |  |

<a name="tetragon-KprobeError"></a>

### KprobeError

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| Message | [string](#string) |  |  |

<a name="tetragon-KprobeFile"></a>

### KprobeFile

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| mount | [string](#string) |  |  |
| path | [string](#string) |  |  |
| flags | [string](#string) |  |  |
| permission | [string](#string) |  |  |

<a name="tetragon-KprobeLinuxBinprm"></a>

### KprobeLinuxBinprm

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| path | [string](#string) |  |  |
| flags | [string](#string) |  |  |
| permission | [string](#string) |  |  |

<a name="tetragon-KprobeNetDev"></a>

### KprobeNetDev

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| name | [string](#string) |  |  |

<a name="tetragon-KprobePath"></a>

### KprobePath

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| mount | [string](#string) |  |  |
| path | [string](#string) |  |  |
| flags | [string](#string) |  |  |
| permission | [string](#string) |  |  |

<a name="tetragon-KprobePerfEvent"></a>

### KprobePerfEvent

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| KprobeFunc | [string](#string) |  |  |
| Type | [string](#string) |  |  |
| Config | [uint64](#uint64) |  |  |
| ProbeOffset | [uint64](#uint64) |  |  |

<a name="tetragon-KprobeSkb"></a>

### KprobeSkb

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| hash | [uint32](#uint32) |  |  |
| len | [uint32](#uint32) |  |  |
| priority | [uint32](#uint32) |  |  |
| mark | [uint32](#uint32) |  |  |
| saddr | [string](#string) |  |  |
| daddr | [string](#string) |  |  |
| sport | [uint32](#uint32) |  |  |
| dport | [uint32](#uint32) |  |  |
| proto | [uint32](#uint32) |  |  |
| sec_path_len | [uint32](#uint32) |  |  |
| sec_path_olen | [uint32](#uint32) |  |  |
| protocol | [string](#string) |  |  |
| family | [string](#string) |  |  |

<a name="tetragon-KprobeSock"></a>

### KprobeSock

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| family | [string](#string) |  |  |
| type | [string](#string) |  |  |
| protocol | [string](#string) |  |  |
| mark | [uint32](#uint32) |  |  |
| priority | [uint32](#uint32) |  |  |
| saddr | [string](#string) |  |  |
| daddr | [string](#string) |  |  |
| sport | [uint32](#uint32) |  |  |
| dport | [uint32](#uint32) |  |  |
| cookie | [uint64](#uint64) |  |  |
| state | [string](#string) |  |  |

<a name="tetragon-KprobeSockaddr"></a>

### KprobeSockaddr

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| family | [string](#string) |  |  |
| addr | [string](#string) |  |  |
| port | [uint32](#uint32) |  |  |

<a name="tetragon-KprobeSockaddrUn"></a>

### KprobeSockaddrUn

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| family | [string](#string) |  |  |
| path | [string](#string) |  |  |

<a name="tetragon-KprobeTruncatedBytes"></a>

### KprobeTruncatedBytes

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| bytes_arg | [bytes](#bytes) |  |  |
| orig_size | [uint64](#uint64) |  |  |

<a name="tetragon-KprobeUserNamespace"></a>

### KprobeUserNamespace

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| level | [google.protobuf.Int32Value](#google-protobuf-Int32Value) |  |  |
| owner | [google.protobuf.UInt32Value](#google-protobuf-UInt32Value) |  |  |
| group | [google.protobuf.UInt32Value](#google-protobuf-UInt32Value) |  |  |
| ns | [Namespace](#tetragon-Namespace) |  |  |

<a name="tetragon-Mount"></a>

### Mount

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| destination | [string](#string) |  | 容器中挂载点的绝对路径。 |
| type | [string](#string) |  | 挂载类型。 |
| source | [string](#string) |  | 挂载的源路径。 |
| options | [string](#string) | repeated | `fstab` 格式的挂载选项。 |

<a name="tetragon-Namespace"></a>

### Namespace

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| inum | [uint32](#uint32) |  | 命名空间的 inode 编号。 |
| is_host | [bool](#bool) |  | 指示该命名空间是否属于宿主机。 |

<a name="tetragon-Namespaces"></a>

### Namespaces

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| uts | [Namespace](#tetragon-Namespace) |  | 主机名和 NIS 域名。 |
| ipc | [Namespace](#tetragon-Namespace) |  | System V IPC 和 POSIX 消息队列。 |
| mnt | [Namespace](#tetragon-Namespace) |  | 挂载点。 |
| pid | [Namespace](#tetragon-Namespace) |  | 进程 ID。 |
| pid_for_children | [Namespace](#tetragon-Namespace) |  | 子进程的进程 ID。 |
| net | [Namespace](#tetragon-Namespace) |  | 网络设备、协议栈、端口等。 |
| time | [Namespace](#tetragon-Namespace) |  | 启动时钟和单调时钟。 |
| time_for_children | [Namespace](#tetragon-Namespace) |  | 子进程的启动时钟和单调时钟。 |
| cgroup | [Namespace](#tetragon-Namespace) |  | cgroup 根目录。 |
| user | [Namespace](#tetragon-Namespace) |  | 用户 ID 和组 ID。 |

<a name="tetragon-Pod"></a>

### Pod

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| namespace | [string](#string) |  | Pod 的 Kubernetes 命名空间。 |
| name | [string](#string) |  | Pod 名称。 |
| uid | [string](#string) |  | Pod UID。 |
| container | [Container](#tetragon-Container) |  | 触发事件的进程所在的 Pod 容器。 |
| pod_labels | [Pod.PodLabelsEntry](#tetragon-Pod-PodLabelsEntry) | repeated | Pod 的全部标签。 |
| workload | [string](#string) |  | Pod 所属的 Kubernetes 工作负载。 |
| workload_kind | [string](#string) |  | Pod 所属的 Kubernetes 工作负载类型，例如 `"Deployment"` 或 `"DaemonSet"`。 |
| pod_annotations | [Pod.PodAnnotationsEntry](#tetragon-Pod-PodAnnotationsEntry) | repeated | Pod 的全部注解。 |

<a name="tetragon-Pod-PodAnnotationsEntry"></a>

### Pod.PodAnnotationsEntry

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| key | [string](#string) |  |  |
| value | [string](#string) |  |  |

<a name="tetragon-Pod-PodLabelsEntry"></a>

### Pod.PodLabelsEntry

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| key | [string](#string) |  |  |
| value | [string](#string) |  |  |

<a name="tetragon-Process"></a>

### Process

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| exec_id | [string](#string) |  | 在整个集群的所有节点上，Exec ID 随时间唯一标识某个进程。 |
| pid | [google.protobuf.UInt32Value](#google-protobuf-UInt32Value) |  | 宿主机 PID 命名空间中的进程标识符。 |
| uid | [google.protobuf.UInt32Value](#google-protobuf-UInt32Value) |  | 用于权限检查的有效用户 ID，对应 `ProcessCredentials.euid` 字段。运行时传入 `--enable-process-cred` 可启用 `ProcessCredentials`，获取所有用户 ID 和组 ID。 |
| cwd | [string](#string) |  | 进程当前的工作目录。 |
| binary | [string](#string) |  | 已执行二进制文件的绝对路径。 |
| arguments | [string](#string) |  | 执行时传给二进制文件的参数。 |
| flags | [string](#string) |  | 这些标志仅用于调试，不宜作为可靠的信息来源。它们包含触发事件的系统调用、Tetragon 内部缓冲区的使用情况和错误等信息。`execve`：事件由新进程的 execve 系统调用生成。格式正确的事件应设置 `execve` 或 `procFS` 之一。`procFS`：事件来自 proc 接口。Tetragon 初始化时，会从该接口将现有进程加载到事件缓冲区中。所有事件都应设置 `execve` 或 `procFS`。`truncFilename`：缓冲区太小，进程的文件名被截断。可增大缓冲区。`truncArgs`：缓冲区太小，无法保存全部 exec 参数，因而截断了进程参数。可增大缓冲区。`taskWalk`：主要用于调试，表明 Tetragon 遍历了进程层级，在缓冲区里查找父进程。这可能发生在未收到直接父进程的 exec 事件时，通常意味着某次 fork 之后又发生了一次 fork。Tetragon 目前不会逐一追踪 fork 事件，而是发送包含原父进程 exec 数据的事件。`miss`：错误标志，表示在 Tetragon 事件缓冲区未找到父进程信息。如发现此标志，应报告给 Tetragon 开发者进行调试。此时 Tetragon 会尝试从可用的内核数据结构恢复进程信息，无法提供参数。`needsAUID`：Tetragon 的内部标志，表示审计用户 ID 尚未解析。BPF 挂钩据此判断是否需要探查审计系统。`errorFilename`：读取文件名时出错，应报告给 Tetragon 开发者进行调试。`errorArgs`：读取进程参数时出错，应报告给 Tetragon 开发者进行调试。`needsCWD`：Tetragon 的内部标志，表示尚未解析当前工作目录。Tetragon 的挂钩据此判断是否需要探查工作目录。`noCWDSupport`：缓冲区太小，从事件中移除了当前工作目录。可增大缓冲区。`rootCWD`：当前工作目录为根目录 `/`，所以缓冲区未保存该目录。`errorCWD`：读取进程当前工作目录时出错，应报告给 Tetragon 开发者进行调试。`clone`：进程在执行 exec 系列调用之前调用了 clone。这是执行新进程的一般流程。如果直接调用 exec 而不调用 clone，可替换当前进程。此时不设置该标志，内核会为被替换的进程和新执行的进程使用相同的 PID。`unknown`：在进程缓存中找不到该进程，仅记录 PID 和启动时间。 |
| start_time | [google.protobuf.Timestamp](#google-protobuf-Timestamp) |  | 执行开始时间。 |
| auid | [google.protobuf.UInt32Value](#google-protobuf-UInt32Value) |  | 审计用户 ID。用户登录时分配，每个进程都会继承该 ID，即便用户通过 `su - john` 切换账户等操作改变了身份。 |
| pod | [Pod](#tetragon-Pod) |  | 事件发生所在的 Kubernetes Pod 的信息。 |
| docker | [string](#string) |  | 容器 ID 的前 15 位。 |
| parent_exec_id | [string](#string) |  | 父进程的 Exec ID。 |
| refcnt | [uint32](#uint32) |  | Tetragon 进程缓存中的引用计数器。 |
| cap | [Capabilities](#tetragon-Capabilities) |  | 决定进程可用权限的能力集。 |
| ns | [Namespaces](#tetragon-Namespaces) |  | 进程的 Linux 命名空间。默认关闭，可通过 `--enable-process-ns` 启用。 |
| tid | [google.protobuf.UInt32Value](#google-protobuf-UInt32Value) |  | 线程 ID。线程组组长的 `tid` 等于 `pid`。 |
| process_credentials | [ProcessCredentials](#tetragon-ProcessCredentials) |  | 进程凭据。默认关闭，可通过 `--enable-process-cred` 启用。 |
| binary_properties | [BinaryProperties](#tetragon-BinaryProperties) |  | 已执行二进制文件的属性。仅在 `ProcessExec` 事件中提供此字段。 |
| user | [UserRecord](#tetragon-UserRecord) |  | `UserRecord` 包含与事件有关的用户信息。只有同时满足以下条件才支持此功能：Tetragon 作为 systemd 服务运行或直接在宿主机上运行，并且 `--username-metadata` 设为 `"unix"`。此时从传统用户数据库 `/etc/passwd` 读取信息，不查询名称服务。只尝试解析宿主机命名空间中的进程。解析在用户空间进行，从内核 BPF 挂钩执行到解析用户名之间，映射可能发生变化。 |
| in_init_tree | [google.protobuf.BoolValue](#google-protobuf-BoolValue) |  | 如果设为 `true`，则该进程处于容器内，属于其 PID 命名空间中以 `pid=1` 为根的进程树。此信息有助于判断进程是否由 `nsenter` 或 `kubectl exec` 等工具启动。 |
| environment_variables | [EnvVar](#tetragon-EnvVar) | repeated | 执行时传递给二进制文件的环境变量。 |

<a name="tetragon-ProcessCredentials"></a>

### ProcessCredentials

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| uid | [google.protobuf.UInt32Value](#google-protobuf-UInt32Value) |  | 进程所有者的实际用户 ID。 |
| gid | [google.protobuf.UInt32Value](#google-protobuf-UInt32Value) |  | 进程所有者的实际组 ID。 |
| euid | [google.protobuf.UInt32Value](#google-protobuf-UInt32Value) |  | 用于权限检查的有效用户 ID。 |
| egid | [google.protobuf.UInt32Value](#google-protobuf-UInt32Value) |  | 用于权限检查的有效组 ID。 |
| suid | [google.protobuf.UInt32Value](#google-protobuf-UInt32Value) |  | 保存的用户 ID。 |
| sgid | [google.protobuf.UInt32Value](#google-protobuf-UInt32Value) |  | 保存的组 ID。 |
| fsuid | [google.protobuf.UInt32Value](#google-protobuf-UInt32Value) |  | 用于文件系统访问检查的文件系统用户 ID，通常等于 `euid`。 |
| fsgid | [google.protobuf.UInt32Value](#google-protobuf-UInt32Value) |  | 用于文件系统访问检查的文件系统组 ID，通常等于 `egid`。 |
| securebits | [SecureBitsType](#tetragon-SecureBitsType) | repeated | 安全管理标志。 |
| caps | [Capabilities](#tetragon-Capabilities) |  | 决定进程可用权限的能力集。 |
| user_ns | [UserNamespace](#tetragon-UserNamespace) |  | UID、GID 和能力所属的用户命名空间。 |

<a name="tetragon-ProcessExec"></a>

### ProcessExec

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| process | [Process](#tetragon-Process) |  | 触发 exec 的进程。 |
| parent | [Process](#tetragon-Process) |  | 进程的直接父进程。 |
| ancestors | [Process](#tetragon-Process) | repeated | 进程的祖先进程，直接父进程除外。 |

<a name="tetragon-ProcessExit"></a>

### ProcessExit

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| process | [Process](#tetragon-Process) |  | 触发退出事件的进程。 |
| parent | [Process](#tetragon-Process) |  | 进程的直接父进程。 |
| signal | [string](#string) |  | 进程退出时收到的信号，例如 `SIGKILL` 或 `SIGTERM`。运行 `kill -l` 可列出所有信号名称。如果进程没有实现信号处理程序，则报告退出状态码，见 `status` 字段。 |
| status | [uint32](#uint32) |  | 进程退出状态码，可用于判断程序是遇到错误还是成功退出。 |
| time | [google.protobuf.Timestamp](#google-protobuf-Timestamp) |  | 事件发生的日期和时间。 |
| ancestors | [Process](#tetragon-Process) | repeated | 进程的祖先进程，直接父进程除外。 |

<a name="tetragon-ProcessKprobe"></a>

### ProcessKprobe

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| process | [Process](#tetragon-Process) |  | 触发 kprobe 的进程。 |
| parent | [Process](#tetragon-Process) |  | 进程的直接父进程。 |
| function_name | [string](#string) |  | kprobe 所附加的符号。 |
| args | [KprobeArgument](#tetragon-KprobeArgument) | repeated | 所观测 kprobe 的参数定义。 |
| return | [KprobeArgument](#tetragon-KprobeArgument) |  | 所观测 kprobe 的返回值定义。 |
| action | [KprobeAction](#tetragon-KprobeAction) |  | kprobe 匹配时执行的操作。 |
| kernel_stack_trace | [StackTraceEntry](#tetragon-StackTraceEntry) | repeated | 到该调用为止的内核栈追踪。 |
| policy_name | [string](#string) |  | 创建该 kprobe 的追踪策略名称。 |
| return_action | [KprobeAction](#tetragon-KprobeAction) |  | 返回阶段的 kprobe 执行时采取的操作。 |
| message | [string](#string) |  | 追踪策略提供的简短消息，用于向用户说明发生了什么。 |
| tags | [string](#string) | repeated | 追踪策略中用于对事件分类的标签。 |
| user_stack_trace | [StackTraceEntry](#tetragon-StackTraceEntry) | repeated | 到该调用为止的用户态栈追踪。 |
| ancestors | [Process](#tetragon-Process) | repeated | 进程的祖先进程，直接父进程除外。 |
| data | [KprobeArgument](#tetragon-KprobeArgument) | repeated | 所观测 kprobe 的数据定义。 |

<a name="tetragon-ProcessLoader"></a>

### ProcessLoader
加载二进制文件或库时触发的 loader 传感器事件。

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| process | [Process](#tetragon-Process) |  | 触发 loader 的进程。 |
| path | [string](#string) |  | 正在加载的文件的路径。 |
| buildid | [bytes](#bytes) |  | 正在加载的文件的构建 ID。 |
| parent | [Process](#tetragon-Process) |  | 进程的直接父进程。 |
| ancestors | [Process](#tetragon-Process) | repeated | 进程的祖先进程，直接父进程除外。 |

<a name="tetragon-ProcessLsm"></a>

### ProcessLsm

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| process | [Process](#tetragon-Process) |  |  |
| parent | [Process](#tetragon-Process) |  |  |
| function_name | [string](#string) |  | LSM 挂钩名称。 |
| policy_name | [string](#string) |  | 创建该 LSM 挂钩的策略名称。 |
| message | [string](#string) |  | 追踪策略提供的简短消息，用于向用户说明发生了什么。 |
| args | [KprobeArgument](#tetragon-KprobeArgument) | repeated | 所观测 LSM 挂钩的参数定义。 |
| action | [KprobeAction](#tetragon-KprobeAction) |  | LSM 挂钩匹配时执行的操作。 |
| tags | [string](#string) | repeated | 追踪策略中用于对事件分类的标签。 |
| ancestors | [Process](#tetragon-Process) | repeated | 进程的祖先进程，直接父进程除外。 |
| ima_hash | [string](#string) |  | IMA 文件哈希，格式为 `algorithm:value`。 |

<a name="tetragon-ProcessTracepoint"></a>

### ProcessTracepoint

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| process | [Process](#tetragon-Process) |  | 触发追踪点的进程。 |
| parent | [Process](#tetragon-Process) |  | 进程的直接父进程。 |
| subsys | [string](#string) |  | 追踪点所属的子系统。 |
| event | [string](#string) |  | 子系统的事件。 |
| args | [KprobeArgument](#tetragon-KprobeArgument) | repeated | 所观测追踪点的参数定义。待办：实现所有预期功能后，将 `KprobeArgument` 重命名为 `GenericArgument`。 |
| policy_name | [string](#string) |  | 创建该追踪点的策略名称。 |
| action | [KprobeAction](#tetragon-KprobeAction) |  | 追踪点匹配时执行的操作。 |
| message | [string](#string) |  | 追踪策略提供的简短消息，用于向用户说明发生了什么。 |
| tags | [string](#string) | repeated | 追踪策略中用于对事件分类的标签。 |
| ancestors | [Process](#tetragon-Process) | repeated | 进程的祖先进程，直接父进程除外。 |

<a name="tetragon-ProcessUprobe"></a>

### ProcessUprobe

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| process | [Process](#tetragon-Process) |  |  |
| parent | [Process](#tetragon-Process) |  |  |
| path | [string](#string) |  |  |
| symbol | [string](#string) |  |  |
| policy_name | [string](#string) |  | 创建该 uprobe 的策略名称。 |
| message | [string](#string) |  | 追踪策略提供的简短消息，用于向用户说明发生了什么。 |
| args | [KprobeArgument](#tetragon-KprobeArgument) | repeated | 所观测 uprobe 的参数定义。 |
| tags | [string](#string) | repeated | 追踪策略中用于对事件分类的标签。 |
| ancestors | [Process](#tetragon-Process) | repeated | 进程的祖先进程，直接父进程除外。 |
| offset | [uint64](#uint64) |  | uprobe 偏移量，与 `symbol` 互斥。 |
| ref_ctr_offset | [uint64](#uint64) |  | uprobe 的 `ref_ctr_offset`。 |
| action | [KprobeAction](#tetragon-KprobeAction) |  | uprobe 挂钩匹配时执行的操作。 |
| data | [KprobeArgument](#tetragon-KprobeArgument) | repeated | 所观测 uprobe 的数据定义。 |
| user_stack_trace | [StackTraceEntry](#tetragon-StackTraceEntry) | repeated | 到该调用为止的用户态栈追踪。 |

<a name="tetragon-ProcessUsdt"></a>

### ProcessUsdt

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| process | [Process](#tetragon-Process) |  |  |
| parent | [Process](#tetragon-Process) |  |  |
| path | [string](#string) |  |  |
| provider | [string](#string) |  |  |
| name | [string](#string) |  |  |
| policy_name | [string](#string) |  | 创建该 uprobe 的策略名称。 |
| message | [string](#string) |  | 追踪策略提供的简短消息，用于向用户说明发生了什么。 |
| args | [KprobeArgument](#tetragon-KprobeArgument) | repeated | 所观测 uprobe 的参数定义。 |
| tags | [string](#string) | repeated | 追踪策略中用于对事件分类的标签。 |
| ancestors | [Process](#tetragon-Process) | repeated | 进程的祖先进程，直接父进程除外。 |
| action | [KprobeAction](#tetragon-KprobeAction) |  | USDT 挂钩匹配时执行的操作。 |
| flags | [string](#string) |  | 这些标志仅用于调试，不宜作为可靠的信息来源。 |

<a name="tetragon-RuntimeHookRequest"></a>

### RuntimeHookRequest
`RuntimeHookRequest` 将运行时状态信息同步传给代理。

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| createContainer | [CreateContainer](#tetragon-CreateContainer) |  |  |

<a name="tetragon-RuntimeHookResponse"></a>

### RuntimeHookResponse

<a name="tetragon-SecurityContext"></a>

### SecurityContext

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| privileged | [bool](#bool) |  | 为 `true` 时，表示该容器以特权方式运行。 |

<a name="tetragon-StackTraceEntry"></a>

### StackTraceEntry

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| address | [uint64](#uint64) |  | 函数在内核空间或用户空间中的线性地址。 |
| offset | [uint64](#uint64) |  | 相对于该函数机器指令起始位置的偏移量。 |
| symbol | [string](#string) |  | 函数的符号名称。 |
| module | [string](#string) |  | 用户空间地址对应的模块路径。 |

<a name="tetragon-SyscallId"></a>

### SyscallId

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| id | [uint32](#uint32) |  |  |
| abi | [string](#string) |  |  |

<a name="tetragon-Test"></a>

### Test

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| arg0 | [uint64](#uint64) |  |  |
| arg1 | [uint64](#uint64) |  |  |
| arg2 | [uint64](#uint64) |  |  |
| arg3 | [uint64](#uint64) |  |  |

<a name="tetragon-UserNamespace"></a>

### UserNamespace

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| level | [google.protobuf.Int32Value](#google-protobuf-Int32Value) |  | 用户命名空间的嵌套层级。初始用户命名空间或宿主机用户命名空间位于第 0 层。 |
| uid | [google.protobuf.UInt32Value](#google-protobuf-UInt32Value) |  | 命名空间所有者的用户 ID。 |
| gid | [google.protobuf.UInt32Value](#google-protobuf-UInt32Value) |  | 命名空间所属组的组 ID。 |
| ns | [Namespace](#tetragon-Namespace) |  | 用户命名空间的详细信息，包括其 inode 编号。 |

<a name="tetragon-UserRecord"></a>

### UserRecord
用户记录。

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| name | [string](#string) |  | 该记录的 UNIX 用户名，对应 [struct passwd](https://man7.org/linux/man-pages/man3/getpwnam.3.html) 的 `pw_name` 字段和 [struct spwd](https://man7.org/linux/man-pages/man3/getspnam.3.html) 的 `sp_namp` 字段。 |

<a name="tetragon-HealthStatusResult"></a>

### HealthStatusResult

| 名称 | 编号 | 说明 |
| ---- | ------ | ----------- |
| HEALTH_STATUS_UNDEF | 0 |  |
| HEALTH_STATUS_RUNNING | 1 |  |
| HEALTH_STATUS_STOPPED | 2 |  |
| HEALTH_STATUS_ERROR | 3 |  |
| HEALTH_STATUS_INITIALIZING | 4 |  |

<a name="tetragon-HealthStatusType"></a>

### HealthStatusType

| 名称 | 编号 | 说明 |
| ---- | ------ | ----------- |
| HEALTH_STATUS_TYPE_UNDEF | 0 |  |
| HEALTH_STATUS_TYPE_STATUS | 1 |  |

<a name="tetragon-KprobeAction"></a>

### KprobeAction

| 名称 | 编号 | 说明 |
| ---- | ------ | ----------- |
| KPROBE_ACTION_UNKNOWN | 0 | 未知操作。 |
| KPROBE_ACTION_POST | 1 | `Post` 操作生成事件（默认操作）。 |
| KPROBE_ACTION_FOLLOWFD | 2 | `FollowFD` 操作在文件描述符和文件名之间建立映射。已弃用，不再支持。 |
| KPROBE_ACTION_SIGKILL | 3 | `Sigkill` 操作同步终止进程。 |
| KPROBE_ACTION_UNFOLLOWFD | 4 | `UnfollowFD` 操作删除文件描述符和文件名之间的映射。已弃用，不再支持。 |
| KPROBE_ACTION_OVERRIDE | 5 | `Override` 操作修改调用的返回值。 |
| KPROBE_ACTION_COPYFD | 6 | `CopyFD` 操作复制文件描述符和文件名之间的映射。已弃用，不再支持。 |
| KPROBE_ACTION_GETURL | 7 | `GetURL` 操作从用户空间向指定 URL 发出 HTTP GET 请求。 |
| KPROBE_ACTION_DNSLOOKUP | 8 | `DNSLookup` 操作从用户空间对指定 URL 发起 DNS 查询。 |
| KPROBE_ACTION_NOPOST | 9 | `NoPost` 操作阻止事件传到用户空间。 |
| KPROBE_ACTION_SIGNAL | 10 | `Signal` 操作向进程发送指定信号。 |
| KPROBE_ACTION_TRACKSOCK | 11 | `TrackSock` 操作追踪套接字。 |
| KPROBE_ACTION_UNTRACKSOCK | 12 | `UntrackSock` 操作停止追踪套接字。 |
| KPROBE_ACTION_NOTIFYENFORCER | 13 | `NotifyEnforcer` 操作通知执行传感器。 |
| KPROBE_ACTION_CLEANUPENFORCERNOTIFICATION | 14 | `CleanupEnforcerNotification` 操作清除 `NotifyEnforcer` 遗留的状态。 |
| KPROBE_ACTION_SET | 15 | `Set` 操作设置第一个 USDT 参数。 |
| KPROBE_ACTION_UPDATE_STATE | 16 | `UpdateState` 操作更新策略状态变量。 |

<a name="tetragon-TaintedBitsType"></a>

### TaintedBitsType
表示内核是否受到污染的各个标志位。详见 https://docs.kernel.org/admin-guide/tainted-kernels.html 。

| 名称 | 编号 | 说明 |
| ---- | ------ | ----------- |
| TAINT_UNSET | 0 |  |
| TAINT_PROPRIETARY_MODULE | 1 | 已加载专有模块。 |
| TAINT_FORCED_MODULE | 2 | 已强制加载模块。 |
| TAINT_FORCED_UNLOAD_MODULE | 4 | 已强制卸载模块。 |
| TAINT_STAGED_MODULE | 1024 | 已加载位于 staging 子系统中的驱动程序。 |
| TAINT_OUT_OF_TREE_MODULE | 4096 | 已加载内核源码树以外的模块。 |
| TAINT_UNSIGNED_MODULE | 8192 | 已加载未签名模块。仅在启用了 `CONFIG_MODULE_SIG` 的内核上支持。 |
| TAINT_KERNEL_LIVE_PATCH_MODULE | 32768 | 已对内核应用实时补丁。 |
| TAINT_TEST_MODULE | 262144 | 正在加载测试模块。 |

<a name="tetragon_events-proto"></a>

## tetragon/events.proto

<a name="tetragon-CapFilter"></a>

### CapFilter
按 Linux 进程的能力集过滤。详见 `message Capabilities`。
**警告**：多个能力集之间使用逻辑与。例如，许可集过滤器匹配而有效集
过滤器不匹配时，整个过滤器不匹配。


| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| permitted | [CapFilterSet](#tetragon-CapFilterSet) |  | 按许可能力集过滤。 |
| effective | [CapFilterSet](#tetragon-CapFilterSet) |  | 按有效能力集过滤。 |
| inheritable | [CapFilterSet](#tetragon-CapFilterSet) |  | 按可继承能力集过滤。 |

<a name="tetragon-CapFilterSet"></a>

### CapFilterSet
要过滤的能力集。**注意**：此处只能指定一个能力集。

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| any | [CapabilitiesType](#tetragon-CapabilitiesType) | repeated | 能力集包含此过滤器定义的任意一项能力时匹配。 |
| all | [CapabilitiesType](#tetragon-CapabilitiesType) | repeated | 能力集包含此过滤器定义的全部能力时匹配。 |
| exactly | [CapabilitiesType](#tetragon-CapabilitiesType) | repeated | 能力集与此过滤器定义的能力完全一致时匹配。 |
| none | [CapabilitiesType](#tetragon-CapabilitiesType) | repeated | 能力集不包含此过滤器定义的任何能力时匹配。 |

<a name="tetragon-FieldFilter"></a>

### FieldFilter

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| event_set | [EventType](#tetragon-EventType) | repeated | 要过滤的事件类型。不指定时过滤所有事件类型。 |
| fields | [google.protobuf.FieldMask](#google-protobuf-FieldMask) |  | 要纳入或排除的字段。 |
| action | [FieldFilterAction](#tetragon-FieldFilterAction) |  | 指定纳入或排除字段。 |
| invert_event_set | [google.protobuf.BoolValue](#google-protobuf-BoolValue) |  | 是否反转事件集过滤条件。 |

<a name="tetragon-Filter"></a>

### Filter

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| binary_regex | [string](#string) | repeated |  |
| namespace | [string](#string) | repeated |  |
| health_check | [google.protobuf.BoolValue](#google-protobuf-BoolValue) |  |  |
| pid | [uint32](#uint32) | repeated |  |
| pid_set | [uint32](#uint32) | repeated | 按进程的 PID 过滤该进程及其所有后代。此过滤器仅供测试和开发使用，不应在生产环境中使用。长时间运行时，操作系统会复用 PID，可能导致意外事件通过过滤器。 |
| event_set | [EventType](#tetragon-EventType) | repeated |  |
| pod_regex | [string](#string) | repeated | 使用 RE2 正则表达式按 `process.pod.name` 字段过滤。语法参见 https://github.com/google/re2/wiki/Syntax 。 |
| arguments_regex | [string](#string) | repeated | 使用 RE2 正则表达式按 `process.arguments` 字段过滤。语法参见 https://github.com/google/re2/wiki/Syntax 。 |
| labels | [string](#string) | repeated | 按 Pod 标签过滤事件，使用 Kubernetes 标签选择器语法，参见 https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/#label-selectors 。此过滤器不会匹配没有 `pod` 字段的事件，即宿主机上的进程事件。 |
| policy_names | [string](#string) | repeated | 按追踪策略名称过滤事件。 |
| capabilities | [CapFilter](#tetragon-CapFilter) |  | 按 Linux 进程能力过滤事件。 |
| parent_binary_regex | [string](#string) | repeated | 使用 RE2 正则表达式匹配父进程的二进制文件。 |
| cel_expression | [string](#string) | repeated | 使用 CEL 表达式过滤。CEL 过滤器支持 Kubernetes 项目的 IP 和 CIDR 表示法扩展，详见 https://pkg.go.dev/k8s.io/apiserver/pkg/cel/library#IP 和 https://pkg.go.dev/k8s.io/apiserver/pkg/cel/library#CIDR 。 |
| parent_arguments_regex | [string](#string) | repeated | 使用 RE2 正则表达式按 `process.parent.arguments` 字段过滤。语法参见 https://github.com/google/re2/wiki/Syntax 。 |
| container_id | [string](#string) | repeated | 使用 RE2 正则表达式按 `process.docker` 字段中的容器 ID 过滤。语法参见 https://github.com/google/re2/wiki/Syntax 。 |
| in_init_tree | [google.protobuf.BoolValue](#google-protobuf-BoolValue) |  | 根据容器化进程是否为容器 init 进程的后代进行过滤。例如，可用于监控通过 `docker exec`、`kubectl exec` 或类似机制进入容器的进程。 |
| ancestor_binary_regex | [string](#string) | repeated | 使用 RE2 正则表达式匹配祖先进程的二进制文件。 |
| container_name_regex | [string](#string) | repeated | 使用 RE2 正则表达式按 `process.pod.container` 字段中的容器名称过滤。语法参见 https://github.com/google/re2/wiki/Syntax 。 |
| namespace_regex | [string](#string) | repeated | 使用 RE2 正则表达式按 `process.pod.namespace` 字段中的命名空间过滤。语法参见 https://github.com/google/re2/wiki/Syntax 。 |

<a name="tetragon-GetEventsRequest"></a>

### GetEventsRequest

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| allow_list | [Filter](#tetragon-Filter) | repeated | `allow_list` 指定用于选择要返回事件的一组过滤器。指定多个过滤器时，事件只需匹配其中至少一个即可纳入结果。 |
| deny_list | [Filter](#tetragon-Filter) | repeated | `deny_list` 指定用于从结果中排除特定事件的一组过滤器。指定多个过滤器时，事件只需匹配其中至少一个即被排除。同时指定 `allow_list` 和 `deny_list` 时，结果为两者的差集 `allow_list - deny_list`。 |
| field_filters | [FieldFilter](#tetragon-FieldFilter) | repeated | 指定在 `GetEventsResponse` 事件中纳入或排除的字段。省略此字段时纳入所有字段。两类规则冲突时，排除规则始终优先。 |

<a name="tetragon-GetEventsResponse"></a>

### GetEventsResponse

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| process_exec | [ProcessExec](#tetragon-ProcessExec) |  | `ProcessExec` 事件包含二进制文件的执行信息和其他相关进程元数据。 |
| process_exit | [ProcessExit](#tetragon-ProcessExit) |  | `ProcessExit` 事件表明进程终止的方式和时间。 |
| process_kprobe | [ProcessKprobe](#tetragon-ProcessKprobe) |  | `ProcessKprobe` 事件包含预先指定的函数及调用进程的信息。 |
| process_tracepoint | [ProcessTracepoint](#tetragon-ProcessTracepoint) |  | `ProcessTracepoint` 包含预先指定的追踪点及触发进程的信息。 |
| process_loader | [ProcessLoader](#tetragon-ProcessLoader) |  |  |
| process_uprobe | [ProcessUprobe](#tetragon-ProcessUprobe) |  |  |
| process_throttle | [ProcessThrottle](#tetragon-ProcessThrottle) |  |  |
| process_lsm | [ProcessLsm](#tetragon-ProcessLsm) |  |  |
| process_usdt | [ProcessUsdt](#tetragon-ProcessUsdt) |  |  |
| test | [Test](#tetragon-Test) |  |  |
| rate_limit_info | [RateLimitInfo](#tetragon-RateLimitInfo) |  |  |
| node_name | [string](#string) |  | 观测到此事件的节点名称。 |
| time | [google.protobuf.Timestamp](#google-protobuf-Timestamp) |  | 观测到此事件的时间戳。 |
| cluster_name | [string](#string) |  | 观测到此事件的集群名称。 |
| node_labels | [GetEventsResponse.NodeLabelsEntry](#tetragon-GetEventsResponse-NodeLabelsEntry) | repeated | 观测到此事件的节点所关联的标签。 |

<a name="tetragon-GetEventsResponse-NodeLabelsEntry"></a>

### GetEventsResponse.NodeLabelsEntry

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| key | [string](#string) |  |  |
| value | [string](#string) |  |  |

<a name="tetragon-ProcessThrottle"></a>

### ProcessThrottle

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| type | [ThrottleType](#tetragon-ThrottleType) |  | 限流类型。 |
| cgroup | [string](#string) |  | cgroup 名称。 |

<a name="tetragon-RateLimitInfo"></a>

### RateLimitInfo

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| number_of_dropped_process_events | [uint64](#uint64) |  |  |

<a name="tetragon-RedactionFilter"></a>

### RedactionFilter

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| match | [Filter](#tetragon-Filter) | repeated | **已弃用。** 请勿使用。 |
| redact | [string](#string) | repeated | 用于脱敏的 RE2 正则表达式。捕获组中的字符串会被脱敏。 |
| binary_regex | [string](#string) | repeated | 用于匹配二进制文件名称的 RE2 正则表达式。如果设置，只会对匹配的进程执行脱敏。 |
| redact_str | [string](#string) |  | 脱敏内容的可选替换字符串。未指定时默认为 `"*****"`。 |

<a name="tetragon-EventType"></a>

### EventType
表示 Tetragon 事件的类型。

**注意**：`EventType` 常量必须与 `GetEventsResponse` 的 `event`
联合字段（`oneof`）使用的编号保持一致。

| 名称 | 编号 | 说明 |
| ---- | ------ | ----------- |
| UNDEF | 0 |  |
| PROCESS_EXEC | 1 |  |
| PROCESS_EXIT | 5 |  |
| PROCESS_KPROBE | 9 |  |
| PROCESS_TRACEPOINT | 10 |  |
| PROCESS_LOADER | 11 |  |
| PROCESS_UPROBE | 12 |  |
| PROCESS_THROTTLE | 27 |  |
| PROCESS_LSM | 28 |  |
| PROCESS_USDT | 29 |  |
| TEST | 40000 |  |
| RATE_LIMIT_INFO | 40001 |  |

<a name="tetragon-FieldFilterAction"></a>

### FieldFilterAction
决定字段过滤器的行为。

| 名称 | 编号 | 说明 |
| ---- | ------ | ----------- |
| INCLUDE | 0 |  |
| EXCLUDE | 1 |  |

<a name="tetragon-ThrottleType"></a>

### ThrottleType

| 名称 | 编号 | 说明 |
| ---- | ------ | ----------- |
| THROTTLE_UNKNOWN | 0 |  |
| THROTTLE_START | 1 |  |
| THROTTLE_STOP | 2 |  |

<a name="tetragon_sensors-proto"></a>

## tetragon/sensors.proto

<a name="tetragon-AddTracingPolicyRequest"></a>

### AddTracingPolicyRequest

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| yaml | [string](#string) |  |  |
| domain | [string](#string) |  |  |

<a name="tetragon-AddTracingPolicyResponse"></a>

### AddTracingPolicyResponse

<a name="tetragon-ConfigureTracingPolicyRequest"></a>

### ConfigureTracingPolicyRequest

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| name | [string](#string) |  |  |
| namespace | [string](#string) |  |  |
| enable | [bool](#bool) | optional |  |
| mode | [TracingPolicyMode](#tetragon-TracingPolicyMode) | optional |  |
| domain | [string](#string) |  |  |

<a name="tetragon-ConfigureTracingPolicyResponse"></a>

### ConfigureTracingPolicyResponse

<a name="tetragon-DeleteTracingPolicyRequest"></a>

### DeleteTracingPolicyRequest

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| name | [string](#string) |  |  |
| namespace | [string](#string) |  |  |
| domain | [string](#string) |  |  |

<a name="tetragon-DeleteTracingPolicyResponse"></a>

### DeleteTracingPolicyResponse

<a name="tetragon-DisableSensorRequest"></a>

### DisableSensorRequest

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| name | [string](#string) |  |  |

<a name="tetragon-DisableSensorResponse"></a>

### DisableSensorResponse

<a name="tetragon-DisableTracingPolicyRequest"></a>

### DisableTracingPolicyRequest

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| name | [string](#string) |  |  |
| namespace | [string](#string) |  |  |
| domain | [string](#string) |  |  |

<a name="tetragon-DisableTracingPolicyResponse"></a>

### DisableTracingPolicyResponse

<a name="tetragon-DumpProcessCacheReqArgs"></a>

### DumpProcessCacheReqArgs

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| skip_zero_refcnt | [bool](#bool) |  |  |
| exclude_execve_map_processes | [bool](#bool) |  |  |

<a name="tetragon-DumpProcessCacheResArgs"></a>

### DumpProcessCacheResArgs

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| processes | [ProcessInternal](#tetragon-ProcessInternal) | repeated |  |

<a name="tetragon-EnableSensorRequest"></a>

### EnableSensorRequest

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| name | [string](#string) |  |  |

<a name="tetragon-EnableSensorResponse"></a>

### EnableSensorResponse

<a name="tetragon-EnableTracingPolicyRequest"></a>

### EnableTracingPolicyRequest

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| name | [string](#string) |  |  |
| namespace | [string](#string) |  |  |
| domain | [string](#string) |  |  |

<a name="tetragon-EnableTracingPolicyResponse"></a>

### EnableTracingPolicyResponse

<a name="tetragon-GetDebugRequest"></a>

### GetDebugRequest

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| flag | [ConfigFlag](#tetragon-ConfigFlag) |  |  |
| dump | [DumpProcessCacheReqArgs](#tetragon-DumpProcessCacheReqArgs) |  |  |

<a name="tetragon-GetDebugResponse"></a>

### GetDebugResponse

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| flag | [ConfigFlag](#tetragon-ConfigFlag) |  |  |
| level | [LogLevel](#tetragon-LogLevel) |  |  |
| processes | [DumpProcessCacheResArgs](#tetragon-DumpProcessCacheResArgs) |  |  |

<a name="tetragon-GetInfoRequest"></a>

### GetInfoRequest

<a name="tetragon-GetInfoResponse"></a>

### GetInfoResponse

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| version | [string](#string) |  | Tetragon 代理的版本，与 `GetVersionResponse()` 相同。 |
| name | [string](#string) |  | 代理名称。 |
| probes | [GetInfoResponse.Probe](#tetragon-GetInfoResponse-Probe) | repeated | 代理已探测的内核功能列表。 |
| conf | [GetInfoResponse.ConfVal](#tetragon-GetInfoResponse-ConfVal) | repeated | 代理的配置。 |
| build | [GetInfoResponse.BuildInfo](#tetragon-GetInfoResponse-BuildInfo) |  | 代理的构建信息。 |

<a name="tetragon-GetInfoResponse-BuildInfo"></a>

### GetInfoResponse.BuildInfo

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| go_version | [string](#string) |  |  |
| commit | [string](#string) |  |  |
| time | [string](#string) |  |  |
| modified | [string](#string) |  |  |

<a name="tetragon-GetInfoResponse-ConfVal"></a>

### GetInfoResponse.ConfVal

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| key | [string](#string) |  |  |
| value | [google.protobuf.Any](#google-protobuf-Any) |  |  |

<a name="tetragon-GetInfoResponse-Probe"></a>

### GetInfoResponse.Probe

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| Name | [string](#string) |  |  |
| Enabled | [google.protobuf.BoolValue](#google-protobuf-BoolValue) |  |  |

<a name="tetragon-GetVersionRequest"></a>

### GetVersionRequest

<a name="tetragon-GetVersionResponse"></a>

### GetVersionResponse

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| version | [string](#string) |  |  |

<a name="tetragon-HookStatus"></a>

### HookStatus

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| section | [string](#string) |  | 此挂钩在策略中所属的节。 |
| state | [HookState](#tetragon-HookState) |  | 挂钩状态。 |
| hook_description | [string](#string) |  | 挂钩说明。 |
| hook_idx | [uint32](#uint32) |  | 此挂钩在所属节中的配置索引。 |

<a name="tetragon-ListDomainsRequest"></a>

### ListDomainsRequest

<a name="tetragon-ListDomainsResponse"></a>

### ListDomainsResponse

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| domains | [string](#string) | repeated |  |

<a name="tetragon-ListSensorsRequest"></a>

### ListSensorsRequest

<a name="tetragon-ListSensorsResponse"></a>

### ListSensorsResponse

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| sensors | [SensorStatus](#tetragon-SensorStatus) | repeated |  |

<a name="tetragon-ListTracingPoliciesRequest"></a>

### ListTracingPoliciesRequest

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| domain | [string](#string) |  | 要列出的域。留空则列出所有域。 |

<a name="tetragon-ListTracingPoliciesResponse"></a>

### ListTracingPoliciesResponse

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| policies | [TracingPolicyStatus](#tetragon-TracingPolicyStatus) | repeated |  |

<a name="tetragon-ProcessInternal"></a>

### ProcessInternal

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| process | [Process](#tetragon-Process) |  |  |
| color | [string](#string) |  |  |
| refcnt | [google.protobuf.UInt32Value](#google-protobuf-UInt32Value) |  |  |
| refcnt_ops | [ProcessInternal.RefcntOpsEntry](#tetragon-ProcessInternal-RefcntOpsEntry) | repeated | `refcnt_ops` 是操作与引用计数变化的映射。键包括：`process++` 表示引用计数增加，即当前进程启动。`process--` 表示引用计数减少，即当前进程退出。`parent++` 表示父进程的引用计数增加，即有进程启动并将当前进程作为父进程。`parent--` 表示父进程的引用计数减少，即以当前进程为父进程的进程退出。`ancestor++` 表示祖先进程的引用计数增加，即有进程启动并将当前进程作为祖先进程。`ancestor--` 表示祖先进程的引用计数减少，即以当前进程为祖先进程的进程退出。 |

<a name="tetragon-ProcessInternal-RefcntOpsEntry"></a>

### ProcessInternal.RefcntOpsEntry

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| key | [string](#string) |  |  |
| value | [int32](#int32) |  |  |

<a name="tetragon-RemoveSensorRequest"></a>

### RemoveSensorRequest

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| name | [string](#string) |  |  |

<a name="tetragon-RemoveSensorResponse"></a>

### RemoveSensorResponse

<a name="tetragon-SensorStatus"></a>

### SensorStatus

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| name | [string](#string) |  | 传感器名称。 |
| enabled | [bool](#bool) |  | 指示传感器是否启用。 |
| collection | [string](#string) |  | 传感器所属的集合，通常是一个追踪策略。 |

<a name="tetragon-SetDebugRequest"></a>

### SetDebugRequest

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| flag | [ConfigFlag](#tetragon-ConfigFlag) |  |  |
| level | [LogLevel](#tetragon-LogLevel) |  |  |

<a name="tetragon-SetDebugResponse"></a>

### SetDebugResponse

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| flag | [ConfigFlag](#tetragon-ConfigFlag) |  |  |
| level | [LogLevel](#tetragon-LogLevel) |  |  |

<a name="tetragon-TracingPolicyActionCounters"></a>

### TracingPolicyActionCounters

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| post | [uint64](#uint64) |  | 策略生成的 `Post` 事件数。 |
| signal | [uint64](#uint64) |  | 策略发送的信号数。 |
| monitor_signal | [uint64](#uint64) |  | 因策略处于监控模式而未发送的信号数。 |
| override | [uint64](#uint64) |  | 覆盖返回值的次数。 |
| monitor_override | [uint64](#uint64) |  | 因策略处于监控模式而未执行的返回值覆盖次数。 |
| notify_enforcer | [uint64](#uint64) |  | 策略触发的执行器通知数。 |
| monitor_notify_enforcer | [uint64](#uint64) |  | 因策略处于监控模式而未触发的执行器通知数。 |
| set | [uint64](#uint64) |  | 策略触发的 `Set` 操作数。 |
| monitor_set | [uint64](#uint64) |  | 因策略处于监控模式而未触发的 `Set` 操作数。 |
| nopost | [uint64](#uint64) |  | `NoPost` 操作抑制的事件数。 |

<a name="tetragon-TracingPolicySelectorActionCounters"></a>

### TracingPolicySelectorActionCounters

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| hook | [string](#string) |  | 此选择器所属的策略挂钩。 |
| hook_index | [google.protobuf.UInt32Value](#google-protobuf-UInt32Value) |  | 挂钩在策略中的索引。 |
| selector_index | [google.protobuf.UInt32Value](#google-protobuf-UInt32Value) |  | 选择器在挂钩中的索引。 |
| action_counters | [TracingPolicyActionCounters](#tetragon-TracingPolicyActionCounters) |  | 选择器的操作计数器。 |
| selector_label | [string](#string) |  | 用户可选填的选择器标签。 |

<a name="tetragon-TracingPolicyStats"></a>

### TracingPolicyStats

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| action_counters | [TracingPolicyActionCounters](#tetragon-TracingPolicyActionCounters) |  |  |
| selector_action_counters | [TracingPolicySelectorActionCounters](#tetragon-TracingPolicySelectorActionCounters) | repeated |  |

<a name="tetragon-TracingPolicyStatus"></a>

### TracingPolicyStatus

| 字段 | 类型 | 标签 | 说明 |
| ----- | ---- | ----- | ----------- |
| id | [uint64](#uint64) |  | 策略 ID。 |
| name | [string](#string) |  | 策略名称。 |
| namespace | [string](#string) |  | 策略的命名空间，全局策略的此字段为空。 |
| info | [string](#string) |  | 策略的补充信息。 |
| sensors | [string](#string) | repeated | 在此策略作用范围内加载的传感器。 |
| enabled | [bool](#bool) |  | **已弃用。** 指示策略是否启用。请改用 `state`。 |
| filter_id | [uint64](#uint64) |  | 用于 Kubernetes 过滤的策略过滤器 ID。 |
| error | [string](#string) |  | 策略可能出现的错误。 |
| state | [TracingPolicyState](#tetragon-TracingPolicyState) |  | 追踪策略的当前状态。 |
| kernel_memory_bytes | [uint64](#uint64) |  | 该策略的传感器的非共享 BPF 映射所用的内核锁定内存（memlock），以字节为单位。 |
| mode | [TracingPolicyMode](#tetragon-TracingPolicyMode) |  | 追踪策略的当前模式。 |
| stats | [TracingPolicyStats](#tetragon-TracingPolicyStats) | optional | 追踪策略的统计数据。 |
| domain | [string](#string) |  | 策略所属的域。 |
| hook_statuses | [HookStatus](#tetragon-HookStatus) | repeated | 策略各挂钩的状态。 |

<a name="tetragon-ConfigFlag"></a>

### ConfigFlag
目前仅支持设置调试相关的配置选项。

| 名称 | 编号 | 说明 |
| ---- | ------ | ----------- |
| CONFIG_FLAG_LOG_LEVEL | 0 |  |
| CONFIG_FLAG_DUMP_PROCESS_CACHE | 1 |  |

<a name="tetragon-HookState"></a>

### HookState

| 名称 | 编号 | 说明 |
| ---- | ------ | ----------- |
| STATUS_UNSPECIFIED | 0 | 状态未知或未指定。 |
| STATUS_LOADED | 1 | 探针已加载。 |
| STATUS_DIGEST_REJECTED | 2 | 因摘要不匹配，探针未加载。 |
| STATUS_CALL_NOT_FOUND | 3 | 因找不到调用，探针未加载。 |
| STATUS_PARTIAL_CALL_NOT_FOUND | 4 | 因找不到部分调用，探针只加载了一部分。 |

<a name="tetragon-LogLevel"></a>

### LogLevel

| 名称 | 编号 | 说明 |
| ---- | ------ | ----------- |
| LOG_LEVEL_PANIC | 0 |  |
| LOG_LEVEL_FATAL | 1 |  |
| LOG_LEVEL_ERROR | 2 |  |
| LOG_LEVEL_WARN | 3 |  |
| LOG_LEVEL_INFO | 4 |  |
| LOG_LEVEL_DEBUG | 5 |  |
| LOG_LEVEL_TRACE | 6 |  |

<a name="tetragon-TracingPolicyMode"></a>

### TracingPolicyMode

| 名称 | 编号 | 说明 |
| ---- | ------ | ----------- |
| TP_MODE_UNKNOWN | 0 |  |
| TP_MODE_ENFORCE | 1 |  |
| TP_MODE_MONITOR | 2 |  |
| TP_MODE_MONITOR_ONLY | 3 |  |

<a name="tetragon-TracingPolicyState"></a>

### TracingPolicyState

| 名称 | 编号 | 说明 |
| ---- | ------ | ----------- |
| TP_STATE_UNKNOWN | 0 | 状态未知。 |
| TP_STATE_ENABLED | 1 | 已加载并启用。 |
| TP_STATE_DISABLED | 2 | 已加载，但处于停用状态。 |
| TP_STATE_LOAD_ERROR | 3 | 加载失败。 |
| TP_STATE_ERROR | 4 | 在生命周期内发生错误。 |
| TP_STATE_LOADING | 5 | 正在加载。 |
| TP_STATE_UNLOADING | 6 | 正在卸载。 |
| TP_STATE_SKIPPED | 7 | 已追踪，但未在此节点加载，例如其 `nodeSelector` 未匹配。 |
| TP_STATE_PARTIALLY_ENABLED | 8 | 部分挂钩未加载。 |

<a name="tetragon-FineGuidanceSensors"></a>

### FineGuidanceSensors

| 方法名称 | 请求类型 | 响应类型 | 说明 |
| ----------- | ------------ | ------------- | ------------|
| GetEvents | [GetEventsRequest](#tetragon-GetEventsRequest) | [GetEventsResponse](#tetragon-GetEventsResponse) stream |  |
| GetHealth | [GetHealthStatusRequest](#tetragon-GetHealthStatusRequest) | [GetHealthStatusResponse](#tetragon-GetHealthStatusResponse) |  |
| AddTracingPolicy | [AddTracingPolicyRequest](#tetragon-AddTracingPolicyRequest) | [AddTracingPolicyResponse](#tetragon-AddTracingPolicyResponse) |  |
| DeleteTracingPolicy | [DeleteTracingPolicyRequest](#tetragon-DeleteTracingPolicyRequest) | [DeleteTracingPolicyResponse](#tetragon-DeleteTracingPolicyResponse) |  |
| ListTracingPolicies | [ListTracingPoliciesRequest](#tetragon-ListTracingPoliciesRequest) | [ListTracingPoliciesResponse](#tetragon-ListTracingPoliciesResponse) |  |
| ConfigureTracingPolicy | [ConfigureTracingPolicyRequest](#tetragon-ConfigureTracingPolicyRequest) | [ConfigureTracingPolicyResponse](#tetragon-ConfigureTracingPolicyResponse) | `ConfigureTracingPolicy` 用于配置已加载的追踪策略，可以启用或停用策略，也可以在策略执行模式与监控模式之间切换。一次请求多项更改且出现错误时，可能只应用其中一部分更改。配置追踪策略是一项非原子操作。 |
| EnableTracingPolicy | [EnableTracingPolicyRequest](#tetragon-EnableTracingPolicyRequest) | [EnableTracingPolicyResponse](#tetragon-EnableTracingPolicyResponse) |  |
| DisableTracingPolicy | [DisableTracingPolicyRequest](#tetragon-DisableTracingPolicyRequest) | [DisableTracingPolicyResponse](#tetragon-DisableTracingPolicyResponse) |  |
| ListSensors | [ListSensorsRequest](#tetragon-ListSensorsRequest) | [ListSensorsResponse](#tetragon-ListSensorsResponse) |  |
| EnableSensor | [EnableSensorRequest](#tetragon-EnableSensorRequest) | [EnableSensorResponse](#tetragon-EnableSensorResponse) |  |
| DisableSensor | [DisableSensorRequest](#tetragon-DisableSensorRequest) | [DisableSensorResponse](#tetragon-DisableSensorResponse) |  |
| RemoveSensor | [RemoveSensorRequest](#tetragon-RemoveSensorRequest) | [RemoveSensorResponse](#tetragon-RemoveSensorResponse) |  |
| ListDomains | [ListDomainsRequest](#tetragon-ListDomainsRequest) | [ListDomainsResponse](#tetragon-ListDomainsResponse) |  |
| GetVersion | [GetVersionRequest](#tetragon-GetVersionRequest) | [GetVersionResponse](#tetragon-GetVersionResponse) |  |
| GetInfo | [GetInfoRequest](#tetragon-GetInfoRequest) | [GetInfoResponse](#tetragon-GetInfoResponse) |  |
| RuntimeHook | [RuntimeHookRequest](#tetragon-RuntimeHookRequest) | [RuntimeHookResponse](#tetragon-RuntimeHookResponse) |  |
| GetDebug | [GetDebugRequest](#tetragon-GetDebugRequest) | [GetDebugResponse](#tetragon-GetDebugResponse) |  |
| SetDebug | [SetDebugRequest](#tetragon-SetDebugRequest) | [SetDebugResponse](#tetragon-SetDebugResponse) |  |

## 标量值类型 {#scalar-value-types}

| .proto 类型 | 说明 | C++ | Java | Python | Go | C# | PHP | Ruby |
| ----------- | ----- | --- | ---- | ------ | -- | -- | --- | ---- |
| <a name="double" /> double |  | double | double | float | float64 | double | float | Float |
| <a name="float" /> float |  | float | float | float | float32 | float | float | Float |
| <a name="int32" /> int32 | 采用变长编码。对负数的编码效率较低。如果字段可能包含负数，请使用 `sint32`。 | int32 | int | int | int32 | int | integer | Bignum 或 Fixnum（按需选择） |
| <a name="int64" /> int64 | 采用变长编码。对负数的编码效率较低。如果字段可能包含负数，请使用 `sint64`。 | int64 | long | int/long | int64 | long | integer/string | Bignum |
| <a name="uint32" /> uint32 | 采用变长编码。 | uint32 | int | int/long | uint32 | uint | integer | Bignum 或 Fixnum（按需选择） |
| <a name="uint64" /> uint64 | 采用变长编码。 | uint64 | long | int/long | uint64 | ulong | integer/string | Bignum 或 Fixnum（按需选择） |
| <a name="sint32" /> sint32 | 采用变长编码的有符号整数，与普通 `int32` 相比，对负数的编码效率更高。 | int32 | int | int | int32 | int | integer | Bignum 或 Fixnum（按需选择） |
| <a name="sint64" /> sint64 | 采用变长编码的有符号整数，与普通 `int64` 相比，对负数的编码效率更高。 | int64 | long | int/long | int64 | long | integer/string | Bignum |
| <a name="fixed32" /> fixed32 | 固定占用 4 字节。如果值通常大于 2^28，此类型比 `uint32` 更高效。 | uint32 | int | int | uint32 | uint | integer | Bignum 或 Fixnum（按需选择） |
| <a name="fixed64" /> fixed64 | 固定占用 8 字节。如果值通常大于 2^56，此类型比 `uint64` 更高效。 | uint64 | long | int/long | uint64 | ulong | integer/string | Bignum |
| <a name="sfixed32" /> sfixed32 | 固定占用 4 字节。 | int32 | int | int | int32 | int | integer | Bignum 或 Fixnum（按需选择） |
| <a name="sfixed64" /> sfixed64 | 固定占用 8 字节。 | int64 | long | int/long | int64 | long | integer/string | Bignum |
| <a name="bool" /> bool |  | bool | boolean | boolean | bool | bool | boolean | TrueClass/FalseClass |
| <a name="string" /> string | 字符串必须包含采用 UTF-8 编码或 7 位 ASCII 编码的文本。 | string | String | str/unicode | string | string | string | String (UTF-8) |
| <a name="bytes" /> bytes | 可包含任意字节序列。 | string | ByteString | str | []byte | ByteString | string | String (ASCII-8BIT) |
