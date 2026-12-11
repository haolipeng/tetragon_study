---
title: "参数类型"
weight: 2
description: "用于提取数据的参数类型"
---

每项参数定义都会指定从内核参数提取的数据类型。支持简单的 POD 类型，也可以从若干复杂的内核对象中提取相关数据。

下文介绍以下数据类型。
- [`sint8, int8`](#int8)
- [`uint8`](#uint8)
- [`sint16, int16`](#int16)
- [`uint16`](#uint16)
- [`int, sint32, int32`](#int)
- [`uint32`](#uint32)
- [`long, sint64, int64`](#long)
- [`ulong, uint64, size_t`](#ulong)
- [`string`](#string)
- [`skb`](#skb)
- [`sock`](#sock)
- [`char_buf`](#char_buf)
- [`char_iovec`](#char_iovec)
- [`filename`](#filename)
- [`fd`](#fd)
- [`cred`](#cred)
- [`const_buf`](#const_buf)
- [`nop`](#nop)
- [`bpf_attr`](#bpf_attr)
- [`perf_event`](#perf_event)
- [`bpf_map`](#bpf_map)
- [`bpf_prog`](#bpf_prog)
- [`user_namespace`](#user_namespace)
- [`capability`](#capability)
- [`kiocb`](#kiocb)
- [`iov_iter`](#iov_iter)
- [`load_info`](#load_info)
- [`module`](#module)
- [`syscall64`](#syscall64)
- [`kernel_cap_t`](#kernel_cap_t)
- [`cap_inheritable`](#cap_inheritable)
- [`cap_permitted`](#cap_permitted)
- [`cap_effective`](#cap_effective)
- [`linux_binprm`](#linux_binprm)
- [`data_loc`](#data_loc)
- [`net_device`](#net_device)
- [`sockaddr`](#sockaddr)
- [`sockaddr_un`](#sockaddr_un)
- [`socket`](#socket)
- [`file`](#file)
- [`dentry`](#dentry)
- [`path`](#path)

{{< note >}}
`int8`、`uint8`、`int16`、`uint16`、`int32`、`uint32`、`int64` 和 `uint64` 等所有整数类型均可在 `matchArgs` 或 `matchData` 中使用 `Equal`、`NotEqual`、`GT`、`LT` 和 `Mask` 操作符。
{{< /note >}}

<a name="int8"></a>

## `sint8, int8`

提取 8 位有符号整数。

## `uint8`

提取 8 位无符号整数。

<a name="int16"></a>

## `sint16, int16`

提取 16 位有符号整数。

## `uint16`

提取 16 位无符号整数。

<a name="int"></a>

## `int, sint32, int32`

提取 32 位有符号整数。

## `uint32`

提取 32 位无符号整数。

<a name="long"></a>

## `long, sint64, int64`

提取 64 位有符号整数。

<a name="ulong"></a>

## `ulong, uint64, size_t`

提取 64 位无符号整数。

## `string`

提取以零字节结尾的字符串。

在 `matchArgs` 或 `matchData` 中，可以使用 `Equal`、`NotEqual`、`Prefix`、`Postfix`、`SubString`（6.17 及以上）或 `SubStringIgnoreCase`（6.19 及以上）操作符。

## `skb`

`skb` 表示内核 `struct sk_buff`（套接字缓冲区）对象。它提取网络数据包信息，包括源地址、目标地址、端口和协议。

在 `matchArgs` 或 `matchData` 中，可以使用网络操作符 `SAddr`、`DAddr`、`SPort`、`DPort`、`Protocol`，以及取反操作符 `NotSAddr`、`NotDAddr`、`NotSPort`、`NotDPort`。地址值支持 CIDR 表示法。

## `sock`

`sock` 表示内核 `struct sock` 对象，即套接字在网络层的表示。它提取套接字地址族、类型、状态和地址信息。

在 `matchArgs` 或 `matchData` 中，可以使用网络操作符 `SAddr`、`DAddr`、`SPort`、`DPort`、`Protocol`、`Family` 或 `State`。

## `char_buf`

`char_buf` 表示字符缓冲区。使用该类型时，请通过 `sizeFromArgIndex` 引用另一个参数来指定缓冲区大小，或通过 `returnCopy` 使用返回值确定大小。

在 `matchArgs` 或 `matchData` 中，可以使用 `Equal`、`NotEqual`、`Prefix`、`Postfix`、`SubString`（6.17 及以上）或 `SubStringIgnoreCase`（6.19 及以上）操作符。

## `char_iovec`

`char_iovec` 表示分散与聚集 I/O 操作使用的 I/O 向量（`struct iovec`）。使用 `sizeFromArgIndex` 指定向量数量。

在 `matchArgs` 或 `matchData` 中，可以使用 `Equal`、`NotEqual`、`Prefix` 或 `Postfix` 操作符。

## `filename`

`filename` 表示内核 `struct filename` 对象，提取用户提供的文件名字符串。

在 `matchArgs` 或 `matchData` 中，可以对路径字符串使用 `Equal`、`NotEqual`、`Prefix`、`Postfix`、`SubString`（6.17 及以上）或 `SubStringIgnoreCase`（6.19 及以上）操作符。

## `fd`

`fd` 表示文件描述符。Tetragon 会解析文件描述符，提取其关联的文件路径。

在 `matchArgs` 或 `matchData` 中，可以对路径字符串使用 `Equal`、`NotEqual`、`Prefix`、`Postfix`、`SubString`（6.17 及以上）或 `SubStringIgnoreCase`（6.19 及以上）操作符。

## `cred`

`cred` 表示内核 `struct cred` 对象，其中包含进程的 UID、GID 和能力等凭据。

## `const_buf`

`const_buf` 表示大小固定且静态已知的缓冲区。通过 `size` 字段指定缓冲区大小。

## `nop`

`nop` 指示 Tetragon 不读取当前参数。该参数位置不会提取任何数据。

## `bpf_attr`

`bpf_attr` 表示 `bpf()` 系统调用中用于 BPF 操作的 `union bpf_attr` 结构。

## `perf_event`

`perf_event` 表示用于性能监控的内核 `struct perf_event` 对象。

## `bpf_map`

`bpf_map` 表示内核 `struct bpf_map` 对象，用于提取 BPF 映射的名称、类型、键和值的大小等信息。

## `bpf_prog`

`bpf_prog` 表示内核 `struct bpf_prog` 对象，用于提取 BPF 程序的名称和类型等信息。

## `user_namespace`

`user_namespace` 表示内核 `struct user_namespace` 对象，用于提取命名空间标识符。

## `capability`

`capability` 表示正在检查或修改的 Linux 能力值。

## `kiocb`

`kiocb` 表示内核 `struct kiocb`（内核 I/O 控制块）对象，用于提取该 I/O 操作关联的文件路径。

在 `matchArgs` 或 `matchData` 中，可以对路径字符串使用 `Equal`、`NotEqual`、`Prefix` 或 `Postfix` 操作符。

路径的通用限制见[路径提取限制](#pathlimits)。

## `iov_iter`

`iov_iter` 表示内核 `struct iov_iter` 对象，即跨一个或多个缓冲区执行 I/O 操作时使用的迭代器。

## `load_info`

`load_info` 表示内核 `struct load_info` 对象，包含正在加载的内核模块的信息。

## `module`

`module` 表示内核 `struct module` 对象，用于提取内核模块的名称等信息。

## `syscall64`

`syscall64` 表示可区分 64 位和 32 位系统调用 ABI 的系统调用 ID。它输出一个带系统调用编号和 ABI（如 `x64`、`i386`）的 `SyscallId` 对象。通常与 `raw_syscalls` 追踪点一起使用，也可以通过 `InMap` 操作符按系统调用名称筛选。

## `kernel_cap_t`

`kernel_cap_t` 表示存放完整 Linux 能力集合的内核能力位掩码。

## `cap_inheritable`

`cap_inheritable` 从进程凭据（`struct cred`）中提取可继承能力集合。

## `cap_permitted`

`cap_permitted` 从进程凭据（`struct cred`）中提取许可能力集合。

## `cap_effective`

`cap_effective` 从进程凭据（`struct cred`）中提取有效能力集合。

## `linux_binprm`

`linux_binprm` 表示内核 `struct linux_binprm` 对象，用于提取 `struct linux_binprm::file` 的完整路径。

在 `matchArgs` 或 `matchData` 中，可以对路径字符串使用 `Equal`、`NotEqual`、`Prefix`、`Postfix`、`SubString`（6.17 及以上）或 `SubStringIgnoreCase`（6.19 及以上）操作符。

路径的通用限制见[路径提取限制](#pathlimits)。

## `data_loc`

`data_loc` 与追踪点搭配使用，通过内核的 `__data_loc` 机制从动态确定的位置提取字符串数据。

在 `matchArgs` 或 `matchData` 中，可以使用 `Equal`、`NotEqual`、`Prefix`、`Postfix`、`SubString`（6.17 及以上）或 `SubStringIgnoreCase`（6.19 及以上）操作符。

## `net_device`

`net_device` 表示内核 `struct net_device` 对象，用于提取网络设备名称，例如 `eth0` 或 `lo`。

在 `matchArgs` 或 `matchData` 中，可以对设备名称字符串使用 `Equal`、`NotEqual`、`Prefix`、`Postfix`、`SubString`（6.17 及以上）或 `SubStringIgnoreCase`（6.19 及以上）操作符。

## `sockaddr`

`sockaddr` 表示内核 `struct sockaddr` 对象，用于提取地址族、IP 地址、端口或 Unix 套接字路径等套接字地址信息。

在 `matchArgs` 或 `matchData` 中，可以使用 `SAddr`、`SPort` 或 `Family` 操作符。`sockaddr` 不支持目标操作符 `DAddr` 和 `DPort`。

## `sockaddr_un`

`sockaddr_un` 表示 Unix 域套接字使用的内核 `struct sockaddr_un` 对象，用于提取套接字地址族和路径。文件系统路径按原样返回，抽象套接字名称以 `@` 开头。

在 `matchArgs` 或 `matchData` 中，可以使用 `Equal`、`NotEqual`、`Prefix`、`NotPrefix` 或 `Family` 操作符。不支持端口、协议和状态操作符。

## `socket`

`socket` 表示内核 `struct socket` 对象（BSD 套接字层），它与网络层使用的 `struct sock` 不同。

在 `matchArgs` 或 `matchData` 中，可以使用网络操作符 `SAddr`、`DAddr`、`SPort`、`DPort`、`Protocol`、`Family` 或 `State`。

## `file`

`file` 表示内核 `struct file` 对象，用于提取文件的完整路径。

在 `matchArgs` 或 `matchData` 中，可以对路径字符串使用 `Equal`、`NotEqual`、`Prefix`、`Postfix`、`SubString`（6.17 及以上）或 `SubStringIgnoreCase`（6.19 及以上）操作符。

路径的通用限制见[路径提取限制](#pathlimits)。该类型也支持[文件类型筛选]({{< ref "selectors.md#file-type-filtering" >}})。

## `dentry`

`dentry` 表示内核 `struct dentry` 对象，用于提取**单个挂载点**内的相关路径。

仅凭 `struct dentry` 无法获取挂载信息，Tetragon 因此无法跨越路径中的挂载点。

在 `matchArgs` 或 `matchData` 中，可以对路径字符串使用 `Equal`、`NotEqual`、`Prefix`、`Postfix`、`SubString`（6.17 及以上）或 `SubStringIgnoreCase`（6.19 及以上）操作符。

路径的通用限制见[路径提取限制](#pathlimits)。

## `path`

`path` 表示内核 `struct path` 对象，可以提取关联路径。该类型也支持[文件类型筛选]({{< ref "selectors.md#file-type-filtering" >}})。

在 `matchArgs` 或 `matchData` 中，可以对路径字符串使用 `Equal`、`NotEqual`、`Prefix`、`Postfix`、`SubString`（6.17 及以上）或 `SubStringIgnoreCase`（6.19 及以上）操作符。

<a name="pathlimits"></a>

{{< caution >}}
只有 `v5.3` 及更高版本内核支持提取完整路径。

在较早的内核中，路径最多包含 256 个组成部分。在最多提取 4096 字节的同时，也最多只能提取 256 个路径条目，包括各级目录与文件名。
{{< /caution >}}
