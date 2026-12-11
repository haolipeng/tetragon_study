---
title: "Linux 进程凭据"
weight: 4
description: "监控 Linux 进程凭据"
---

在 Linux 中，每个进程都关联用户 ID、组 ID、能力、安全管理标志、密钥环和 LSM 安全信息。进程对其他对象执行操作时，内核会依据这些信息进行安全检查。这些信息统称为任务权限或[进程凭据](https://www.kernel.org/doc/html/latest/security/credentials.html#task-credentials)。

执行特权操作或以其他用户身份执行命令时，通常需要更改进程凭据。例如，[sudo](https://www.sudo.ws/) 可以获取较高权限，以 root 或其他用户身份运行命令。服务或容器也可以在运行过程中获取较高权限，以执行受限操作。

## Linux 进程凭据的组成 {#composition-of-linux-process-credentials}

### 传统 UNIX 凭据 {#traditional-unix-credentials}

- 实际用户 ID
- 实际组 ID
- 有效用户 ID、保存的用户 ID、文件系统用户 ID
- 有效组 ID、保存的组 ID、文件系统组 ID
- 附加组

### Linux 能力 {#linux-capabilities}

- 许可能力集规定有效能力集的上限。
- 可继承能力集中的能力可能在调用 `execve(2)` 后保留。
- 有效能力集包含任务实际可以使用的能力。
- 能力边界集限制调用 `execve(2)` 后可继承的能力，尤其是在执行将以 UID 0 运行的二进制文件时。

### 安全管理标志（securebits）。 {#secure-management-flags-securebits}

这些标志控制执行 `execve(2)` 等操作时，UID、GID 和能力如何变更和继承。

### Linux 安全模块（LSM） {#linux-security-module-lsm}

[LSM 框架](https://www.kernel.org/doc/html/latest/admin-guide/LSM/index.html)允许内核扩展在各个安全检查点注册挂钩。LSM 可进一步限制任务允许执行的操作。

## 使用 Tetragon 监控进程凭据 {#tetragon-process-credentials-monitoring}

监控 Linux 进程凭据有助于识别以高权限运行的程序。Tetragon 以 [`process_credentials`]({{< ref "/docs/reference/grpc-api#processcredentials" >}}) 对象提供 Linux 进程凭据。

可以在[系统调用层](/docs/use-cases/linux-process-credentials/syscalls-monitoring)或[内核内部函数](/docs/use-cases/linux-process-credentials/monitor-changes-at-kernel)中监控凭据变更。

一般建议在内核内部函数中监控。详情参见[内核层监控与系统调用层监控的优缺点](/docs/use-cases/linux-process-credentials/monitor-changes-at-kernel#advantages-and-disadvantages-of-kernel-layer-monitoring-compared-to-the-system-call-layer)。
