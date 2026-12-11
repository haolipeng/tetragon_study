---
title: "标签"
weight: 3
description: "使用标签对事件分类"
---

标签是追踪策略的可选字段，用于为生成的事件分类。

## 简介 {#introduction}

标签在追踪策略中指定，并随生成的事件一同输出。

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "file-monitoring-filtered"
spec:
  kprobes:
  - call: "security_file_permission"
    message: "Sensitive file system write operation"
    syscall: false
    args:
    - index: 0
      type: "file" # (struct file *) used for getting the path
    - index: 1
      type: "int" # 0x04 is MAY_READ, 0x02 is MAY_WRITE
    selectors:
    - matchArgs:
      - index: 0
        operator: "Prefix"
        values:
        - "/etc"              # Writes to sensitive directories
        - "/boot"
        - "/lib"
        - "/lib64"
        - "/bin"
        - "/usr/lib"
        - "/usr/local/lib"
        - "/usr/local/sbin"
        - "/usr/local/bin"
        - "/usr/bin"
        - "/usr/sbin"
        - "/var/log"          # Writes to logs
        - "/dev/log"
        - "/root/.ssh"        # Writes to sensitive files add here.
      - index: 1
        operator: "Equal"
        values:
        - "2" # MAY_WRITE
    tags: [ "observability.filesystem", "observability.process" ]
```

每个 kprobe 调用最多可设置 16 个标签。

## 命名空间 {#namespaces}

### 可观测性命名空间 {#observability-namespace}

此命名空间中的事件用于采集和导出系统内部状态数据。

* "observability.filesystem" 表示文件系统操作事件。
* "observability.privilege_escalation" 表示用户或进程权限提升事件。
* "observability.process" 表示 Linux 程序的实例执行事件。

## 用户定义的标签 {#user-defined-tags}

用户可以在追踪策略中定义自己的标签。官方支持的标签见[命名空间](#namespaces)。
