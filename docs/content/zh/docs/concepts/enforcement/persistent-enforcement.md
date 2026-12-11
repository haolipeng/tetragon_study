---
title: "策略持续生效"
weight: 1
description: "让安全策略在 Tetragon 退出后继续生效"
---

本页介绍如何让已加载的安全策略在 Tetragon 退出后继续生效。

## 原理 {#concept}

使用 `--keep-sensors-on-exit` 选项，让安全策略在 Tetragon 进程退出后继续生效。

Tetragon 进程退出时，策略固定在 sysfs BPF 文件树的 `/sys/fs/bpf/tetragon` 目录下，因此仍然生效。

新的 Tetragon 进程启动时会执行以下操作。

- 检查 `/sys/fs/bpf/tetragon` 是否存在。如果存在，将其移至 `/sys/fs/bpf/tetragon_old`。
- 加载已配置的策略。
- 删除 `/sys/fs/bpf/tetragon_old` 目录。

## 示例 {#example}

本示例展示一条追踪策略如何在 Tetragon 退出后继续生效。

1. 下列追踪策略会终止所有访问 `/tmp/tetragon` 文件的进程。

   ```yaml
   apiVersion: cilium.io/v1alpha1
   kind: TracingPolicy
   metadata:
    name: "enforcement"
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
      - matchArgs:
        - index: 1
          operator: "Equal"
          values:
          - "/tmp/tetragon"
        matchActions:
        - action: Sigkill
   ```

1. 使用上述策略和 `--keep-sensors-on-exit` 选项启动 Tetragon。

   ```shell
   tetragon --bpf-lib bpf/objs/ --keep-sensors-on-exit --tracing-policy enforcement.yaml
   ```

1. 验证策略已经生效。

   ```shell
   cat /tmp/tetragon
   ```

   输出应类似于下例。

   ```
   Killed
   ```

1. 按 <kbd>CTRL+C</kbd> 终止 Tetragon。

   ```
   time="2024-07-26T14:47:45Z" level=info msg="Perf ring buffer size (bytes)" percpu=68K total=272K
   time="2024-07-26T14:47:45Z" level=info msg="Perf ring buffer events queue size (events)" size=63K
   time="2024-07-26T14:47:45Z" level=info msg="Listening for events..."
   ^C
   time="2024-07-26T14:50:50Z" level=info msg="Received signal interrupt, shutting down..."
   time="2024-07-26T14:50:50Z" level=info msg="Listening for events completed." error="context canceled"
   ```

1. 验证策略**仍然**生效。

   ```shell
   cat /tmp/tetragon
   ```

   输出仍应与下例类似。

   ```
   Killed
   ```

## 限制 {#limitations}

目前，Tetragon 停止运行期间，策略仍会生效，但无法接收到事件。
