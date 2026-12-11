---
title: "日志级别"
weight: 2
description: "了解如何配置日志级别。"
---

调试时可以调整日志级别。默认日志级别由启动时的 log-level 选项设置。

* 使用 `--log-level=debug` 启用 debug 级别。
* 使用 `--log-level=trace` 启用 trace 级别。

## 在 Kubernetes 中更改日志级别 {#change-log-level-on-kubernetes}

{{< warning >}}
修改 Helm 的 debug 配置值后，Tetragon DaemonSet 的 Pod 会自动重启。
{{< /warning >}}

将 `tetragon.debug` 设为 `true` 可以更改 Tetragon DaemonSet 各 Pod 的日志级别。

## 动态更改日志级别 {#change-log-level-dynamically}

使用 `tetra loglevel` 子命令可以动态更改日志级别。`tetra` 需要访问 Tetragon 的 gRPC 服务端点，可通过 `--server-address` 配置端点。

{{< warning >}}
Tetragon 的 gRPC 服务默认只在 `localhost` 上公开。该命令仅修改 `--server-address` 指定的 Tetragon 实例的日志级别，包括 Tetragon 以 DaemonSet 运行的情况。
{{< /warning >}}

* 获取当前的日志级别。

  ```shell
  tetra loglevel get
  ```

* 动态更改日志级别，允许的值为 `[trace|debug|info|warning|error|fatal|panic]`。

  ```shell
  tetra loglevel set debug
  ```
