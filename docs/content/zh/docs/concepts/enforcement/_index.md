---
title: "策略执行"
weight: 4
description: "Tetragon 如何在内核中执行安全策略"
---

Tetragon 可以在内核处理操作时执行安全策略。本节介绍支持的策略执行方式，以及编写策略时的注意事项。

Tetragon 支持两种策略执行方式。它可以覆盖函数的返回值，也可以向进程发送信号，例如 `SIGKILL`。


## 覆盖返回值 {#override-return-value}

覆盖调用的返回值后，原函数不会运行，调用方会收到替代值，通常是错误码。一般只有系统调用和安全检查函数支持这种方式。如何配置追踪策略覆盖返回值，详见 [Override 操作]({{< ref "/docs/concepts/tracing-policy/selectors#override-action" >}})。

## 信号 {#signals}

策略也可以通过发送信号来干预进程。例如，可以编写追踪策略，向满足条件的进程发送 `SIGKILL`，使该进程终止。详见 [Signal 操作]({{<ref "/docs/concepts/tracing-policy/selectors#signal-action" >}})。

发送 `SIGKILL` 信号可以同步终止进程和它的所有线程，但进程已经触发的操作可能仍会完成。例如，在 `write()` 系统调用中发送 `SIGKILL`，数据仍可能写入文件。在某些场景，只需停止进程并阻止它处理调用的返回值。如果还必须阻止操作完成，应同时使用 `Signal` 和 `Override`。
