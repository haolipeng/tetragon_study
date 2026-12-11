---
title: "使用场景"
weight: 6
description: >
  本节介绍监控进程、文件和网络活动以及执行安全策略的使用场景。
---

Tetragon 默认监控进程生命周期。详情见[进程生命周期使用场景]({{< ref "/docs/use-cases/process-lifecycle/" >}})。

对于更复杂的场景，Tetragon 可通过 kprobe 观测任意内核调用，也能观测追踪点。为此，需要使用名为 [TracingPolicy]({{< ref "/docs/concepts/tracing-policy" >}}) 的自定义资源扩展和配置 Tetragon。配置后可生成 `process_tracepoint` 和 `process_kprobes` 事件。

