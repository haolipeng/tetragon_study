---
title: "安全配置档案"
weight: 6
description: "观测和记录安全事件"
---

Tetragon 可以观测各类安全事件，也可以强制执行安全策略。

[记录 Linux 能力的使用情况]({{< ref "/docs/use-cases/security-profiles/record-linux-capabilities" >}})介绍如何监控和记录内核在代表应用执行特权操作时进行的[能力](https://man7.org/linux/man-pages/man7/capabilities.7.html)检查。这些记录可用于分析和生成 Pod 与容器的安全配置档案。
