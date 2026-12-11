---
title: "概览"
weight: 1
description: >
  了解 Cilium Tetragon 及其功能
---

Cilium Tetragon 基于 eBPF，提供实时安全可观测性，并能在运行时执行安全策略。

Tetragon 可以检测安全相关的事件并作出响应，例如：

* 进程执行事件
* 系统调用活动
* I/O 活动，包括网络与文件访问

在 Kubernetes 中，Tetragon 能识别命名空间和 Pod 等 Kubernetes 标识，因此可以为单个工作负载配置安全事件检测。

{{< figure
    src="/images/smart_observability.png"
    caption="Tetragon 概览图"
    width=800px
    alt="示意图展示 Tetragon 的功能，以及它如何与 Kubernetes、内核和其他指标、日志、追踪或事件系统交互。"
>}}

## 功能概览 {#functionality-overview}

### eBPF 实时处理 {#ebpf-real-time}

Tetragon 是一款提供运行时安全可观测性与策略执行能力的工具。它通过 eBPF 直接在 Linux 内核中按策略筛选事件、阻止操作或采取其他响应措施。

对于可观测性场景，直接在内核中过滤事件可以大幅降低观测开销。eBPF 避免了代价较高的上下文切换和唤醒，尤其是在发送、读取或写入等高频操作中，从而减少资源消耗。Tetragon 在 eBPF 中提供了文件、套接字、二进制文件名称、命名空间和能力等多种过滤条件。用户可根据场景选择重要事件，并仅将这些事件传递给用户空间代理。

### eBPF 的灵活性 {#ebpf-flexibility}

Tetragon 可以在 Linux 内核的任何函数上设置挂钩，并按函数参数、返回值、进程元数据（如可执行文件名）、文件及其他属性筛选事件。用户可以编写追踪策略，应对各种安全与可观测性场景。仓库中提供了多项示例，其中一些收录在下方的快速入门中。你可以以这些示例为起点，为自己的场景编写策略，甚至追踪示例中从未涉及的内核函数。追踪哪些函数、应用哪些过滤条件，均由策略决定。

Tetragon 能在内核深层设置挂钩，在用户空间应用无法操作相关数据结构的位置读取数据，从而避开系统调用追踪的常见问题，包括数据读取错误、攻击者篡改，以及因缺页或其他用户空间与内核边界错误而造成的数据缺失。

Tetragon 的许多开发者也是内核开发者。凭借这些经验，他们编写了一系列追踪策略，覆盖许多常见的可观测性与安全场景。

### eBPF 感知内核状态 {#ebpf-kernel-aware}

Tetragon 通过 eBPF 获取 Linux 内核状态，并结合 Kubernetes 上下文或用户策略，创建可由内核实时执行的规则。这使 Tetragon 可以记录和约束进程的命名空间与能力，并关联套接字与进程、进程文件描述符与文件名等对象。例如，当应用更改权限时，可以通过策略发出告警，甚至在它完成当前系统调用、继续发起其他调用之前终止该进程。

## 后续阅读 {#whats-next}

- [快速入门]({{< ref "docs/getting-started" >}})介绍如何开始使用 Tetragon。
- [概念]({{< ref "docs/concepts" >}})介绍 Tetragon 事件。
