---
title: "追踪策略"
weight: 2
description: "TracingPolicy 自定义资源文档"
---

`TracingPolicy` 是 Tetragon 提供的可配置 Kubernetes 自定义资源（CR）。用户可以追踪内核中的任意事件，也可以定义匹配事件后执行的操作。策略由挂钩点和选择器组成，支持 kprobe、追踪点和 uprobe 等挂钩点。选择器负责在内核中筛选事件并指定操作。详见[挂钩点]({{< ref "/docs/concepts/tracing-policy/hooks" >}})和[选择器]({{< ref "/docs/concepts/tracing-policy/selectors" >}})。

完整的自定义资源定义（CRD）见[追踪策略 API]({{< ref "/docs/reference/tracing-policy" >}})文档。

{{< caution >}}
`TracingPolicy` 提供底层配置能力，需要了解 Linux 内核和容器，才能避开检查到使用间（TOCTOU）错误等意外问题。
{{< /caution >}}

Tetragon 支持在运行时加载和卸载追踪策略，也可用命令行标志在启动时加载。
- 在 Kubernetes 中，可用 `kubectl` 添加或移除 `TracingPolicy`。
- 可以用 `tetra` gRPC 命令行工具添加和移除 `TracingPolicy`。
- 可以用 `--tracing-policy` 和 `--tracing-policy-dir` 标志在启动时静态加载策略。详见[守护进程配置]({{< ref
  "/docs/reference/daemon-configuration#configure-tracing-policies-location" >}})。


追踪策略采用 Kubernetes 自定义资源的结构。使用后两种加载方式时，也可以在非 Kubernetes 环境中使用它们。

Tetragon 按域存储策略。上述各方式只影响其所在域中的策略。通过按域划分，三种方式的行为保持一致且可预测。
- Kubernetes 操作作用于 `k8s` 域。
- Tetra 操作作用于 `grpc` 域。
- 静态加载的策略属于 `static` 域。

用以下命令可查看当前已加载的域。
```shell
tetra tracingpolicy domains
```
输出应类似于下例。
```
[grpc static]
```