---
title: "使用 Tetragon 按 Kubernetes 身份应用策略"
description: "通过 eBPF 可观测性和运行时控制，为 Kubernetes 工作负载精确执行专用策略。"
layout: "features"
body_class: "td-home"

hero:
  title: "按 Kubernetes 身份应用策略"
  intro: "Tetragon 从设计之初就考虑了 Linux、容器和 Kubernetes 工作负载各自的需求。"
  videoID: "3sRJk7CgMyU"

contentTitle: "感知 Kubernetes 上下文的安全可观测性与运行时安全策略执行"

tagline: "通过 eBPF 可观测性和运行时控制，为 Kubernetes 工作负载精确执行专用策略。"

features:
  - title: "按 Kubernetes 身份应用策略"
    description: "使用内核内过滤，根据命名空间、Pod 标签和容器字段等 Kubernetes 属性执行策略。"
    icon: "gear"
  - title: "精确控制工作负载"
    description: "只监控或约束指定工作负载或高风险命名空间，减少噪声和开销。"
    icon: "monitor"
  - title: "动态执行策略"
    description: "随工作负载变化调整策略，适应 Kubernetes 环境动态且短暂的资源生命周期。"
    icon: "shield-code"
  - title: "支持多种 Kubernetes 容器运行时"
    description: "支持 containerd 和 CRI-O，可在多种 Kubernetes 环境中提供运行时安全能力。"
    icon: "telescope-blue"
---

传统安全环境通常假设基础设施固定，对所有目标应用同一套策略。这种方式很难适应 Kubernetes 集群，因为其中的工作负载不断变化、生命周期短且类型多样。这要求安全团队更精确地限定策略范围。范围过宽会产生过多噪声或性能开销，范围过窄则可能漏掉关键事件。

Tetragon 支持按 Kubernetes 身份应用策略。它借助 eBPF 在内核中按命名空间、Pod 标签和容器字段等属性过滤事件。安全团队可以精确选择要监控或约束的工作负载，只在有需要的地方启用安全可观测性和运行时安全策略执行，例如高风险命名空间或关键工作负载。
