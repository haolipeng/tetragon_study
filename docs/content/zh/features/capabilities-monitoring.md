---
title: "使用 Tetragon 实时监控特权操作"
description: "跟踪 Kubernetes 中的 Linux 能力检查和特权操作，精确控制权限并增强安全性。"
layout: "features"
body_class: "td-home"

hero:
  title: "能力监控"
  intro: "实时监控并记录内核为应用程序执行的特权操作所做的能力检查。"
  videoID: "WZXC5MLo7HI"

contentTitle: "查看特权操作详情"

tagline: "Tetragon 帮助安全团队检测并防止特权滥用"

features:
  - title: "实时监控特权操作"
    description: "实时观察并记录 Linux 能力检查，了解进程执行的特权操作。"
    icon: "monitoring"
  - title: "记录能力检查的上下文"
    description: "捕获请求的能力、进程身份和访问判定等元数据，便于精确分析。"
    icon: "search-activity-blue"
  - title: "增强 Kubernetes 安全性"
    description: "查找不必要的权限和错误配置，细化 Pod 和容器的安全上下文。"
    icon: "shield-lock-green"
  - title: "主动管理权限"
    description: "识别并管理 Kubernetes 环境中工作负载实际需要的能力，降低安全风险。"
    icon: "management"
---

以高权限或提升后的权限运行的进程可能绕过关键安全控制，或执行未经授权的操作。例如，配置错误的 Kubernetes 工作负载可能请求过宽的权限，增加被利用的风险。要保障环境安全，必须认清哪些进程正在使用提升后的权限，以及它们实际需要哪些能力。安全团队往往难以准确识别和管理 Kubernetes 应用所需的能力。缺少工作负载的实际使用数据时，Linux 能力就容易授予过多。

Tetragon 实时观察并记录 Linux 能力检查，帮助安全团队掌握 Kubernetes 环境中的特权操作。内核判断某个进程能否执行特权操作时，Tetragon 会捕获该事件并记录请求的能力、进程身份及访问判定（允许或拒绝）。这些数据可用于确认实际使用的能力，细化 Pod 和容器的安全上下文，找出多余权限并收紧整个 Kubernetes 集群的安全配置。
