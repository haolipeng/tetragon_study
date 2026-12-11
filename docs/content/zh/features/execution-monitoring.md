---
title: "使用 Tetragon 监控进程执行"
description: "实时掌握进程活动，结合 Kubernetes 上下文检测复杂威胁。"
layout: "features"
body_class: "td-home"

hero:
  title: "执行监控"
  intro: "Tetragon 提供全面的进程监控能力，可详细观察 Kubernetes 环境中的进程行为和执行情况。"
  videoID: "ix9mtT3ndKc"

tagline: "Tetragon 帮助安全团队根据进程活动开展调查和处置"

contentTitle: "了解复杂环境中的进程行为"

features:
  - title: "监控进程生命周期"
    description: "详细查看每个进程执行的二进制文件、命令行参数、UID、父进程及启动时间。"
    icon: "monitoring"
  - title: "Kubernetes 集成"
    description: "将进程与 Pod、命名空间和标签关联，获取完整的 Kubernetes 上下文。"
    icon: "socket-plug"
  - title: "尽早发现威胁"
    description: "深入监控 ELF 文件和其他二进制文件的执行以及特权进程的运行，及早发现潜在威胁。"
    icon: "target-green"
  - title: "分析可疑活动"
    description: "找出权限提升后的进程和可疑的父子进程关系，为后续调查提供线索。"
    icon: "search-activity-green"
---

许多安全团队都需要掌握环境中复杂的进程行为。现代应用和基础设施的规模与复杂性，使威胁检测和响应更加困难。

传统安全工具通常难以及时提供进程创建、执行和终止的细节，异常行为也就更难识别。判断进程是否意外启动、以提升后的权限运行或异常退出十分重要，有合适的工具才能高效完成。
