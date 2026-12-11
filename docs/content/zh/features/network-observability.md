---
title: "使用 Tetragon 增强网络可观测性"
description: "结合 Kubernetes 上下文关联网络事件、进程和工作负载，提高安全性并便于排查故障。"
layout: "features"
body_class: "td-home"

hero:
  title: "网络可观测性"
  intro: "Tetragon 的网络可观测性功能可详细记录进程建立的网络连接等事件。"
  videoID: "CiNnro9o-LM"

contentTitle: "云原生环境的网络可观测性"

tagline: "Tetragon 提供可用于排查和处置的网络信息"

features:
  - title: "按进程监控网络活动"
    description: "将每个网络事件关联到触发它的进程和工作负载，获取完整上下文。"
    icon: "monitoring"
  - title: "查看套接字生命周期"
    description: "跟踪套接字的整个生命周期，包括连接、收发字节数和套接字事件。"
    icon: "socket-plug"
  - title: "补充 Kubernetes 元数据"
    description: "为网络事件补充 Pod 标签、命名空间等 Kubernetes 身份信息。"
    icon: "table"
  - title: "全面查看网络活动"
    description: "在整个云原生环境中查看网络活动，更快排查故障并加强安全防护。"
    icon: "eye"
---

网络监控对云原生环境至关重要，但监控数据常常缺少触发网络活动的进程和工作负载信息。传统可观测性工具通常只记录连接，难以说明是哪个进程发起了连接，以及该进程如何与其他工作负载和端点交互。上下文不足会增加检测异常和分析根因的难度。

Tetragon 将每个网络事件直接关联到触发它的进程和工作负载。它追踪套接字的整个生命周期，记录本地或外部端点的连接与收发字节数，并为套接字事件补充 Kubernetes 元数据。通过将套接字活动与 Kubernetes 身份关联，Tetragon 可在较低开销下全面观察环境中的网络活动，并可随部署规模扩展。这些数据可以帮助团队更快排查故障并加强安全防护。
