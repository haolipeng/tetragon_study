---
title: "宿主机系统变更"
weight: 5
description: "监控宿主机系统变更"
---

有些 Pod 需要修改宿主机系统或内核参数来完成管理工作，例如加载内核模块来扩展操作系统功能，或管理宿主机的网络。

已失陷的容器也可能加载内核模块以隐藏其活动。

监控这类变更有助于查明哪些 Pod 和容器影响了宿主机系统。

## 监控 Linux 内核模块 {#monitor-linux-kernel-modules}

内核模块可以在运行时加载到内核镜像中，无须重启。Pod 和容器可加载模块并改变宿主机系统。[监控 Linux 内核模块]({{< ref "/docs/use-cases/host-system-changes/linux-kernel-modules" >}})介绍如何观测此类事件。
