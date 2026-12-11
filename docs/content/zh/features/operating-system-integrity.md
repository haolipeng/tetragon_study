---
title: "使用 Tetragon 实时监控操作系统完整性"
description: "实时监控内核模块和 eBPF 程序，保护系统完整性。"
layout: "features"
body_class: "td-home"

hero:
  title: "操作系统完整性"
  intro: "使用 Tetragon 观察内核模块操作、eBPF 子系统活动和进程注入。"
  videoID: "UBVTJ0LeXxc"

contentTitle: "审计 eBPF 子系统交互和内核模块"

tagline: "Tetragon 帮助安全团队监控宿主机系统变更"

features:
  - title: "内核模块审计记录"
    description: "跟踪内核模块的加载和卸载，并识别发起操作的进程或容器。"
    icon: "monitoring"
  - title: "eBPF 子系统可观测性"
    description: "监控 eBPF 程序的加载和交互，检测可疑活动和潜在威胁。"
    icon: "telescope-green"
---

现代容器化环境往往要动态调整宿主机系统，例如加载内核模块或修改内核参数，才能提供所需功能。这种灵活性也带来风险。攻击者可能滥用相关能力加载未经授权的内核模块、改变系统行为，或隐藏活动痕迹。安全团队需要判断这些关键内核组件的活动属于正常操作还是恶意篡改。

Tetragon 实时监控内核模块的加载和卸载，并识别相关的进程或容器。它记录模块是否签名等细节，帮助确认只有经过验证的代码进入内核。Tetragon 也监控 eBPF 子系统，以便发现可疑的程序加载或交互。这些信息有助于安全团队快速检测、调查和响应潜在威胁，在保障操作系统完整性的同时满足现代应用对灵活性的要求。
