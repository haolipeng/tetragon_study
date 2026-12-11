---
title: "使用 Tetragon 实时监控文件完整性"
description: "借助 eBPF 在内核层监控文件，实时查看活动及其上下文，并在文件操作的内核执行路径上应用安全策略。"
layout: "features"
body_class: "td-home"

hero:
  title: "文件完整性监控"
  intro: "借助 eBPF 在内核层监控文件，实时查看活动及其上下文，并在文件操作的内核执行路径上应用安全策略。"
  videoID: "SiQm6N3ucyc"

tagline: "防止未经授权的资源访问"

contentTitle: "可扩展的文件完整性监控"

features:
  - title: "实时文件完整性监控"
    description: "使用基于 eBPF 的内核层监控实时捕获文件访问和修改。"
    icon: "monitoring"
  - title: "结合上下文分析"
    description: "将文件事件与进程身份、Kubernetes 工作负载等执行上下文关联，便于精确分析。"
    icon: "search-activity-blue"
  - title: "可扩展的灵活监控"
    description: "通过高效、易于扩展且表达能力丰富的策略，弥补传统文件完整性监控的局限。"
    icon: "settings"
  - title: "在内核操作路径上执行策略并响应威胁"
    description: "在内核层阻止未经授权的文件操作，持续检测并防范恶意行为。"
    icon: "target-blue"
---

对安全团队而言，保障系统中关键文件的完整性并不容易。定期扫描文件系统等传统文件完整性监控（FIM）方式常常漏过快速变化，或无法实时发现访问事件。

监控延迟给攻击者留下了访问或修改敏感文件而不被发现的机会。Inotify 等监控机制在可扩展性、表达能力上也有局限，难以按访问文件的进程身份等具体执行上下文筛选事件。

<div class="text-center">
    <img src="/images/use-cases/file-integrity-monitoring-illustration.jpg" alt="File Integrity Monitoring with eBPF and Tetragon" class="img-fluid mt-3 mb-4">
</div>

Tetragon 通过 eBPF 提供更高效、灵活且可扩展的文件完整性监控。它直接在内核中监控文件，在开销很小的情况下实时捕获文件访问和修改。它还会记录进程身份和 Kubernetes 工作负载等执行上下文，帮助准确判断谁访问了敏感文件以及访问的原因。

Tetragon 还能在文件操作的内核执行路径上应用安全策略，直接阻止未经授权的操作。即使文件经由硬链接、绑定挂载或重命名后的路径访问，Tetragon 也能检测并响应文件变化，帮助团队应对潜在威胁。
