---
title: "使用 Tetragon 监控权限和能力"
description: "在内核层监控进程凭据的变化，检测可疑活动。"
layout: "features"
body_class: "td-home"

hero:
  title: "权限监控"
  intro: "Tetragon 监控 Kubernetes 环境中的进程行为和权限变化。"
  videoID: "2BIe4VmSYyQ"

contentTitle: "监控权限提升"

tagline: "Tetragon 帮助安全团队检测并防止特权滥用"

features:
  - title: "实时监控凭据"
    description: "实时跟踪用户 ID、组 ID 和能力的变化。"
    icon: "monitoring"
  - title: "观测系统调用和内核活动"
    description: "在系统调用上设置挂钩，实时捕获凭据操作详情。"
    icon: "search-activity-blue"
  - title: "抗篡改的可观测性"
    description: "在内核层跟踪执行上下文，可靠检测凭据变化。"
    icon: "telescope-green"
  - title: "检测可疑活动"
    description: "发现 Kubernetes 集群和 Linux 环境中未经授权的权限变更，防止系统失陷。"
    icon: "target-blue"
---

Linux 进程的权限由用户 ID、组 ID、能力和安全标志等凭据决定。攻击者常利用这些凭据提升权限或绕过安全控制。若无法实时看到这些变化，安全团队就可能错过重要的入侵迹象。

Tetragon 在系统调用层和内核层实时监控进程凭据。它在操作凭据的系统调用上设置挂钩，记录哪些进程或容器尝试修改用户 ID、组 ID 或能力等信息。内核层监控可完整捕获凭据变化及其执行上下文，提高观测数据的可靠性和抗篡改性。安全团队可以快速发现 Kubernetes 集群和 Linux 环境中的可疑权限变化，及时了解可能影响系统完整性的凭据操作。
