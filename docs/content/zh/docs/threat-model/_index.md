--- 
title: "威胁模型"
weight: 12 
description: "Tetragon 的威胁模型"
---

## 范围与简介 {#scope-and-introduction}

本文介绍 Cilium 子项目 Tetragon 的威胁模型，帮助用户和运维人员了解其架构所涉及的安全风险、识别潜在攻击途径并部署有效的防护措施。[Tetragon](https://tetragon.io/) 是一款运行时安全策略执行与可观测性工具。它利用 eBPF 深入观测系统行为，并在内核层执行安全策略。阅读本模型需要了解 Kubernetes 架构、eBPF 基础和 [Tetragon 的整体架构]({{< ref "/docs/overview" >}})。本模型涵盖多种部署场景，包括在 Kubernetes 中通过 DaemonSet 部署、使用独立容器化代理，以及在单台主机上使用 systemd 管理服务。

{{< figure src="/images/smart_observability.png"
caption="Tetragon 架构概览"
width=800px
alt="Tetragon 功能示意图"
>}}

本文分析五类攻击者，各类攻击者具有不同的系统访问范围和权限。包括控制 Kubernetes 工作负载的攻击者、拥有有限主机权限的攻击者、拥有 root 等效权限的攻击者、已攻陷 Kubernetes API 服务器的攻击者，以及能拦截或篡改网络流量的攻击者。本模型假定 Tetragon 运行在补丁齐全且经过适当安全加固的系统上，适用时应遵循 [Kubernetes 安全最佳实践](https://kubernetes.io/docs/tasks/administer-cluster/securing-a-cluster/)。在此基础上，本文着重讨论 Tetragon 的设计与运行所涉及的威胁。

{{< note >}}
编写 Tetragon 追踪策略时，选择不合适的挂钩点可能造成安全和可见性缺口。这类风险源于策略设计。运维人员应仔细验证所选挂钩点能否实现预期的安全与可见性目标。
{{< /note >}}

## 攻击面分析 {#threat-surface-analysis}

Tetragon 支持多种部署架构。评估整体安全态势时，需要分别考虑各部署方式的攻击面。在 Kubernetes 中，Tetragon 以 DaemonSet 形式部署，每个节点运行一个代理。在 Kubernetes 之外，也可以通过容器或 systemd 运行独立代理。Kubernetes DaemonSet 部署与 Kubernetes API 紧密集成，依靠 API 分发和管理策略。这便于集中管控，同时依赖 Kubernetes 控制平面的安全。独立部署通过其他方式管理策略和收集事件，需评估本地文件访问和网络通信带来的风险。

## Tetragon 代理架构 {#tetragon-agent-architecture}

Tetragon 代理负责将 eBPF 程序加载到内核、收集事件并执行已配置的策略。代理拥有较高权限，是企图躲避检测或操纵安全控制的攻击者的重要目标。

在 Kubernetes 中，主要通过两个自定义资源定义（CRD）管理配置，即 [TracingPolicy]({{< ref "/docs/reference/tracing-policy/" >}}) 和 [TracingPolicyNamespaced]({{< ref "/docs/concepts/tracing-policy/k8s-filtering/#namespace-filtering" >}})。

这些 CRD 支持通过 Kubernetes API 集中管理策略。应配置严格的基于角色的访问控制（RBAC），以防未授权的策略变更。独立部署从主机上存放的 YAML 文件读取配置，其安全性取决于文件系统权限和主机访问控制。

代理可以提供 gRPC 端点供客户端连接。该端点可监听 Unix 域套接字（UDS）或本地网络端口。通过 Unix 域套接字监听通常能提供更好的隔离性。两种方式都需要严格的访问控制，以防未经授权的事件流拦截。

[事件导出]({{< ref "docs/concepts/events" >}})机制是代理的重要攻击面。Tetragon 支持通过多种通道输出事件，包括供 Kubernetes 容器日志采集的标准输出、JSON 日志文件，以及通过网络端口传输的 gRPC 事件流。系统行为和已检测到的安全事件可能涉及敏感信息。每种导出方式都需要可靠的安全控制来保护事件数据的机密性。Tetragon 的 Prometheus 指标端点也可能泄露信息。这些指标不直接包含安全事件，但可能暴露 Tetragon 的配置、性能特征和运行状态，为攻击者的侦察提供线索。

## Tetragon Operator 组件 {#tetragon-operator-component}

Tetragon Operator 在 Kubernetes 部署中负责管理自定义资源定义的生命周期。它拥有 Kubernetes API 服务器的特权访问权限，是需要重点保护的组件。

Tetragon Operator 注册以下自定义资源。

- TracingPolicy
- TracingPolicyNamespaced
- PodInfo

Operator 维护的 [PodInfo](https://github.com/cilium/tetragon/blob/main/operator/podinfo/podinfo_controller.go) CRD 充当键值存储，将 Pod IP 地址映射到工作负载对象，帮助 Tetragon 将网络活动和其他事件归因到具体的 Kubernetes 资源。

Operator 负责向整个集群分发策略。它一旦失陷，攻击者可能操纵整个集群的策略。为这种集中管控机制制定防护和监控措施时，应考虑它在架构中的作用。

## 攻击者画像与攻击场景 {#threat-actor-profiles-and-attack-scenarios}

### Kubernetes 工作负载攻击者 {#kubernetes-workload-attacker}

{{< figure src="./kubernetes-workload.png"
caption="Kubernetes 工作负载攻击者示意图"
width=800px alt="工作负载攻击者示意图"
>}}

假设攻击者已经攻陷集群中的应用程序，并能在该容器的上下文中执行任意代码。这类情况通常由对外服务漏洞、影响容器镜像的供应链失陷或应用层漏洞引起。本文假设攻击者只拥有容器的默认 Linux 能力，无法使用更高的 Kubernetes 权限，也无法直接访问主机命名空间或文件系统。

在这一场景中，攻击者影响 Tetragon 的主要方式是产生大量事件，这些事件需要监控系统处理、存储，并可能还需要导出。事件量骤增可能使 Tetragon 的事件处理管道过载，造成事件丢失、性能下降或存储耗尽。Tetragon 必须观测并记录安全相关活动，这一职责也使它面临事件洪泛造成的拒绝服务风险。

现有分析表明，此类攻击者能够直接造成的影响主要限于拒绝服务。容器边界提供隔离，Tetragon 在内核中运行，工作负载中的攻击者无法借此修改 Tetragon 的 eBPF 程序、配置或核心功能。拒绝服务风险仍需采取运行层面的控制措施。

**建议的控制措施**

主动监控有助于缓解来自工作负载的拒绝服务攻击。建议通过 [Tetragon 健康指标]({{< ref "/docs/installation/metrics/" >}})监控事件丢弃情况并配置告警。相关指标包括以下几项。

- `tetragon_events_total`
- `tetragon_observer_ringbuf_events_lost_total`
- `tetragon_map_in_use_gauge`
- `tetragon_bpf_missed_events_total`

事件限流功能可以防止事件洪泛。它按 cgroup 监控事件生成速率，超过可配置的阈值时自动限制后续事件的发布。触发限流后，系统会生成 `THROTTLE_START` 事件通知运维人员。应监控此类事件，它们可能表明攻击正在发生，也可能来自活动量很高的正常工作负载。限流规则统一应用于节点上的所有工作负载，避免单个工作负载独占事件处理资源。

### 拥有有限主机权限的攻击者 {#limited-privilege-host-attacker}

{{< figure src="./limited-host.png"
caption="拥有有限主机权限的攻击者示意图"
width=800px
alt="有限主机权限攻击者示意图"
>}}

拥有有限主机权限的攻击者能跨越容器边界访问主机命名空间和资源，但缺少修改内核状态或停用系统服务所需的 root 权限。这种情况可能源于权限提升途径，例如容器逃逸后获得非特权主机访问权限、拥有较高 Linux 能力的服务失陷，或漏洞允许攻击者在不具备完整 root 权限的情况下执行特定特权操作。

此类攻击者造成的威胁取决于其实际取得的权限和访问范围。

- 如果攻击者能访问 Tetragon 的 Unix 套接字文件 `/var/run/tetragon/tetragon.sock`，就可以与 Tetragon gRPC API 交互，读取当前追踪策略，并可能修改策略。借此停用监控、调整策略来规避检测或创建会产生误导事件的策略，都会破坏 Tetragon 的完整性。套接字的默认权限为 `0660`。如果没有其他进程共享这些凭据，仅运行 Tetragon 代理的用户和组可以访问。
- 通过网络端口公开 gRPC API 会引入额外风险。具有节点 `localhost` 网络访问权限的攻击者可以连接该端口，获得与访问 Unix 套接字相同的策略操作能力，无需拥有特定的文件系统权限。网络监听扩大了攻击面，生产环境通常只适合在采用可靠身份验证时使用。
- 在 Kubernetes 中，策略被篡改的影响可能超出最初失陷的节点。追踪策略可通过自定义资源定义（CRD）分发至整个集群，因此能修改策略的攻击者可能影响全局监控与策略执行。
- 事件导出文件是此类攻击者可能接触到的重要攻击面。读取 Tetragon 记录安全事件的 JSON 文件后，攻击者可以了解节点上部署的监控能力，包括监控哪些活动、追踪哪些进程、记录哪些文件访问，以及哪些网络连接会触发告警。掌握这些信息后，攻击者可针对监控覆盖的空白调整行为。

Tetragon 目前无法全面防御各类内核级漏洞利用。例如，获得 `CAP_SYS_BPF` 能力后，攻击者可以将任意 eBPF 程序加载到内核。eBPF 验证器负责维持安全边界，但曾出现过绕过验证器的情况，恶意程序因此可能破坏内核完整性。此类攻击一旦得手，攻击者与 Tetragon 的监控基础设施同处内核层，Tetragon 无法阻止或缓解攻击。这是标准 Linux 安全模型对基于 eBPF 的安全工具施加的约束。

**建议的控制措施**

- 防范拥有有限主机权限的攻击者时，应优先部署严格的访问控制，并尽量缩小攻击面。
- 容器不得使用与 Tetragon 代理相同的用户 ID 和组 ID 运行，以免凭据相同而获得 Unix 套接字的访问权限。应保留 Unix 套接字的默认权限。
- 目前通过网络访问 gRPC 的用户应评估这种配置是否必要。条件允许时，建议[改用 Unix 套接字并配置适当的文件系统权限]({{< ref "/docs/reference/daemon-configuration/#restrict-grpc-api-access" >}})。
- 事件日志文件同样需要严格的权限管理。`0600(rw-------)` 可以适当限制访问，应避免为了操作方便而放宽权限。多个进程都需要访问事件时，建议通过具备适当访问控制的 gRPC 连接传输事件流。

## Kubernetes API 服务器攻击者 {#kubernetes-api-server-attacker}

{{< figure src="./kubernetes-api.png"
caption="Kubernetes API 服务器攻击者示意图" width=800px
alt="Kubernetes API 服务器攻击者示意图"
>}}

攻陷 Kubernetes API 服务器或取得 API 访问凭据后，攻击者能在很大程度上控制 Kubernetes 中的 Tetragon。API 服务器是策略分发的控制平面，并构成 Tetragon 安全模型中的关键可信边界。

- 取得 Tetragon CRD 读取权限的攻击者可以查看整个集群中部署的 TracingPolicy。由此可推断整体的监控和策略执行情况，包括 Tetragon 观测的具体活动、安全边界所依据的策略，以及可能存在的覆盖缺口。攻击者掌握当前策略后，可能寻找监控盲区或利用策略逻辑的边界情况规避检测。
- 取得策略自定义资源的写入权限后，攻击影响将进一步扩大。能创建、修改或删除 TracingPolicy 的攻击者可以改变 Tetragon 在整个集群中的行为，例如删除现有策略使监控中断、放宽策略使原本被阻止的操作得以执行，或通过大量误报淹没告警、掩盖真实攻击。

**建议的控制措施**

- 防范针对 API 服务器的攻击，首要措施是严格实施 Kubernetes 的基于角色的访问控制（RBAC）。RBAC 应遵循最小权限原则，仅向确有运维需求的用户和服务账号授予 Tetragon 自定义资源的访问权限。
- 策略的读取权限应仅授予需要了解监控状态的安全和运维团队。写入权限应受到更严格的限制，关键策略的变更可要求多人审批。

## 拥有 root 等效权限的主机攻击者 {#root-equivalent-host-attacker}

{{< figure src="./root.png"
caption="拥有 root 等效权限的主机攻击者示意图" width=800px
alt="拥有 root 等效权限的主机攻击者示意图"
>}}

攻击者取得 Tetragon 所在主机的 root 权限后，即可完全控制该系统，本地安全控制随之失效。这是主机安全面临的最严重情形，技术手段无法可靠防御完全拥有特权的攻击者。攻击者可以停用或重新配置本地 Tetragon 代理，向事件流插入虚假事件，也可以卸载、替换或修改 Tetragon 用于监控的 eBPF 程序。事件导出也可能遭重定向、停用或过滤，以掩盖恶意活动。由于采集和导出环节均可被操纵，root 权限失陷节点上的安全可观测性数据已经失去可信性。Tetragon 仅在创建进程时（exec 阶段）记录主线程的用户 ID、Linux 能力等凭据。事件所报告的凭据反映创建进程时的状态。进程后续的凭据变更可能使记录中的身份与事件实际发生时的身份不一致，影响安全分析。在 Kubernetes 中，root 权限失陷的影响还可能扩展至其他节点。Tetragon 代理的容器或运行上下文能够访问用于 Kubernetes API 身份验证的服务账号令牌。若令牌失陷，其 API 操作范围取决于服务账号的权限。即使只读权限也可能暴露集群部署的策略、其他节点的配置和更广泛的环境信息。

**建议的控制措施**

Tetragon Operator 应避免部署到承载不受信任工作负载的节点。同一节点上的工作负载一旦失陷，Operator 也可能受到影响。使用适当的节点选择器、污点和容忍度，将 Operator 限定在控制平面节点上运行，从而降低工作负载失陷波及 Operator 并进一步导致集群范围策略被篡改的风险。

## 网络攻击者 {#network-attacker}

{{< figure src="./kubernetes-network.png"
caption="网络攻击者示意图"
width=800px alt="网络攻击者示意图"
>}}

具备中间人攻击能力的攻击者可以拦截、查看并可能篡改 Tetragon 组件与外部系统间的流量。当 Tetragon 跨网络边界导出数据，或监控设施横跨多个网段时，尤其需要考虑这类攻击者。Tetragon 提供的 Prometheus 指标端点可能泄露信息。指标中虽然没有安全事件或详细的可观测性数据，但包含 Tetragon 的性能、配置和运行状态。攻击者可能持续分析这些指标，推断策略变化、识别可能掩盖恶意流量的高活动时段，或评估监控系统的容量上限以策划拒绝服务攻击。安全事件导出面临更大的风险。如果向外部采集器、SIEM 平台或对象存储系统传输事件时缺少加密，网络攻击者可以拦截事件流，进而了解安全监控机制。这会暴露监控活动范围、策略执行结果、检测到的异常以及事件响应模式，使攻击者有机会评估安全态势、寻找监控盲区，并在检测概率较低时发起攻击，危及事件数据的完整性。

**建议的控制措施**

- 应对所有从 Tetragon 导出的数据实施传输加密，以防范网络攻击。在向外部存储系统、SIEM 平台或分析系统传输安全事件时，采集系统应使用 HTTPS 或其他加密协议。具体实现取决于采用的事件导出机制。所有通过网络导出的数据都应采用强加密，并正确验证证书，防止中间人攻击。
- Prometheus 指标采集也可以使用加密。为 Prometheus 指标端点启用 TLS 可以防止运行指标被轻易窃听。配置采集端使用经过身份验证的 TLS 连接，可以保障指标通道的机密性与真实性。用户应根据实际威胁模型，在 TLS 证书的管理成本与指标泄露风险之间做出权衡。

## 运行安全注意事项 {#operational-security-considerations}

- 除上述攻击者画像外，Tetragon 在生产环境中运行时，还需要关注若干普遍适用的安全问题。安全事件常包含系统行为、用户活动、进程执行模式和网络通信等敏感信息。应对存储系统实施适当的访问控制，对传输中的数据和静态数据进行加密，并制定合理的数据保留与销毁策略，防止未经授权的信息披露。受监管要求约束的组织应评估 Tetragon 事件数据如何适用这些要求。

- 策略决定 Tetragon 监控和执行哪些操作，因此必须做好策略管理。通过变更控制流程管理策略更新，确保发布前变更已经过审查、在非生产环境中完成测试并获得批准。策略校验可发现语法错误、引用不存在的资源等常见问题。全面校验策略逻辑和实际效果，还需使用具有代表性的工作负载进行测试。用户应维护完整的策略文档，说明每条策略的意图和预期行为，便于审查和故障排查。

- Tetragon 生成的事件可以接入现有的事件响应流程、SIEM 平台和安全分析工具。事件的数量、格式和语义都会影响集成效果。应按实际运行环境适当过滤、聚合和丰富事件，确保数据可用于采取行动。误报过多会造成告警疲劳并降低安全措施的效果，因此有必要调整并验证检测规则。

## 结论 {#conclusion}

eBPF 提供了出色的可见性和策略执行能力，其安全性仍依赖运行环境的完整性，尤其是主机操作系统和 Kubernetes 控制平面。落实本威胁模型中建议的缓解措施，有助于维持 Tetragon 作为可信信息来源的地位。运维人员应审阅模型中的建议，评估哪些措施适用于自身环境。

## 反馈与负责任披露 {#feedback-and-responsible-disclosure}

Tetragon 持续演进，新功能可能扩大攻击面或改变威胁形势。用户应及时关注安全更新，与社区交流威胁情报和防护策略，并结合新出现的威胁定期重新评估部署。Tetragon 社区欢迎对本威胁模型提出反馈，也欢迎报告本文未涉及的威胁。涉及安全的问题应遵循负责任披露惯例，发送到私密安全邮件列表 [security@cilium.io](mailto:security@cilium.io)。
