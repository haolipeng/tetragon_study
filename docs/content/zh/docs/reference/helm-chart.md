---
title: "Helm Chart"
description: "本参考文档根据 Tetragon Helm Chart 的配置值生成。"
weight: 2
---

{{< comment >}}
本页由 github.io/cilium/tetragon/install/kubernetes/tetragon/export-doc.sh 生成，
请勿直接编辑。
{{< /comment >}}

Tetragon Helm Chart 的源码位于
[github.com/cilium/tetragon/install/kubernetes/tetragon](https://github.com/cilium/tetragon/tree/main/install/kubernetes/tetragon)，
由 Cilium Helm Chart 仓库 [helm.cilium.io](https://helm.cilium.io) 分发。

运行以下命令，使用此 Helm Chart 部署 Tetragon。
```shell
helm repo add cilium https://helm.cilium.io
helm repo update
helm install tetragon cilium/tetragon -n kube-system
```

运行 `helm install` 或 `helm upgrade` 时，可用 `--set key=value` 设置[下列配置值](#values)。

## 配置值 {#values}

| 键 | 类型 | 默认值 | 说明 |
|-----|------|---------|-------------|
| affinity | object | `{}` |  |
| certgen | object | `{"affinity":{},"annotations":{"cronJob":{},"job":{}},"cronJob":{"failedJobsHistoryLimit":1,"successfulJobsHistoryLimit":1},"generateCA":true,"hostUsers":true,"image":{"override":null,"pullPolicy":"IfNotPresent","repository":"quay.io/cilium/certgen","tag":"v0.4.14"},"nodeSelector":{},"podLabels":{},"resources":{},"tolerations":[],"ttlSecondsAfterFinished":1800}` | `tetragon.grpc.tls.auto.method=cronJob` 使用的 cilium-certgen 配置。与 cilium/cilium 中的配置块一致，熟悉 Hubble TLS 流程的运维人员可以沿用相同的选项。 |
| certgen.affinity | object | `{}` | certgen Pod 的亲和性配置。 |
| certgen.annotations | object | `{"cronJob":{},"job":{}}` | 为 certgen Job 和 CronJob 对象设置的注解。 |
| certgen.cronJob.failedJobsHistoryLimit | int | `1` | 保留的 CronJob 失败运行记录数。 |
| certgen.cronJob.successfulJobsHistoryLimit | int | `1` | 保留的 CronJob 成功运行记录数。 |
| certgen.generateCA | bool | `true` | 在指定的 CA Secret 中找不到 CA 时，是否让 certgen 生成 CA。 |
| certgen.hostUsers | bool | `true` | 在宿主机用户命名空间中运行 certgen Pod。certgen 无需访问宿主机，可设为 `false`，使其在独立的用户命名空间中运行。要求 Kubernetes 1.33 或更高版本。 |
| certgen.nodeSelector | object | `{}` | certgen Pod 的节点选择器。 |
| certgen.podLabels | object | `{}` | 附加到 certgen Pod 的标签。 |
| certgen.resources | object | `{}` | certgen 容器的资源请求与限制。 |
| certgen.tolerations | list | `[]` | certgen Pod 的容忍项。 |
| certgen.ttlSecondsAfterFinished | int | `1800` | 初始化 Job 执行完毕后的 TTL。 |
| crds.installMethod | string | `"operator"` | CRD 的安装方式。支持 `"operator"`、`"helm"` 和 `"none"`。`"operator"` 支持选择要安装的 CRD，默认不会降级 CRD。可在 `tetragonOperator` 下配置。`"helm"` 始终安装此 Chart 版本的全部 CRD。 |
| daemonSetAnnotations | object | `{}` |  |
| daemonSetLabelsOverride | object | `{}` |  |
| dnsPolicy | string | `"Default"` | Tetragon Pod 的 DNS 策略。参见 https://kubernetes.io/docs/concepts/services-networking/dns-pod-service/#pod-s-dns-policy 。 |
| enabled | bool | `true` |  |
| export | object | `{"filenames":["tetragon.log"],"mode":"stdout","resources":{},"securityContext":{},"stdout":{"argsOverride":[],"commandOverride":[],"enabledArgs":true,"enabledCommand":true,"envFromSecrets":[],"extraEnv":[],"extraEnvFrom":[],"extraVolumeMounts":[],"image":{"override":null,"repository":"quay.io/cilium/hubble-export-stdout","tag":"v1.1.1"}}}` | Tetragon 事件导出设置。 |
| export.stdout.envFromSecrets | list | `[]` | 向 `envFrom` 添加 Secret 引用的简写。可以使用字符串（只写 Secret 名称），也可使用包含附加参数的对象。例如，`envFromSecrets:   - my-simple-secret   - name: my-optional-secret     optional: true`。 |
| export.stdout.extraEnv | list | `[]` | 添加到 export-stdout 容器的其他环境变量。例如，`extraEnv:   - name: FOO     value: bar   - name: SECRET_KEY     valueFrom:       secretKeyRef:         name: my-secret         key: secret-key`。 |
| export.stdout.extraEnvFrom | list | `[]` | 添加到 export-stdout 容器的其他 `envFrom` 来源。支持所有 `envFrom` 来源类型，如 `configMapRef` 和 `secretRef`。例如，`extraEnvFrom:   - configMapRef:       name: my-config-map   - secretRef:       name: my-secret       optional: true`。 |
| exportDirectory | string | `"/var/log/tetragon"` | 存放 Tetragon JSON 导出文件的目录。 |
| extraConfigmapMounts | list | `[]` |  |
| extraHostPathMounts | list | `[]` |  |
| extraVolumes | list | `[]` |  |
| hostNetwork | bool | `true` | 控制 Tetragon Pod 是否使用宿主机网络。**重要**：Tetragon 必须使用宿主机网络，进程可见性才能正常工作。 |
| imagePullPolicy | string | `"IfNotPresent"` |  |
| imagePullSecrets | list | `[]` |  |
| nodeSelector | object | `{}` |  |
| podAnnotations | object | `{}` |  |
| podLabels | object | `{}` |  |
| podLabelsOverride | object | `{}` |  |
| podSecurityContext | object | `{}` |  |
| priorityClassName | string | `""` |  |
| rthooks | object | `{"annotations":{},"enabled":false,"exportLogs":{"enabled":true,"resources":{}},"extraHookArgs":{},"extraLabels":{},"extraVolumeMounts":[],"failAllowNamespaces":"","failAllowNamespacesRegex":[],"image":{"override":null,"repository":"quay.io/cilium/tetragon-rthooks","tag":"v0.9"},"installDir":"/opt/tetragon","interface":"","nameOverride":"","nriHook":{"nriSocket":"/var/run/nri/nri.sock"},"ociHooks":{"hooksPath":"/usr/share/containers/oci/hooks.d"},"podAnnotations":{},"podSecurityContext":{},"priorityClassName":"","resources":{},"serviceAccount":{"name":""}}` | Tetragon 运行时挂钩 DaemonSet（tetragon-rthooks）的安装配置。该 DaemonSet 负责在宿主机上安装运行时挂钩。参见 https://tetragon.io/docs/concepts/runtime-hooks 。 |
| rthooks.annotations | object | `{}` | Tetragon rthooks DaemonSet 的注解。 |
| rthooks.enabled | bool | `false` | 启用 Tetragon rthooks DaemonSet。 |
| rthooks.exportLogs | object | `{"enabled":true,"resources":{}}` | `exportLogs` 边车容器持续读取挂钩日志文件的新增内容，并将其输出到标准输出。它与 rthooks 容器使用同一镜像。 |
| rthooks.exportLogs.enabled | bool | `true` | 启用 `exportLogs` 边车容器。 |
| rthooks.exportLogs.resources | object | `{}` | `exportLogs` 边车容器的资源配置。 |
| rthooks.extraHookArgs | object | `{}` | 传给 `tetragon-oci-hook` 的额外参数。 |
| rthooks.extraLabels | object | `{}` | Tetragon rthooks DaemonSet 的额外标签。 |
| rthooks.extraVolumeMounts | list | `[]` | 添加到 `oci-hook-setup` 初始化容器的额外卷挂载。 |
| rthooks.failAllowNamespaces | string | `""` | `tetragon-oci-hook` 无法连接 Tetragon 代理时，仍允许创建 Pod 的命名空间，使用逗号分隔。Tetragon 所在的命名空间始终是例外，无需重复添加。 |
| rthooks.failAllowNamespacesRegex | list | `[]` | `tetragon-oci-hook` 无法连接 Tetragon 代理时，用于匹配仍允许创建 Pod 的命名空间的一组 RE2 正则表达式。默认匹配子字符串，使用 `^` 和 `$` 锚点可匹配整个字符串。例如，`'^kube-.*$'` 仅匹配以 `kube-` 开头的命名空间。可与 `failAllowNamespaces` 组合使用。如果 `extraHookArgs` 设置了 `fail-cel-expr`，则忽略此项。示例：`["^acme-.*$", "^dev-.*$"]`。 |
| rthooks.image | object | `{"override":null,"repository":"quay.io/cilium/tetragon-rthooks","tag":"v0.9"}` | Tetragon rthooks Pod 的镜像。 |
| rthooks.installDir | string | `"/opt/tetragon"` | 宿主机上安装 `tetragon-oci-hook` 二进制文件的位置。 |
| rthooks.interface | string | `""` | 安装运行时挂钩的方式。`"oci-hooks"` 用于 CRI-O，会向 `/usr/share/containers/oci/hooks.d` 添加相应文件。详见 https://github.com/containers/common/blob/main/pkg/hooks/docs/oci-hooks.5.md 。该接口的选项位于 `ociHooks`。`"nri-hook"` 通过 NRI 安装挂钩，用于 containerd，需要启用 NRI。详见 https://github.com/containerd/containerd/blob/main/docs/NRI.md 。该接口的选项位于 `nriHook`。 |
| rthooks.nameOverride | string | `""` | 覆盖 tetragon-rthooks 的名称。 |
| rthooks.nriHook | object | `{"nriSocket":"/var/run/nri/nri.sock"}` | `"nri-hook"` 接口的配置。 |
| rthooks.nriHook.nriSocket | string | `"/var/run/nri/nri.sock"` | NRI 套接字的路径。 |
| rthooks.ociHooks | object | `{"hooksPath":"/usr/share/containers/oci/hooks.d"}` | `"oci-hooks"` 接口的配置。 |
| rthooks.ociHooks.hooksPath | string | `"/usr/share/containers/oci/hooks.d"` | 用于安装挂钩执行所需 `.json` 文件的目录。 |
| rthooks.podAnnotations | object | `{}` | Tetragon rthooks Pod 的注解。 |
| rthooks.podSecurityContext | object | `{}` | Tetragon rthooks Pod 的安全上下文。 |
| rthooks.priorityClassName | string | `""` | Tetragon rthooks Pod 的 `priorityClassName`。 |
| rthooks.resources | object | `{}` | `oci-hook-setup` 初始化容器的资源配置。 |
| rthooks.serviceAccount | object | `{"name":""}` | rthooks 的服务账户。 |
| selectorLabelsOverride | object | `{}` |  |
| serviceAccount.annotations | object | `{}` |  |
| serviceAccount.create | bool | `true` |  |
| serviceAccount.name | string | `""` |  |
| serviceAnnotations | object | `{}` |  |
| serviceLabels | object | `{}` |  |
| serviceLabelsOverride | object | `{}` |  |
| tetragon.argsOverride | list | `[]` | 覆盖启动参数。仅供高级用户使用。 |
| tetragon.btf | string | `""` |  |
| tetragon.cgidmap | object | `{"enabled":false}` | 启用 `cgidmap` 后，Tetragon 代理使用 cgroup ID 关联 Pod，不再按 cgroup 名称关联。此功能要求启用 `cri`。 |
| tetragon.clusterName | string | `""` | 安装 Tetragon 的集群名称。Tetragon 用该配置设置 `GetEventsResponse` 消息中的 `cluster_name` 字段。 |
| tetragon.commandOverride | list | `[]` | 覆盖启动命令。仅供高级用户使用。 |
| tetragon.cri | object | `{"enabled":false,"socketHostPath":""}` | 配置 Tetragon Pod，使其能够连接宿主机上的 CRI。 |
| tetragon.cri.socketHostPath | string | `""` | 宿主机上的 CRI 套接字路径。containerd 通常使用 `/run/containerd/containerd.sock`，CRI-O 通常使用 `/var/run/crio/crio.sock`。 |
| tetragon.debug | bool | `false` | 设为 `true` 以调试模式运行 Tetragon。 |
| tetragon.deletedPodCacheSize | int | `1024` | Tetragon 将近期删除的 Pod 与容器的映射保存在 LRU 缓存中，以便为迟到的事件查找 Pod 元数据。 |
| tetragon.enableK8sAPI | bool | `true` | 访问 Kubernetes API，将 Tetragon 事件与 Kubernetes Pod 关联。 |
| tetragon.enableKeepSensorsOnExit | bool | `false` | 让已加载的安全策略在相应的 Tetragon 进程退出后继续生效。 |
| tetragon.enableMsgHandlingLatency | bool | `false` | 启用消息处理延迟监控。 |
| tetragon.enablePolicyFilter | bool | `true` | 启用策略过滤器。按 Kubernetes 命名空间和 Pod 标签过滤需要启用此项。 |
| tetragon.enablePolicyFilterCgroupMap | bool | `false` | 启用策略过滤器的 cgroup 映射。 |
| tetragon.enablePolicyFilterDebug | bool | `false` | 启用策略过滤器的调试消息。 |
| tetragon.enableProcessCred | bool | `false` | 在 exec 和 kprobe 事件中提供能力信息。 |
| tetragon.enableProcessNs | bool | `false` | 在 exec 和 kprobe 事件中提供命名空间信息。 |
| tetragon.enabled | bool | `true` |  |
| tetragon.eventCacheRetries | int | `15` | Tetragon 事件缓存的重试次数。 |
| tetragon.eventCacheRetryDelay | int | `2` | Tetragon 事件缓存两次重试之间的间隔（秒）。 |
| tetragon.exportAllowList | string | `"{\"event_set\":[\"PROCESS_EXEC\", \"PROCESS_EXIT\", \"PROCESS_KPROBE\", \"PROCESS_UPROBE\", \"PROCESS_TRACEPOINT\", \"PROCESS_LSM\"]}"` | JSON 导出的允许列表。下面的示例指定了 `default` 命名空间的 `PROCESS_EXEC` 事件：`exportAllowList: \|   {"namespace":["default"],"event_set":["PROCESS_EXEC"]}`。 |
| tetragon.exportDenyList | string | `"{\"health_check\":true}\n{\"namespace\":[\"\", \"cilium\", \"kube-system\"]}"` | JSON 导出的拒绝列表 **（仅适用于文件输出，不过滤 gRPC 输出）**。例如，下面的配置排除类似 Kubernetes 健康检查的 exec 事件，以及来自 kube-system 命名空间和宿主机的所有事件：`exportDenyList: \|   {"health_check":true}   {"namespace":["kube-system",""]}`。 |
| tetragon.exportFileCompress | bool | `false` | 压缩轮转后的 JSON 导出文件。 |
| tetragon.exportFileMaxBackups | int | `5` | 保留的轮转文件数。 |
| tetragon.exportFileMaxSizeMB | int | `10` | JSON 导出文件触发轮转的大小（MB）。 |
| tetragon.exportFilePerm | string | `"600"` | JSON 导出文件权限，以字符串表示。通常使用 `"600"`（仅所有者可访问），或使用 `"640"`、`"644"`（允许日志收集器或其他代理读取）。 |
| tetragon.exportFilename | string | `"tetragon.log"` | JSON 导出文件名。设为空字符串可完全停用 JSON 导出。 |
| tetragon.exportRateLimit | int | `-1` | 限制事件导出速率（每分钟事件数）。必须使用整数。`-1` 关闭限速并导出所有事件（默认），`0` 完全停用 JSON 导出，正整数限制每分钟最多可导出的事件数。如果指定无效值（非整数），Tetragon 会回退到 `-1` 并记录警告。 |
| tetragon.extraArgs | object | `{}` |  |
| tetragon.extraEnv | list | `[]` |  |
| tetragon.extraVolumeMounts | list | `[]` |  |
| tetragon.fieldFilters | string | `""` | 用于纳入或排除 Tetragon 事件字段的过滤器。未配置过滤器时，默认保留所有字段。配置至少一个纳入过滤器后，默认排除所有未被纳入过滤器匹配的字段。字段路径采用 `"a.b.c"` 这样的点分形式，多个路径可用逗号分隔，例如 `"a.b.c,d,e.f"`。可选的 `"event_set"` 可将过滤器应用于指定事件集。例如，要从所有事件中排除 `"parent"`，只保留 `PROCESS_KPROBE` 事件中的 `"process"` 字段并排除其余字段，可使用 `fieldFilters: \|   {"fields": "parent", "action": "EXCLUDE"}   {"event_set": ["PROCESS_KPROBE"], "fields": "process", "action": "INCLUDE"}`。 |
| tetragon.gops.address | string | `"localhost"` | gops 的监听地址。 |
| tetragon.gops.enabled | bool | `false` | 是否启用 gops 服务。 |
| tetragon.gops.port | int | `8118` | gops 的监听端口。 |
| tetragon.grpc.address | string | `"unix:///var/run/tetragon/tetragon.sock"` | gRPC 的监听地址，例如 `localhost:54321` 或 `unix:///var/run/tetragon/tetragon.sock`。**警告**：在 TCP 套接字上公开 gRPC 而不验证 TLS 客户端证书，会使宿主机或具备网络访问权限的非特权用户能够访问 Tetragon。 |
| tetragon.grpc.enabled | bool | `true` | 是否公开 Tetragon gRPC 服务。 |
| tetragon.grpc.tls | object | `{"auto":{"certManagerIssuerRef":{},"certValidityDuration":365,"enabled":true,"method":"helm","schedule":"0 0 1 */4 *"},"ca":{"cert":"","certValidityDuration":1095,"key":""},"enabled":false,"requireClientCert":false,"server":{"existingSecret":"","extraDnsNames":[],"extraIpAddresses":[]}}` | 可选 TCP 监听器（`tetragon.grpc.address`）的 gRPC TLS 或 mTLS 配置。`/var/run/tetragon/tetragon.sock` 上始终启用的 Unix 域监听器不受影响。自动配置的服务器证书使用合成 DNS 域名的通配符 SAN（`*.tetragon-grpc.cilium.io`），使一个 Secret 可覆盖 DaemonSet 的所有 Pod。客户端必须将 SNI 覆盖为 `<any>.tetragon-grpc.cilium.io` 才能验证证书。详见 `_helpers.tpl` 中的 `tetragon.grpcTls.domain`。可通过下文的 `server.extraDnsNames` 或 `server.extraIpAddresses` 添加服务或节点级身份。 |
| tetragon.grpc.tls.auto | object | `{"certManagerIssuerRef":{},"certValidityDuration":365,"enabled":true,"method":"helm","schedule":"0 0 1 */4 *"}` | 配置自动生成 TLS 证书。 |
| tetragon.grpc.tls.auto.certManagerIssuerRef | object | `{}` | `method=certmanager` 时使用的 cert-manager IssuerRef。例如，`certManagerIssuerRef:   group: cert-manager.io   kind: ClusterIssuer   name: ca-issuer`。 |
| tetragon.grpc.tls.auto.certValidityDuration | int | `365` | 生成的证书的有效期（天）。默认为 365 天（1 年）。 |
| tetragon.grpc.tls.auto.enabled | bool | `true` | 自动生成证书。设为 `false` 时，必须自行提供 Secret，参见 `server.existingSecret`。 |
| tetragon.grpc.tls.auto.method | string | `"helm"` | 自动生成证书的方式。`helm` 由 Helm 直接渲染证书与密钥 Secret。`cronJob` 由 Kubernetes CronJob 运行 cilium-certgen 签发或重新签发证书，安装时由一次性 Job 初始化。`certmanager` 由 cert-manager 签发和轮换证书。 |
| tetragon.grpc.tls.auto.schedule | string | `"0 0 1 */4 *"` | 定时重新生成证书，仅当 `method=cronJob` 时生效。设为空时停用周期性的 CronJob，仅保留一次性初始化 Job。 |
| tetragon.grpc.tls.ca | object | `{"cert":"","certValidityDuration":1095,"key":""}` | `helm` 和 `cronJob` 方法使用的集群内 CA。 |
| tetragon.grpc.tls.ca.cert | string | `""` | Base64 编码的 PEM 格式 CA 证书。指定 `cert` 和 `key` 后，`helm` 和 `cronJob` 会复用该 CA。 |
| tetragon.grpc.tls.ca.certValidityDuration | int | `1095` | 自动生成的 CA 的有效期（天）。只有未设置 `ca.cert` 和 `ca.key` 时才使用此配置。 |
| tetragon.grpc.tls.ca.key | string | `""` | Base64 编码的 PEM 格式 CA 私钥。设置 `ca.cert` 时必须指定此项。 |
| tetragon.grpc.tls.enabled | bool | `false` | 为 TCP gRPC 监听器启用 TLS。设为 `false` 时，监听器（如有）使用明文。 |
| tetragon.grpc.tls.requireClientCert | bool | `false` | 要求并验证客户端证书（mTLS）。设为 `true` 时，代理将拒绝未提交有效客户端证书的 TCP gRPC 连接。证书必须由随附的 CA 之一签发。 |
| tetragon.grpc.tls.server | object | `{"existingSecret":"","extraDnsNames":[],"extraIpAddresses":[]}` | 服务器证书配置。 |
| tetragon.grpc.tls.server.existingSecret | string | `""` | 使用现有 Secret，无需创建新的 Secret。该 Secret 必须包含 `tls.crt` 和 `tls.key`，当 `requireClientCert` 为 `true` 时还必须包含 `ca.crt`。设置此项会停用所有自动生成证书的方法。 |
| tetragon.grpc.tls.server.extraDnsNames | list | `[]` | 添加到自动生成证书中的额外 DNS SAN。 |
| tetragon.grpc.tls.server.extraIpAddresses | list | `[]` | 添加到自动生成证书中的额外 IP SAN。 |
| tetragon.healthGrpc.enabled | bool | `true` | 是否启用 gRPC 健康检查服务。 |
| tetragon.healthGrpc.interval | int | `10` | 检查代理健康状态的时间间隔。 |
| tetragon.healthGrpc.port | int | `6789` | gRPC 健康检查服务的监听端口。 |
| tetragon.hostProcPath | string | `"/proc"` | 宿主机 proc 文件系统在运行时环境中的位置。如果运行时直接在宿主机上运行，路径为 `/proc`。在 kind 等环境中，运行时不直接在宿主机上运行，路径有所不同。 |
| tetragon.image.override | string | `nil` |  |
| tetragon.image.repository | string | `"quay.io/cilium/tetragon"` |  |
| tetragon.image.tag | string | `"v1.8.0"` |  |
| tetragon.livenessProbe | object | `{}` | 覆盖 tetragon 容器的默认存活探针（`livenessProbe`）。 |
| tetragon.nameOverride | string | `""` |  |
| tetragon.podAnnotations.enabled | bool | `false` |  |
| tetragon.pprof.address | string | `"localhost"` | pprof 的监听地址。 |
| tetragon.pprof.enabled | bool | `false` | 是否启用 pprof 服务。 |
| tetragon.pprof.port | int | `6060` | pprof 的监听端口。 |
| tetragon.processAncestors.enabled | string | `""` | 为指定类型的进程事件启用祖先进程信息，使用逗号分隔。支持 `base`、`kprobe`、`tracepoint`、`loader`、`uprobe`、`lsm` 和 `usdt`。忽略未知类型。其余支持的事件类型均依赖 `base`，以便正确维护引用计数。设为 `""` 可完全停用祖先进程信息。 |
| tetragon.processCacheGCInterval | string | `"30s"` | 进程缓存的垃圾回收间隔。使用 `s` 表示秒，`m` 表示分钟，以此类推。 |
| tetragon.processCacheSize | int | `65536` | Tetragon 将进程放入 LRU 缓存。此缓存用于查找后续执行的进程的祖先进程。 |
| tetragon.prometheus.address | string | `""` | 指标的监听地址。设为 `""` 时在所有可用接口上公开。 |
| tetragon.prometheus.enabled | bool | `true` | 是否公开 Tetragon 指标。 |
| tetragon.prometheus.metricsLabelFilter | string | `"namespace,workload,pod,binary"` | 已启用的指标标签列表，用逗号分隔。可配置的标签有 `namespace`、`workload`、`pod` 和 `binary`。忽略未知标签。如需降低指标基数，可移除部分标签。 |
| tetragon.prometheus.port | int | `2112` | 指标的监听端口。 |
| tetragon.prometheus.serviceMonitor.enabled | bool | `false` | 是否创建针对 tetragon Pod 的 `ServiceMonitor` 资源。 |
| tetragon.prometheus.serviceMonitor.extraLabels | object | `{}` | 添加到 Tetragon `ServiceMonitor` 的额外标签。 |
| tetragon.prometheus.serviceMonitor.labelsOverride | object | `{}` | 应用于 `ServiceMonitor` 资源的一组标签。 |
| tetragon.prometheus.serviceMonitor.scrapeInterval | string | `"60s"` | 采集指标的间隔。若未指定，则使用 Prometheus 的全局采集间隔。 |
| tetragon.redactionFilters | string | `""` | 用于对 Tetragon 事件 `args` 字段中的敏感信息进行脱敏的过滤器。在 `redact` 字段中指定 RE2 正则表达式，所有捕获组匹配的内容都会替换为 `"*****"`。还可通过 `binary_regex` 指定要脱敏的一个或多个二进制文件。**注意**：此功能使用 RE2 正则表达式库，请遵循 RE2 的语法规则，以免得到意外结果。参见 [RE2 语法](https://github.com/google/re2/wiki/Syntax)。在 JSON 中编写正则表达式时，必须转义反斜杠。例如，`\Wpasswd\W?` 写作 `{"redact": "\\Wpasswd\\W?"}`。以下规则会对通过 `"--password"` 参数传给进程的所有密码进行脱敏：`{"redact": ["--password(?:\\s+\|=)(\\S*)"]}`。这样，事件中的 `"--password=foo"` 就会变成 `"--password=*****"`。如果某个二进制文件 `foo` 也通过简写参数 `-p` 接收密码，可用 `{"binary_regex": ["(?:^\|/)foo$"], "redact": ["-p(?:\\s+\|=)(\\S*)"]}` 一并脱敏。结合两条过滤器即可对这些密码参数全部脱敏。还可以用 `redact_str` 自定义替换文本，默认为 `"*****"`。这有助于区分不同的脱敏规则，例如 `{"redact": ["--password(?:\\\\s+\|=)(\\\\S*)"], "redact_str": "<redacted:password>"}`。 |
| tetragon.resources | object | `{}` |  |
| tetragon.securityContext.allowPrivilegeEscalation | bool | `false` |  |
| tetragon.securityContext.appArmorProfile.type | string | `"Unconfined"` |  |
| tetragon.securityContext.capabilities.add[0] | string | `"SYS_ADMIN"` |  |
| tetragon.securityContext.capabilities.add[1] | string | `"SYS_PTRACE"` |  |
| tetragon.securityContext.capabilities.add[2] | string | `"SYS_RESOURCE"` |  |
| tetragon.securityContext.capabilities.add[3] | string | `"DAC_OVERRIDE"` |  |
| tetragon.securityContext.capabilities.add[4] | string | `"SYSLOG"` |  |
| tetragon.securityContext.capabilities.drop[0] | string | `"ALL"` |  |
| tetragon.securityContext.privileged | bool | `false` |  |
| tetragon.startupProbe | object | `{}` | 覆盖 tetragon 容器的默认启动探针（`startupProbe`）。 |
| tetragon.usePerfRingBuffer | bool | `false` |  |
| tetragonOperator.affinity.podAntiAffinity.preferredDuringSchedulingIgnoredDuringExecution[0].podAffinityTerm.labelSelector.matchLabels."app.kubernetes.io/name" | string | `"tetragon-operator"` |  |
| tetragonOperator.affinity.podAntiAffinity.preferredDuringSchedulingIgnoredDuringExecution[0].podAffinityTerm.topologyKey | string | `"kubernetes.io/hostname"` |  |
| tetragonOperator.affinity.podAntiAffinity.preferredDuringSchedulingIgnoredDuringExecution[0].weight | int | `100` |  |
| tetragonOperator.annotations | object | `{}` | Tetragon Operator Deployment 的注解。 |
| tetragonOperator.containerSecurityContext | object | `{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"runAsGroup":65532,"runAsNonRoot":true,"runAsUser":65532}` | Tetragon Operator Deployment 的 Pod 容器的 `securityContext`。 |
| tetragonOperator.enabled | bool | `true` | 启用 Tetragon Operator。 |
| tetragonOperator.extraLabels | object | `{}` | 添加到 Tetragon Operator Deployment 的额外标签。 |
| tetragonOperator.extraPodLabels | object | `{}` | 添加到 Tetragon Operator Deployment 的 Pod 上的额外标签。 |
| tetragonOperator.extraVolumeMounts | list | `[]` |  |
| tetragonOperator.extraVolumes | list | `[]` | Tetragon Operator Deployment 的额外卷。 |
| tetragonOperator.failoverLease | object | `{"enabled":false,"leaseDuration":"15s","leaseRenewDeadline":"5s","leaseRetryPeriod":"2s","namespace":""}` | 运行多个副本时，通过租约支持自动故障转移。 |
| tetragonOperator.failoverLease.enabled | bool | `false` | 启用基于租约的故障转移。 |
| tetragonOperator.failoverLease.leaseDuration | string | `"15s"` | 租约超过指定时间未续期时，认为当前领导者已失效，并选出新的领导者。 |
| tetragonOperator.failoverLease.leaseRenewDeadline | string | `"5s"` | 领导者续订租约的间隔。 |
| tetragonOperator.failoverLease.leaseRetryPeriod | string | `"2s"` | 续期失败后的重试间隔。 |
| tetragonOperator.failoverLease.namespace | string | `""` | 创建 Lease 资源的 Kubernetes 命名空间。留空时使用 Tetragon 所在的命名空间。 |
| tetragonOperator.forceUpdateCRDs | bool | `false` |  |
| tetragonOperator.hostUsers | bool | `true` | 在宿主机用户命名空间中运行 Tetragon Operator Deployment 的 Pod。Operator 无需访问宿主机，可设为 `false`，使其在独立的用户命名空间中运行。要求 Kubernetes 1.33 或更高版本。 |
| tetragonOperator.image | object | `{"override":null,"pullPolicy":"IfNotPresent","repository":"quay.io/cilium/tetragon-operator","tag":"v1.8.0"}` | tetragon-operator 镜像。 |
| tetragonOperator.nameOverride | string | `""` | Tetragon Operator Deployment 的名称。 |
| tetragonOperator.nodeSelector | object | `{}` | 通过 `nodeSelector`、容忍项和亲和性规则控制 Tetragon Operator Deployment 的 Pod 调度位置。 |
| tetragonOperator.podAnnotations | object | `{}` | Tetragon Operator Deployment 的 Pod 的注解。 |
| tetragonOperator.podInfo.enabled | bool | `false` | 启用 PodInfo CRD 及负责协调 PodInfo 自定义资源的控制器。 |
| tetragonOperator.podSecurityContext | object | `{}` | Tetragon Operator Deployment 的 Pod 的 `securityContext`。 |
| tetragonOperator.priorityClassName | string | `""` | Tetragon Operator Deployment 的 Pod 的 `priorityClassName`。 |
| tetragonOperator.prometheus.address | string | `""` | Tetragon Operator 指标的监听地址。设为 `""` 时在所有可用接口上公开。 |
| tetragonOperator.prometheus.enabled | bool | `true` | 启用 Tetragon Operator 指标。 |
| tetragonOperator.prometheus.port | int | `2113` | 指标的监听端口。 |
| tetragonOperator.prometheus.serviceMonitor.enabled | bool | `false` | 是否创建针对 tetragonOperator Pod 的 `ServiceMonitor` 资源。 |
| tetragonOperator.prometheus.serviceMonitor.extraLabels | object | `{}` | 添加到 Tetragon Operator `ServiceMonitor` 的额外标签。 |
| tetragonOperator.prometheus.serviceMonitor.labelsOverride | object | `{}` | 应用于 `ServiceMonitor` 资源的一组标签。 |
| tetragonOperator.prometheus.serviceMonitor.scrapeInterval | string | `"60s"` | 采集指标的间隔。若未指定，则使用 Prometheus 的全局采集间隔。 |
| tetragonOperator.replicas | int | `1` | tetragon-operator Deployment 的副本数。 |
| tetragonOperator.resources | object | `{"limits":{"cpu":"500m","memory":"128Mi"},"requests":{"cpu":"10m","memory":"64Mi"}}` | Tetragon Operator Deployment 的 Pod 容器资源配置。 |
| tetragonOperator.securityContext | object | `{}` | Tetragon Operator Deployment 的 Pod 容器的 `securityContext`。（已弃用，请改用 `containerSecurityContext`。待办：在 v1.6.0 中移除。） |
| tetragonOperator.serviceAccount | object | `{"annotations":{},"create":true,"name":""}` | tetragon-operator 的服务账户。 |
| tetragonOperator.strategy | object | `{"rollingUpdate":{"maxSurge":1,"maxUnavailable":0},"type":"RollingUpdate"}` | Tetragon Operator Deployment 的更新策略配置。 |
| tetragonOperator.tolerations | list | `[]` |  |
| tetragonOperator.tracingPolicy.enabled | bool | `true` | 启用 `TracingPolicy` 和 `TracingPolicyNamespaced` CRD 的创建。 |
| tolerations[0].operator | string | `"Exists"` |  |
| updateStrategy | object | `{}` |  |
