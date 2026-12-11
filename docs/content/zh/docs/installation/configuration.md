---
title: "配置 Tetragon"
linkTitle: "配置"
weight: 6
---

根据部署方式选择相应的 Tetragon 配置方法：

{{< tabpane lang=shell >}}

{{< tab Kubernetes >}}
kubectl edit cm -n kube-system tetragon-config
# Change your configuration setting, save and exit
# Restart Tetragon daemonset
kubectl rollout restart -n kube-system ds/tetragon
{{< /tab >}}
{{< tab Docker >}}
# Change configuration inside /etc/tetragon/ then restart container.
# Example:
#   1. As a privileged user, write to the file /etc/tetragon/tetragon.conf.d/export-file
#      the path where to export events, example "/var/log/tetragon/tetragon.log"
#   2. Bind mount host /etc/tetragon into container /etc/tetragon
# Tetragon events will be exported to /var/log/tetragon/tetragon.log
echo "/var/log/tetragon/tetragon.log" > /etc/tetragon/tetragon.conf.d/export-file
docker run --name tetragon --rm -d \
  --pid=host --cgroupns=host --privileged \
  -v /etc/tetragon:/etc/tetragon \
  -v /sys/kernel:/sys/kernel \
  -v /var/log/tetragon:/var/log/tetragon \
  quay.io/cilium/tetragon:{{< latest-version >}} \
  /usr/bin/tetragon
{{< /tab >}}
{{< tab systemd >}}
# Change configuration inside /etc/tetragon/ then restart systemd service.
# Example:
#   1. As a privileged user, write to the file /etc/tetragon/tetragon.conf.d/export-file
#      the path where to export events, example "/var/log/tetragon/tetragon.log"
#   2. Bind mount host /etc/tetragon into container /etc/tetragon
# Tetragon events will be exported to /var/log/tetragon/tetragon.log
echo "/var/log/tetragon/tetragon.log" > /etc/tetragon/tetragon.conf.d/export-file
systemctl restart tetragon
{{< /tab >}}
{{< /tabpane >}}

有关 Tetragon 配置的详情，请参阅以下参考文档：

* Kubernetes 部署请参阅 [Helm Chart]({{< ref "/docs/reference/helm-chart" >}})。
* 容器或 systemd 部署请参阅[守护进程配置]({{< ref "/docs/reference/daemon-configuration" >}})。
* 如需用 TLS 或 mTLS 保护 gRPC API，请参阅 [gRPC TLS / mTLS]({{< ref "/docs/installation/grpc-tls" >}})。

## 启用进程凭据 {#enable-process-credentials}

Linux 进程关联的用户 ID、组 ID 和能力统称为进程凭据。要观测 [`process_credentials`]({{< ref "/docs/reference/grpc-api#processcredentials" >}})，请在运行 Tetragon 时启用 `enable-process-cred`。

{{< tabpane lang=shell >}}

{{< tab Kubernetes >}}
kubectl edit cm -n kube-system tetragon-config
# Change "enable-process-cred" from "false" to "true", then save and exit
# Restart Tetragon daemonset
kubectl rollout restart -n kube-system ds/tetragon
{{< /tab >}}
{{< tab Docker >}}
echo "true" > /etc/tetragon/tetragon.conf.d/enable-process-cred
docker run --name tetragon --rm -d \
  --pid=host --cgroupns=host --privileged \
  -v /etc/tetragon:/etc/tetragon \
  -v /sys/kernel:/sys/kernel \
  -v /var/log/tetragon:/var/log/tetragon \
  quay.io/cilium/tetragon:{{< latest-version >}} \
  /usr/bin/tetragon
{{< /tab >}}
{{< tab systemd >}}
# Write to the drop-in file /etc/tetragon/tetragon.conf.d/enable-process-cred  true
# Run the following as a privileged user then restart tetragon service
echo "true" > /etc/tetragon/tetragon.conf.d/enable-process-cred
systemctl restart tetragon
{{< /tab >}}
{{< /tabpane >}}

## 以非 root 用户运行 Operator {#run-the-operator-as-non-root}

自 1.6.0 起，Tetragon Operator 默认以非 root 用户运行，以提高 Kubernetes 部署的安全性。

### Operator 安全上下文 {#operator-security-context}

默认情况下，Tetragon Operator 使用以下安全上下文：

```yaml
tetragonOperator:
  containerSecurityContext:
    runAsUser: 65532
    runAsGroup: 65532
    runAsNonRoot: true
    allowPrivilegeEscalation: false
    capabilities:
      drop:
        - "ALL"
```

要自定义安全上下文，请覆盖 `containerSecurityContext` 的值：

```yaml
tetragonOperator:
  containerSecurityContext:
    runAsUser: 1001
    runAsGroup: 1001
    runAsNonRoot: true
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities:
      drop:
        - "ALL"
```

如果因特定需求要恢复 1.6.0 之前的行为，让 Operator 以 root 身份运行，请使用以下安全上下文：

{{< caution >}}
建议让 Operator 容器以非 root 用户运行，遵循最小权限原则并防止潜在的权限提升。
{{< /caution >}}

```yaml
tetragonOperator:
  containerSecurityContext:
    runAsUser: 0
    runAsGroup: 0
    runAsNonRoot: false
    allowPrivilegeEscalation: false
    capabilities:
      drop:
        - "ALL"
```

### 使用自定义配置安装 {#install-with-a-custom-configuration}

按上文定义的自定义 Operator 安全上下文安装 Tetragon：

```bash
helm install tetragon cilium/tetragon \
  --namespace kube-system \
  --values custom-values.yaml
```

### 验证 Operator 的安全上下文 {#verify-the-operator-security-context}

运行以下命令验证 Operator 的安全上下文：

```bash
kubectl get pod -n kube-system -l app.kubernetes.io/name=tetragon-operator\
 -o jsonpath='{.items[0].spec.containers[0].securityContext}' | jq
```

命令会显示 Operator 容器配置的安全上下文。
