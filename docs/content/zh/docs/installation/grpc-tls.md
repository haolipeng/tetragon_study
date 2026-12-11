---
title: "使用 TLS 保护 gRPC API"
linkTitle: "gRPC TLS / mTLS"
weight: 8
description: "为 Tetragon gRPC TCP 监听器启用 TLS 或 mTLS"
---

Tetragon 通过两个监听器提供 gRPC API：

* 始终开启的 Unix 域套接字 `/var/run/tetragon/tetragon.sock`，用文件权限保护，专供 Pod 内进程间通信。
* 可选的 TCP 监听器，面向宿主机外部的客户端。TLS 仅用于此监听器。

本文介绍如何启用 TLS、切换到 mTLS，并使用 `tetra` 建立连接。

{{< caution >}}
当 `--server-address` 指向 `unix://` 套接字时，TLS 设置会被静默忽略。请先配置 TCP 地址（例如 `0.0.0.0:54321`），再启用 TLS。
{{< /caution >}}

{{< warning >}}
通过 TCP 暴露服务而不验证 TLS 客户端时，拥有网络访问权限的非特权用户也可以修改 Tetragon 配置。请启用客户端验证或网络访问控制等措施，确保只有受信任的用户能访问 TCP 套接字。
{{< /warning >}}

## 快速入门（使用 Helm 自动预配） {#quick-start-helm-auto-provisioned}

Helm Chart 可以签发和轮换证书。默认选项 `auto.method=helm` 最简单，无须额外组件。

```shell
helm upgrade --install tetragon cilium/tetragon -n kube-system \
  --set tetragon.grpc.address=0.0.0.0:54321 \
  --set tetragon.grpc.tls.enabled=true
```

Chart 会生成 CA 和带有通配符 SAN（`*.tetragon-grpc.cilium.io`）的服务端证书，将二者写入 Secret，并挂载到每个代理 Pod 的 `/var/lib/tetragon/tls/`。客户端必须覆盖 SNI 以匹配该域名，详见[使用 `tetra` 连接](#connect-with-tetra)。

[运行时挂钩]({{< ref "/docs/installation/runtime-hooks" >}})不支持 TLS。启用 TLS 后，挂钩仍通过 Unix 套接字连接代理。

## 启用 mTLS {#enable-mtls}

启用 mTLS 后，代理会拒绝未提供由配套 CA 签发的客户端证书的 TCP 连接。

```shell
helm upgrade --install tetragon cilium/tetragon -n kube-system \
  --set tetragon.grpc.address=0.0.0.0:54321 \
  --set tetragon.grpc.tls.enabled=true \
  --set tetragon.grpc.tls.requireClientCert=true
```

用同一 CA 签发客户端证书，并传给 `tetra` 或自有 gRPC 客户端。

## 预配方式 {#provisioning-methods}

通过 `tetragon.grpc.tls.auto.method` 选择一种方式：

| 方式 | 适用场景 |
|---------------|----------------------------------------------------------------------------------------------------------------------------------|
| `helm` | 默认方式。Helm 直接生成证书和密钥的 Secret。执行 `helm upgrade` 才能轮换。 |
| `cronJob` | 通过 `cilium-certgen` 定期轮换。安装时由初始化 Job 创建 Secret，之后由 CronJob 按 `auto.schedule` 更新。 |
| `certmanager` | 交由 [cert-manager](https://cert-manager.io/) 签发。将 `auto.certManagerIssuerRef` 设为相应的 `Issuer` 或 `ClusterIssuer`。 |

可调参数（`tetragon.grpc.tls.*`）见 [Helm Chart 参考]({{< ref "/docs/reference/helm-chart" >}})。

## 使用已有证书 {#bring-your-own-certificates}

禁用自动预配并指定已有的 Secret：

```shell
helm upgrade --install tetragon cilium/tetragon -n kube-system \
  --set tetragon.grpc.address=0.0.0.0:54321 \
  --set tetragon.grpc.tls.enabled=true \
  --set tetragon.grpc.tls.auto.enabled=false \
  --set tetragon.grpc.tls.server.existingSecret=my-tetragon-grpc-tls
```

Secret 必须包含：

* `tls.crt`，PEM 格式的服务端证书
* `tls.key`，与证书匹配的 PEM 私钥
* `ca.crt`，PEM 格式的 CA 证书包（`requireClientCert=true` 时必需）

## 使用 `tetra` 连接 {#connect-with-tetra}

传入 CA 证书包。若使用 mTLS，还要传入客户端证书和密钥。自动预配的服务端证书是通配符证书，因此要将 SNI 覆盖为 `tetragon-grpc.cilium.io` 下的任一主机名。

```shell
tetra \
  --server-address tetragon.example.com:54321 \
  --tls-ca-cert-files ca.crt \
  --tls-cert-file client.crt \
  --tls-key-file client.key \
  --tls-server-name node.tetragon-grpc.cilium.io \
  getevents
```

服务端若只启用了 TLS，移除 `--tls-cert-file` 和 `--tls-key-file`。如果服务端证书可通过宿主机操作系统的信任库验证，还可省略 `--tls-ca-cert-files`。例如，仅指定 `--tls-server-name` 就能让 `tetra` 使用系统 CA 证书包建立 TLS 连接。

{{< caution >}}
`--tls-skip-verify` 会关闭服务端证书验证，仅供本地开发使用。它与 `--tls-ca-cert-files` 互斥。
{{< /caution >}}

## 独立部署 {#standalone-deployments}

对于容器或 systemd 安装，可通过[配置片段]({{< ref "/docs/reference/daemon-configuration#configuration-precedence" >}})直接设置守护进程的参数：

```shell
echo "0.0.0.0:54321"                       > /etc/tetragon/tetragon.conf.d/server-address
echo "/etc/tetragon/tls/tls.crt"           > /etc/tetragon/tetragon.conf.d/server-tls-cert-file
echo "/etc/tetragon/tls/tls.key"           > /etc/tetragon/tetragon.conf.d/server-tls-key-file
# For mTLS, also set:
echo "true"                                > /etc/tetragon/tetragon.conf.d/server-tls-require-client-cert
echo "/etc/tetragon/tls/ca.crt"            > /etc/tetragon/tetragon.conf.d/server-tls-client-ca-files
```

参数完整列表见[守护进程配置参考]({{< ref "/docs/reference/daemon-configuration" >}})。

## 证书轮换 {#certificate-rotation}

代理通过 `fsnotify` 监听每个 TLS 文件的父目录，在文件内容发生变化时原子地重新加载。原位更新 Secret 或挂载文件时无须重启，下次握手即使用新的证书和密钥。

## 另请参阅 {#see-also}

* [Helm Chart 参考]({{< ref "/docs/reference/helm-chart" >}})
* [守护进程配置参考]({{< ref "/docs/reference/daemon-configuration" >}})
* [排查 gRPC TLS 问题]({{< ref "/docs/troubleshooting/grpc-tls" >}})
