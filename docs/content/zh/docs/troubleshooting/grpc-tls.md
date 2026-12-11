---
title: "排查 gRPC TLS 问题"
linkTitle: "gRPC TLS"
weight: 4
description: "通过 TLS 连接 Tetragon gRPC API 时的常见错误"
---

配置步骤见 [gRPC TLS / mTLS]({{< ref "/docs/installation/grpc-tls" >}})。本页介绍运维时最常遇到的三种错误。

## `x509: certificate signed by unknown authority`

TLS 握手期间，客户端报出此错误。

* 原因是 `tetra` 不信任为服务器证书签名的 CA。
* 连接时传入签发服务器证书的 CA 证书包。

  ```shell
  tetra --tls-ca-cert-files ca.crt ...
  ```

  如果证书由 Helm Chart 自动配置，请从 Secret 中复制 `ca.crt`。

  ```shell
  kubectl -n kube-system get secret tetragon-grpc-server-cert \
    -o jsonpath='{.data.ca\.crt}' | base64 -d > ca.crt
  ```

## `tls: bad certificate`

代理日志记录此错误，客户端则显示 `connection closed`。

* 服务器以 mTLS 模式运行（`requireClientCert=true`）。客户端未提供证书，或提供的证书由代理不信任的 CA 签发。
* 使用同一个 CA 签发客户端证书，再同时传入证书和私钥。

  ```shell
  tetra --tls-cert-file client.crt --tls-key-file client.key ...
  ```

## `x509: certificate is valid for *.tetragon-grpc.cilium.io, not <host>`

Helm Chart 自动配置服务器证书时，客户端可能报出此错误。

* 自动签发的证书使用虚拟域名下的通配符 SAN，而实际连接的目标使用其他主机名或 IP 地址。
* 将 SNI 改为能匹配通配符的名称。

  ```shell
  tetra --tls-server-name node.tetragon-grpc.cilium.io ...
  ```

  如需使用自己的主机名或 IP 地址，可以通过 `tetragon.grpc.tls.server.extraDnsNames` 或 `extraIpAddresses` 添加它们，然后更新 Chart 部署。
