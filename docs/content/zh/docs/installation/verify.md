---
title: "验证安装"
weight: 5
description: "验证 Tetragon 镜像及软件物料清单的签名"
aliases: ["/docs/tutorials/verify-tetragon-image-signatures", "/docs/tutorials/software-bill-of-materials"]
---

## 验证 Tetragon 镜像签名 {#verify-tetragon-image-signature}

了解如何验证 Tetragon 容器镜像签名。

### 前置条件 {#prerequisites}

需要先[安装 cosign](https://docs.sigstore.dev/cosign/system_config/installation/)。

### 验证已签名的容器镜像 {#verify-signed-container-images}

自 0.8.4 版本起，所有 Tetragon 容器镜像均使用 cosign 签名。

使用 `cosign verify` 命令验证 Tetragon 镜像签名：

```shell
cosign verify
--certificate-identity 'https://github.com/cilium/tetragon/.github/workflows/build-images-releases.yml@refs/tags/<release tag>' \
--certificate-oidc-issuer https://token.actions.githubusercontent.com \
<Image URL> | jq
```

{{< note >}}
有关无密钥签名的详情，请参阅 [Sigstore 文档](https://docs.sigstore.dev/cosign/signing/overview/)。
{{< /note >}}

## 验证 SBOM 签名 {#verify-the-sbom-signature}

下载软件物料清单并验证签名

软件物料清单（SBOM）是一份采用正式结构的完整清单，列明构建特定软件所需的组件。SBOM 有助于了解软件供应链及其潜在的许可证合规和安全问题。

自 0.8.4 版本起，所有 Tetragon 镜像均包含 SBOM。SBOM 通过 [bom](https://github.com/kubernetes-sigs/bom) 工具生成，采用 [SPDX](https://spdx.dev/) 格式。如果你刚接触 SBOM，可以了解 [SBOM 能做什么](https://www.chainguard.dev/unchained/what-an-sbom-can-do-for-you)。

### 下载 SBOM {#download-sbom}

使用 `cosign download sbom` 命令从提供的 Tetragon 镜像下载 SBOM。

```shell
cosign download sbom --output-file sbom.spdx <Image URL>
```

### 验证 SBOM 镜像签名 {#verify-sbom-image-signature}

为确认 SBOM 未被篡改，可以使用 `cosign verify` 命令验证签名。

```shell
COSIGN_EXPERIMENTAL=1 cosign verify --certificate-github-workflow-repository cilium/tetragon --certificate-oidc-issuer https://token.actions.githubusercontent.com --attachment sbom <Image URL> | jq
```

可根据输出中的 `Issuer` 和 `Subject` 字段，确认 SBOM 镜像由 Cilium 仓库的 GitHub Actions 签名。
