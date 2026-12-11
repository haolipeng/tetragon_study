---
title: "安装 tetra CLI"
weight: 4
description: "安装 Tetragon 的命令行客户端 tetra，与 Tetragon 交互"
---

本指南介绍几种在当前环境中安装 `tetra` 的方法。

## 安装最新版本 {#install-the-latest-release}

### 自动检测环境 {#autodetect-your-environment}

此 Shell 脚本会自动检测操作系统和架构，下载二进制压缩包及其 SHA-256 摘要，对比实际摘要和预期摘要，安装二进制文件并清理下载产物。

{{< note >}}
此安装方法需要可用的 Go 工具链、`curl(1)` 和 `sha256sum(1)`。Go 的安装方法见[安装最新 Go 版本](https://go.dev/doc/install)。常见 Linux 发行版通常随附其他两个工具，也可以分别在 `curl` 和 `coreutils` 软件包中找到。
{{< /note >}}

```shell
GOOS=$(go env GOOS)
GOARCH=$(go env GOARCH)
curl -L --remote-name-all https://github.com/cilium/tetragon/releases/latest/download/tetra-${GOOS}-${GOARCH}.tar.gz{,.sha256sum}
sha256sum --check tetra-${GOOS}-${GOARCH}.tar.gz.sha256sum
sudo tar -C /usr/local/bin -xzvf tetra-${GOOS}-${GOARCH}.tar.gz
rm tetra-${GOOS}-${GOARCH}.tar.gz{,.sha256sum}
```

### 按环境快速安装 {#quick-install-for-each-environment}

此方法下载适用于当前环境的压缩包，解压后安装到 `/usr/local/bin` 目录。

{{< note >}}
此方法只需要 `curl(1)`。环境中通常已安装该工具，否则可从 `curl` 软件包安装。
{{< /note >}}

{{< note >}}
amd64 架构也称 x86_64 或 Intel。arm64 也称 aarch64，在 Mac 上称为 Apple 芯片。
{{< /note >}}

{{< tabpane lang="shell" >}}

{{< tab header="Linux amd64" >}}
curl -L https://github.com/cilium/tetragon/releases/latest/download/tetra-linux-amd64.tar.gz | tar -xz
sudo mv tetra /usr/local/bin
{{< /tab >}}

{{< tab header="Linux arm64" >}}
curl -L https://github.com/cilium/tetragon/releases/latest/download/tetra-linux-arm64.tar.gz | tar -xz
sudo mv tetra /usr/local/bin
{{< /tab >}}

{{< tab header="macOS amd64" >}}
curl -L https://github.com/cilium/tetragon/releases/latest/download/tetra-darwin-amd64.tar.gz | tar -xz
sudo mv tetra /usr/local/bin
{{< /tab >}}

{{< tab header="macOS arm64" >}}
curl -L https://github.com/cilium/tetragon/releases/latest/download/tetra-darwin-arm64.tar.gz | tar -xz
sudo mv tetra /usr/local/bin
{{< /tab >}}

{{< tab header="Windows amd64" >}}
curl -LO https://github.com/cilium/tetragon/releases/latest/download/tetra-windows-amd64.tar.gz
tar -xzf tetra-windows-amd64.tar.gz
# move the binary in a directory in your PATH
{{< /tab >}}

{{< tab header="Windows arm64" >}}
curl -LO https://github.com/cilium/tetragon/releases/latest/download/tetra-windows-arm64.tar.gz
tar -xzf tetra-windows-arm64.tar.gz
# move the binary in a directory in your PATH
{{< /tab >}}
{{< /tabpane >}}

### 使用 Homebrew 安装 {#install-using-homebrew}

[Homebrew](https://brew.sh/) 是 macOS 和 Linux 的软件包管理器。可通过 [Homebrew 配方](https://formulae.brew.sh/formula/tetra#default)获取预构建的二进制文件。如需从源代码构建，可使用 `--build-from-source` 参数，此方式依赖 Go。

```shell
brew install tetra
```

## 连接受 TLS 保护的服务器 {#connect-to-a-tls-protected-server}

如果 Tetragon Agent 通过 TLS 或 mTLS 提供 gRPC API，请将 `tetra` 指向 TCP 监听器并传入相应凭据：

```shell
tetra \
  --server-address tetragon.example.com:54321 \
  --tls-ca-cert-files ca.crt \
  --tls-cert-file client.crt \
  --tls-key-file client.key \
  getevents
```

完整的参数和预配选项见 [gRPC TLS / mTLS]({{< ref "/docs/installation/grpc-tls" >}})。

## 安装指定版本 {#install-a-specific-release}

可以从 GitHub 下载随 Tetragon 发布的 `tetra`：https://github.com/cilium/tetragon/releases。

要下载指定版本，使用下方脚本，并将 `OS`、`ARCH` 和 `TAG` 替换为所需值。

```shell
OS=linux
ARCH=amd64
TAG=v0.9.0
curl -LO https://github.com/cilium/tetragon/releases/download/${TAG}/tetra-${OS}-${ARCH}.tar.gz | tar -xz
```
