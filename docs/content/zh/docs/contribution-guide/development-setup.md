---
title: "开发环境搭建"
weight: 1
description: "了解如何搭建开发环境并构建 Tetragon"
---

## 构建和运行 Tetragon {#building-and-running-tetragon}

本地开发通常需要构建 Tetragon，并直接在主机上运行。

### 环境要求 {#requirements}

- Go 工具链，版本见[仓库根目录的 `go.mod`](https://github.com/cilium/tetragon/blob/main/go.mod#L4)。
- GNU make。
- 正在运行的 Docker 服务，也可以使用 Podman。
- [docker-buildx-plugin](https://github.com/docker/buildx?tab=readme-ov-file#linux-packages)，你的环境可能已安装。
- 构建测试时需要 `libcap` 和 `libelf`。例如，在 Debian 系统上安装 `libelf-dev` 和 `libcap-dev`。

### 构建完整开发环境 {#build-everything}

可用以下命令构建大多数 Tetragon 目标。这会构建测试所需的全部目标，可能耗时较长。也可以参阅[最小化构建](#minimal-build)。

```shell
make
```

如使用 `podman` 取代 `docker`，可执行以下命令。示例假定 `podman` 需要通过 `sudo` 运行。

```shell
CONTAINER_ENGINE='sudo podman' make
```
可以忽略输出中的 `/bin/sh: docker: command not found`。

如需使用本地的 clang 构建，可执行以下命令。
```shell
CONTAINER_ENGINE='sudo podman' LOCAL_CLANG=1 LOCAL_CLANG_FORMAT=1 make
```

`clang` 的最低版本要求见 [Dockerfile.clang](https://github.com/cilium/tetragon/blob/main/Dockerfile.clang)。

### 最小化构建 {#minimal-build}

使用以下命令构建 `tetragon` 二进制文件、BPF 程序和 `tetra` 命令行工具。
```shell
make tetragon tetragon-bpf tetra
```

### 运行 Tetragon {#run-tetragon}

构建完成后，你应该会得到一个 `./tetragon` 二进制文件，可用以下命令运行。

```shell
sudo ./tetragon --bpf-lib bpf/objs
```

注意事项

1. `--bpf-lib` 指定 Tetragon 查找已编译 BPF 程序的位置。这些程序由上面的 `make` 步骤生成。

2. 如果 Tetragon 报错 `"BTF discovery: candidate btf file does not exist"`，请确认内核支持 [BTF](#btf-requirement)。若不支持，请将 BTF 文件放在 Tetragon 可读取的位置，并用 `--btf` 指定路径。详情见[常见问题]({{< ref "/docs/installation/faq#tetragon-failed-to-start-complaining-about-a-missing-btf-file" >}})。

## 构建和运行 Docker 镜像 {#building-and-running-a-docker-image}

宿主机内核应支持 [BTF](https://github.com/cilium/tetragon#btf-requirement)，也可以将 BTF 文件绑定挂载到容器内的 `/var/lib/tetragon/btf`。

构建 Tetragon 镜像。
```shell
make image
```

运行镜像。
```shell
docker run --name tetragon \
   --rm -it -d --pid=host \
   --cgroupns=host --privileged \
   -v /sys/kernel/btf/vmlinux:/var/lib/tetragon/btf \
   cilium/tetragon:latest
```

运行 `tetra` 二进制文件获取 Tetragon 事件。
```shell
docker exec -it tetragon \
   bash -c "/usr/bin/tetra getevents -o compact"
```

## 构建并以 systemd 服务运行 {#building-and-running-as-a-systemd-service}

构建 Tetragon tar 归档包。
```shell
make tarball
```

## 在 kind 中运行 Tetragon {#running-tetragon-in-kind}

以下命令会准备 Tetragon 和 kind 集群，并将 Tetragon 安装到集群中。请确认已安装 Docker、kind、kubectl 和 Helm。

```shell
# Setup tetragon on kind
make kind-setup
```

执行以下命令，确认 Tetragon 已安装。
```shell
kubectl get pods -n tetragon
```

## 开发 nok8s 版本 {#working-on-the-nok8s-build}

构建 Tetragon 的 nok8s 版本时需要设置 `nok8s` 构建标签。应相应配置编辑器或 IDE，使“跳转到定义”等功能使用完整的构建配置。

下面提供了一些配置示例。

{{< tabpane text=true >}}
{{% tab vim %}}

使用 Neovim LSP 时，可采用以下配置：

```lua
vim.lsp.config.gopls = {
  cmd =     { "gopls" },
  cmd_env = {GOFLAGS = "-tags=nok8s"}
}
```

使用 `fatih/vim-go` 时，可采用以下配置：

```vim
let g:go_build_tags = 'nok8s'
```

也可以使用 `:GoBuildTags` 快捷命令修改或删除构建标签。

{{% /tab %}}
{{< /tabpane >}}


## 在配备 Apple 芯片的 Mac 上进行本地开发 {#local-development-with-apple-silicon-mac}

如果你使用配备 Apple 芯片的 Mac，可以用 [Lima](https://lima-vm.io/) 创建 Linux 虚拟机。

{{< warning >}}
以下命令会创建一台虚拟机，并将主机上的用户主目录以可写方式挂载到虚拟机。如果你希望只允许写入 Tetragon 目录，请调整 `~/.lima/tetragon/lima.yaml`。
{{< /warning >}}

{{< note >}}
以下命令安装 Go 1.23。如果 https://launchpad.net/~longsleep/+archive/ubuntu/golang-backports 提供了更新的版本，也可以安装该版本。
{{< /note >}}

先用 [Lima](https://lima-vm.io/) 创建虚拟机。

```shell
brew install lima
limactl create --mount-writable --tty=false --name=tetragon
limactl start tetragon
limactl shell tetragon
```

然后在虚拟机中安装所需依赖。

```shell
sudo add-apt-repository -y ppa:longsleep/golang-backports
sudo apt update
sudo apt install -y golang-1.23 libelf-dev libcap-dev make
export CONTAINER_ENGINE=nerdctl
export PATH=$PATH:/usr/lib/go-1.23/bin
```

现在即可在虚拟机中构建 Tetragon。

```shell
make -j3 tetragon-bpf tetragon tetra
```

## 开发容器 {#development-container}

除了按前面的步骤搭建环境，也可以使用 `contrib/devcontainer` 中的[开发容器](https://containers.dev/)配置。它提供预配置的开发环境，包含所需的全部工具，例如 Go、Clang/LLVM、bpftool 和 golangci-lint。

### VS Code

1. 安装 [Dev Containers 扩展](https://marketplace.visualstudio.com/items?itemName=ms-vscode-remote.remote-containers)。
2. VS Code 无法自动找到 `contrib/` 下的配置，因此需从仓库根目录创建链接。
   ```shell
   ln -s contrib/devcontainer .devcontainer
   ```
3. 在 VS Code 中打开 Tetragon 仓库。
4. 出现提示时，点击 **Reopen in Container**（在容器中重新打开），也可以执行 `Dev Containers: Reopen in Container` 命令。
5. 首次启动时，开发容器会自动构建，并编译 BPF 程序与 Go 二进制文件。

### CLI（devcontainer 命令行工具） {#cli-devcontainer-cli}

```shell
devcontainer up --workspace-folder . --config contrib/devcontainer/devcontainer.json
devcontainer exec --workspace-folder . --config contrib/devcontainer/devcontainer.json bash
```

### 包含的组件 {#whats-included}

开发容器使用基于 Debian 的镜像，包含以下工具。

- 与 `go.mod` 中的指定版本一致的 Go
- 用于编译 BPF 的 Clang/LLVM 22（`LOCAL_CLANG=1`）
- bpftool、golangci-lint、gops
- 用于 Kubernetes 开发的 kubectl、Helm 和 kind
- 用于构建容器镜像的 Docker-outside-of-Docker

开发容器以特权模式运行，并挂载 `/sys/kernel/debug`、`/sys/fs/bpf` 和 `/lib/modules`，用于 eBPF 开发和测试。

{{< note >}}
开发容器需要 Linux 主机，或在 macOS 上使用 Linux 虚拟机。Linux 内核须支持 BTF（5.0 或更高版本）。macOS 和 Windows 上的 Docker Desktop 提供符合要求的 Linux 内核。
{{< /note >}}

## 下一步 {#whats-next}

- 了解如何[进行首次修改](/docs/contribution-guide/making-changes)。

