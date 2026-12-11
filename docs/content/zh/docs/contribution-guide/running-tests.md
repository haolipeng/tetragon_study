---
title: "运行测试"
weight: 3
description: "了解如何运行项目测试"
---

Tetragon 的测试分为以下几类。
- Go 测试，包括用户态 Go 代码的单元测试，以及涉及 Go 和 BPF 代码的测试。
- BPF 单元测试，用于测试特定的 BPF 函数。
- 端到端（E2E）测试，在 Kubernetes 集群中安装 Tetragon 并验证特定功能。

Tetragon CI 会在多个内核版本[^1]和架构（amd64 与 arm64）上运行这些测试。

[^1]: 完整列表可在 [github.com/cilium/tetragon/.github/workflows/vmtests.yml](https://github.com/cilium/tetragon/blob/main/.github/workflows/vmtests.yml) 中搜索 `jobs.test.strategy.matrix.kernel` 查看。

## Go 测试 {#go-tests}

可使用以下命令在本地运行 Go 测试。

```shell
make test
```

使用 `EXTRA_TESTFLAGS` 为 `go test` 命令添加标志。

### 测试特定内核版本 {#test-specific-kernels}

CI 使用 vmtests 和 [cilium/little-vm-helper](https://github.com/cilium/little-vm-helper) 在多个内核版本上运行 Go 测试。你也可以在本地使用它测试指定内核。详情见 [github.com/cilium/tetragon/tests/vmtests](https://github.com/cilium/tetragon/tree/main/tests/vmtests)。

## BPF 单元测试 {#bpf-unit-tests}

可用以下命令运行 BPF 单元测试。

```shell
make bpf-test
```

测试位于 [github.com/cilium/tetragon/bpf/tests](https://github.com/cilium/tetragon/tree/main/bpf/tests)。测试框架使用 Go 测试和 `cilium/ebpf` 来运行测试。可以用 `BPFGOTESTFLAGS` 添加 `go test` 标志，例如 `make BPFGOTESTFLAGS="-v" bpf-test`。

## 端到端测试 {#e2e-tests}

可用以下命令运行端到端测试。

```shell
make e2e-test
```

该命令会构建 Tetragon 镜像，并使用端到端测试框架创建 kind 集群、安装 Tetragon、运行测试。如果希望测试前跳过重新构建镜像，使用 `E2E_BUILD_IMAGES=0`。可以使用 `EXTRA_TESTFLAGS` 为 `go test` 命令添加标志。


## 下一步 {#whats-next}

- 了解如何[提交第一个拉取请求](/docs/contribution-guide/submitting-a-pull-request/)。
