---
title: "进行修改"
weight: 2
description: "了解如何首次修改项目"
---

1. 确认派生仓库的 main 分支已更新到最新状态。

   ```shell
   git fetch upstream
   git checkout main
   git merge upstream/main
   ```

   详细步骤见 [GitHub 同步派生仓库指南](https://docs.github.com/en/pull-requests/collaborating-with-pull-requests/working-with-forks/syncing-a-fork)。

2. 从 main 创建用于拉取请求的分支，分支名应能体现修改内容。

   ```shell
   git switch -c pr/${GITHUB_USERNAME_OR_ORG}/changes-to-something main
   ```

3. 进行所需的修改。

4. 测试你的修改。按照[开发环境搭建](/docs/contribution-guide/development-setup)和[运行测试](/docs/contribution-guide/running-tests)指南构建并测试 Tetragon。

   - 在可行的情况下，确保所有新增代码都由单元测试、端到端测试或两者覆盖。
   - 在本地运行 Tetragon，确认功能符合预期。
   - 如果不需要新增或扩展测试，请在提交说明中说明由哪项现有测试覆盖新代码，或你如何验证了修改。

5. 根据需要运行代码和文档生成命令，各个代码区域的要求见下文。

6. 运行 `git diff --check`，检查明显的空白字符错误。

7. 按照[提交拉取请求](/docs/contribution-guide/submitting-a-pull-request)指南提交改动并创建拉取请求。

## 修改文档 {#making-changes-to-documentation}

要改进 Tetragon 文档（[https://tetragon.io/](https://tetragon.io/)），请遵循[文档贡献指南](/docs/contribution-guide/documentation)。

## 添加依赖 {#adding-dependencies}

Tetragon 将 Go 依赖项纳入 vendor 目录。如果在 `go.mod` 中添加了新的 Go 依赖项，请执行以下命令。

```shell
make vendor
```

大多数依赖项由 Renovate 自动更新。如果需要调整这种行为，请更新 Renovate 配置（`.github/renovate.json5`）。

## 修改 protobuf API {#making-changes-to-protobuf-api}

Tetragon 提供 protobuf API，并使用基于 protoc 的代码生成流程生成大量样板代码。修改 `api/` 下的文件后，需要重新生成代码。

```shell
make protogen
```

如果需要调整生成的代码（文件名以 `.pb.go` 结尾），请修改 `tools/protoc-gen-go-tetragon/` 中的生成器文件，然后重新运行 `make protogen`。

## 修改 CRD {#making-changes-to-crds}

Kubernetes 自定义资源定义（CRD）使用 Kubebuilder 框架定义，并随生成的 Go 客户端和辅助代码一同发布。Helm Chart 也内置这些 CRD，便于安装。每次修改 `pkg/k8s/` 下的这类文件后，都需要重新生成代码。

```shell
make crds
```

## 修改 Helm Chart {#making-changes-to-helm-chart}

修改 Helm 配置项（`install/kubernetes/tetragon/values.yaml`）后，需要更新自动生成的 Helm 配置参考。

```shell
make -C install/kubernetes docs
```

## 修改 Prometheus 指标 {#making-changes-to-prometheus-metrics}

添加、修改或删除指标后，需要更新自动生成的指标参考。

```shell
make metrics-docs
```

## 下一步 {#whats-next}

- 了解如何[运行项目测试](/docs/contribution-guide/running-tests/)。
- 了解如何[提交第一个拉取请求](/docs/contribution-guide/submitting-a-pull-request/)。
