---
title: "发布与升级说明"
weight: 7
description: "了解如何为新提交的改动撰写发布说明。"
---

Tetragon 的发布说明公布在 [GitHub 发布页面](https://github.com/cilium/tetragon/releases)。发布安排见[发布节奏]({{< ref "/docs/contribution-guide/release-cadence" >}})。为了确保发布说明准确且对用户有帮助，贡献者应在开发改动的同时撰写说明。发布时再汇总并公布最终版本。

本指南面向 Tetragon 开发者及审阅者。创建或审阅拉取请求时，请遵循本指南。

## PR 中的 `release-note` 摘要 {#release-note-blurb-in-pr}

创建拉取请求时，模板会在描述中提供 `release-note` 区块。请在其中简要描述改动，重点说明用户能使用哪些功能。

`release-note` 摘要会作为一个条目汇入发布说明。如果从 PR 描述中删除该区块，发布说明将使用 PR 标题。例如，改动对用户没有影响时，可以删除此区块。

## `release-note/*` 标签 {#release-note-label}

每个拉取请求应恰好拥有一个 `release-note/*` 标签。标签由审阅者添加，创建 PR 时也可以建议合适的标签。

可用的 `release-note/*` 标签如下。

* `release-note/major` 适用于应在发布中重点介绍的改动，通常是新功能。应根据它是否是本次发布的亮点来判断，与实际改动的规模和新颖程度无关。
* `release-note/minor` 适用于其他用户可见的改动，例如改进现有功能或增加配置选项。
* `release-note/bug` 适用于缺陷修复。
* `release-note/misc` 适用于对用户无影响的改动，例如重构或测试。
* `release-note/ci` 适用于仅涉及 CI 的改动（`.github` 目录）。
* `release-note/docs` 适用于仅涉及文档的改动（`docs` 目录）。
* `release-note/dependency` 适用于仅更新依赖的 PR。Renovate 机器人创建 PR 后会自动添加此标签，通常无需手动使用。

## 升级说明 {#upgrade-notes}

升级说明指出升级 Tetragon 时需要关注的改动。如果改动需要用户手动处理，升级说明会提供相应的操作方法。

以下几类改动应写入升级说明。
* 重命名或移除配置选项
* 重命名或移除 API 字段
* 重命名或移除指标或指标标签
* 明显影响性能的改动
* 弃用事项

如果改动需要升级说明，请写入 `contrib/upgrade-notes/latest.md`。若预设章节均不适用，可在文件顶部添加说明。发布时，升级说明会随常规发布说明一同提供。
