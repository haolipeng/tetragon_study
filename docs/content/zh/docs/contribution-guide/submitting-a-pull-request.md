---
title: "提交拉取请求"
weight: 5
description: "了解如何向项目提交拉取请求"
---

{{< note >}}
本指南部分内容参考了 [Cilium 贡献指南](https://docs.cilium.io/en/latest/contributing/development/contributing_guide/#submitting-a-pull-request)。
{{< /note >}}

{{< caution >}}
本指南假定你已完成并测试要提交的改动。如果尚未完成，请先按[贡献指南]({{< ref "/docs/contribution-guide#guide-for-code-and-docs-contribution" >}})中的步骤操作。
{{< /caution >}}

## 提交改动 {#commit-changes}

将改动保存为一个或多个提交。如果还不熟悉 Git，尤其是 `git rebase`，请参阅 [GitHub 文档](https://docs.github.com/en/get-started/using-git/using-git-rebase-on-the-command-line)。

除非改动非常简单，否则请按不同领域拆分提交。例如，可以将功能、测试和文档的改动分别提交，前提是仍能用二分查找定位问题。拆分提交主要是为了便于审阅。

{{< caution >}}
应按逻辑完整的改动拆分提交。各提交应能够单独编译并正常运行，便于使用二分查找定位问题。

如果代码审阅要求调整，请将后续改动合并到已有提交中。
{{< /caution >}}


### 撰写提交消息 {#write-a-commit-message}

每个提交都必须附有清楚的提交消息。

1. **标题最多 72 个字符**，应尽量说明提交改动了什么。若提交只涉及一个特定领域，请在标题前添加 `helm:`、`bpf:`、`pkg/sensors:` 或 `metrics:` 等前缀。
2. **在提交说明中描述改动**。重点解释为什么需要改动，并交代可能出乎预期的行为。帮助读者理解代码所需的说明应写在代码注释中。请将**提交说明按每行约 70 至 80 个字符换行**，例如可在 Vim 中使用 `gq`。
3. 如果提交处理了有编号的 GitHub 议题，请添加 `Fixes: #XXX` 一行。提交合并后，对应的 GitHub 议题会自动关闭。
4. 如果提交修复的是提交历史中某个具体提交引入的问题，请在修复提交的消息中引用它。此处的 `Fixes:` 标签应填写相关 Git SHA 的前 12 个字符，随后写上完整的提交标题，并保持在同一行。
   ```
   Fixes: 29b76c402b68 ("Refactor CRD defaulting and validation as generic")
   ```

4. 所有提交都**必须签署确认**（`git commit -s`）。请参阅[开发者来源证明]({{< ref "/docs/contribution-guide/developer-certificate-of-origin" >}})。

### 提交消息示例 {#example-commit-messages}

```
tetragon: Fix struct perf_event_info_type layout

We have a hole in perf_event_info_type which results in wrong number in
its go counterpart MsgGenericKprobePerfEvent which is aligned differently.

Make sure the C object does not have any holes.

Fixes: #4119
Signed-off-by: Jiri Olsa <jolsa@kernel.org>
```

可以在提交消息中附上应用补丁前后的命令输出，帮助审阅者了解改动的效果。也可以提供日志、基准测试结果等。

```
cmd/tetra: use text/tabwriter to format tp list output

Also add the support of load error by reusing the metric state recap.

Previously, the output of `tetra tp list` was a bit chaotic, for
example, with 2 policies, with one with a loading error, it looked like
the following:

    [1] invalid enabled:false filterID:0 namespace:(global) sensors:
        loadError: "policy handler 'tracing' failed loading policy 'invalid': tracing [...]
    [2] block-binary enabled:true filterID:0 namespace:(global) sensors:gkp-sensor-1

Now, using text/tabwriter, we redact the errors (use -o json for full
output) and put everything in columns:

    ID   NAME           STATE        FILTERID   NAMESPACE   SENSORS
    1    invalid        load_error   0          (global)
    2    block-binary   enabled      0          (global)    gkp-sensor-1

Signed-off-by: Mahe Tardy <mahe.tardy@gmail.com>
```

提交消息可以使用 [内核文档](https://www.kernel.org/doc/html/v6.17/process/submitting-patches.html#using-reported-by-tested-by-reviewed-by-suggested-by-and-fixes)中的 `Reported-by`、`Suggested-by` 等标签。也可以使用 [`Co-authored-by` 标签](https://docs.github.com/en/pull-requests/committing-changes-to-your-project/creating-and-editing-commits/creating-a-commit-with-multiple-authors)为提交署名多位作者。

```
bpf: fix tail call program types for usdt sensor

As reported by Mahe newest kernels check properly on programs using
(some) maps being same type[^1]. We violate that with usdt tail called
programs having just 'uprobe' type.

[^1]: 4540aed51b12 ("bpf: Enforce expected_attach_type for tailcall compatibility")

Reported-by: Mahe Tardy <mahe.tardy@gmail.com>
Signed-off-by: Jiri Olsa <jolsa@kernel.org>
```

添加 `Fixes:` 标签，并尽量说明发现的缺陷。

```
pkg/crdutils: fix standalone custom resources validation

This fixes commit 29b76c4 ("Refactor CRD defaulting and validation
as generic") that was enhancing commit a9c9a0b ("pkg/tracingpolicy:
add k8s validation for meta and spec").

I think it's a typo that was introduced because when we do the validation
of the object, we give the function two versions of that object, cr that
is typed and was created by yaml.UnmarshalStrict the JSON object with
K8s default, and unstr that is the unstructured object version of what
was passed as input, but with K8s default. We need these two objects to
do the validation respectively on the ObjectMeta and the Spec.

When Unmarshaling the JSON object to the GenericTracingPolicy (or
others) types, all fields are set to their Golang defaults (!) in
addition to the K8s default that were already applied. So some missing
fields, that were defaulted by the K8s default were injected in the
process and thus only partial validation was done.

Fixes: 29b76c402b68 ("Refactor CRD defaulting and validation as generic")

Signed-off-by: Mahe Tardy <mahe.tardy@gmail.com>
```

## 提交拉取请求 {#submit-a-pull-request}

所有贡献都必须以拉取请求的形式提交至上游 GitHub 仓库 https://github.com/cilium/tetragon。

请按照拉取请求模板中的清单操作，并在描述中告知审阅者应注意的事项。创建拉取请求后，系统会自动分配一位审阅者。审阅者会提出反馈、添加相关标签，并在需要时运行 CI 工作流。

### 变更日志与破坏性变更 {#changelog-and-breaking-changes}

1. 在 `contrib/upgrade-notes/latest.md` 中**记录所有面向用户的变更或破坏性变更**。
2. **核对发布说明文字。**默认使用 PR 标题作为发布说明。如需修改，可以在 PR 描述中加入专门的区块。发布说明主要面向用户，因此缺陷修复和大小功能的说明应聚焦用户可见的影响，省略他们无需了解的 Cilium 内部细节。

   不合适的发布说明示例
   ````
   ```release-note
   Fix concurrent access in k8s watchers structures
   ```
   ````

   合适的发布说明示例
   ````
   ```release-note
   Fix panic when Tetragon received an invalid Tracing Policy from Kubernetes
   ```
   ````

   {{< note >}}
   如果提供多行说明，发布说明会用 PR 标题作为主条目，将各行说明作为子条目。
   {{< /note >}}
3. 如果你有相应权限，请**选择合适的 release-note 标签**。项目根据这些标签生成主要面向用户的发布说明。

   | 标签 | 适用场景 |
   |--------------------|-------------------------------------------------------------------------------------------------------|
   | release-note/bug | 修复对用户有影响且复杂度较高的缺陷。 |
   | release-note/major | 新增重要功能，例如支持 MongoDB。 |
   | release-note/minor | 新增次要功能，例如支持某个 Kubernetes 版本。 |
   | release-note/misc | 不影响用户的改动，例如重构 endpoint 包或修复尚未发布的功能。 |
   | release-note/docs | 文档改动。 |
   | release-note/ci | CI 功能或缺陷修复。 |

## 常见问题 {#frequently-asked-questions}

### CI 报告 Go 模块的 vendor 目录有问题，该怎么办？ {#ci-is-complaining-about-go-module-vendoring-what-do-i-do}

运行 `make vendor`，然后暂存并提交由此产生的改动。

### CI 报告缺少“signed-off-by”行，该怎么办？ {#ci-is-complaining-about-a-missing-signed-off-by-line-what-do-i-do}

需要在提交消息中添加 signed-off-by 行。最简单的方法是运行 `git fetch origin/main && git rebase --signoff origin/main`，然后推送改动。
