---
title: "贡献指南"
weight: 8
description: >
  如何为项目作出贡献
---

欢迎来到 Tetragon！:)

很高兴你有兴趣为 Tetragon 项目作出贡献。

## 欢迎各种形式的贡献 {#all-contributions-are-welcome}

本文主要介绍如何向 Tetragon 项目提交补丁，也欢迎其他形式的贡献。

以下几种方式都能帮助改进 Tetragon，推动项目发展。
- 撰写关于 Tetragon 或某个用例的博客文章。我们乐意将文章收录到[资源]({{< ref "/docs/resources" >}})中。
- 在会议或交流活动上介绍 Tetragon。和博客文章一样，活动录像也可以收录到[资源]({{< ref "/docs/resources" >}})中。
- 在社交平台分享使用 Tetragon 的经验，也欢迎以 Tetragon 用户身份加入 [Cilium 项目用户列表](https://github.com/cilium/cilium/blob/main/USERS.md)。
- 在仓库中提交缺陷、改进建议或其他问题。请参阅[创建新议题](https://github.com/cilium/tetragon/issues/new/choose)。
- 审阅仓库中的补丁。初次参与审阅可能有些难度，即使是较简单的拉取请求，也适合请新的审阅者检查。请参阅[待处理的拉取请求](https://github.com/cilium/tetragon/pulls)。
- 向 Tetragon 项目提交补丁，为代码或文档作贡献。操作方法见[下一节](#guide-for-code-and-docs-contribution)。

## 代码和文档贡献指南 {#guide-for-code-and-docs-contribution}

本节帮助你准备能够测试 Tetragon 源代码改动的环境，并了解如何将这些改动提交给上游审阅与合并。

1. 确保已注册 [GitHub 账号](https://github.com/join)。

2. 将 [Tetragon 仓库派生](https://docs.github.com/en/pull-requests/collaborating-with-pull-requests/working-with-forks/fork-a-repo)到你的 GitHub 账号或组织。仓库位于 [github.com/cilium/tetragon](https://github.com/cilium/tetragon)。

3. （可选）[关闭派生仓库的 GitHub Actions](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/enabling-features-for-your-repository/managing-github-actions-settings-for-a-repository#about-github-actions-permissions-for-your-repository)。这样可以避免派生仓库产生不必要的 CI 失败通知。

4. [克隆派生仓库](https://docs.github.com/en/repositories/creating-and-managing-repositories/cloning-a-repository)，并将原仓库添加为 `upstream` 远程仓库。

   ```shell
   git clone https://github.com/${YOUR_GITHUB_USERNAME_OR_ORG}/tetragon.git
   cd tetragon
   git remote add upstream https://github.com/cilium/tetragon.git
   ```

5. 准备[开发环境]({{< ref "/docs/contribution-guide/development-setup" >}})。

6. 查看 GitHub 上[适合新手的议题](https://github.com/cilium/tetragon/issues?q=is%3Aopen+is%3Aissue+label%3A%22good+first+issue%22)，选一个来处理。如果你是第一次处理 Tetragon 议题，建议从范围较小、无需太多外部协助的事项入手。也请避免同时认领太多议题，参阅 [Don't Lick the Cookie!](https://www.redhat.com/en/blog/dont-lick-cookie)。

7. 按照[进行修改]({{< ref "/docs/contribution-guide/making-changes" >}})中的步骤开始贡献。

8. 了解如何[运行测试]({{< ref "/docs/contribution-guide/running-tests" >}})，以及如何[预览文档并参与编写]({{< ref "/docs/contribution-guide/documentation" >}})。

9. 了解如何向项目[提交拉取请求]({{< ref "/docs/contribution-guide/submitting-a-pull-request" >}})。

10. 感谢你花时间改进 Tetragon！:)
