---
title: "文档"
weight: 4
description: "了解如何参与编写文档"
---

感谢你花时间改进 Tetragon 文档。

## 查找文档内容 {#find-the-content}

Tetragon 的上游文档内容位于 [github.com/cilium/tetragon/docs/content/en/docs](https://github.com/cilium/tetragon/tree/main/docs/content/en/docs)。

{{< note >}}
目录路径对应的主页文件名为 `_index.md`。例如，[/docs/contribution-guide]({{< ref "/docs/contribution-guide" >}}) 对应 [/docs/content/en/docs/contribution-guide/\_index.md](https://github.com/cilium/tetragon/blob/main/docs/content/en/docs/contribution-guide/_index.md)。
{{< /note >}}

## 文档风格 {#style-to-follow}

文档主要遵循 [Kubernetes 文档风格指南](https://kubernetes.io/docs/contribute/style/style-guide/)。

## 在本地预览 {#preview-locally}

任选以下一种方法在本地预览文档，然后访问 [localhost:1313/docs](http://localhost:1313/docs)。1313 是 Hugo 的默认监听端口。

{{< note >}}
提交文档相关的拉取请求后，Netlify 任务会自动构建改动预览，并以 PR 评论发布链接。建议编辑拉取请求的初始描述，附上预览中对应改动位置的链接，方便审阅。
{{< /note >}}

### 使用 Docker {#using-docker}

如果 Docker 服务已经可用，请在仓库根目录执行以下命令。

```shell
make docs
```

也可以在 `/docs` 目录使用 Makefile 提供的 `make` 目标。

要清理这一过程中构建的容器镜像，可以执行以下命令。

```shell
make -C docs clean
```

### 在本地安装 Hugo {#local-hugo-installation}

文档采用 [Hugo 静态网站](https://github.com/gohugoio/hugo)形式，并使用 [Docsy 主题](https://github.com/google/docsy)。

Hugo 扩展版的安装方式和 Docsy 的配置方法请参阅相应指南。一般情况下，在 `/docs` 目录执行以下命令即可预览改动。
```shell
make
```


