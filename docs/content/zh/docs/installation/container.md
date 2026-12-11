---
title: "在容器中部署"
linkTitle: "容器"
weight: 2
description: "在没有 Kubernetes 集群的环境中，以容器运行和管理 Tetragon"
---

## 安装 {#install}

### 稳定版本 {#stable-versions}

要运行稳定版，请在 [Tetragon Quay 仓库](https://quay.io/cilium/tetragon?tab=tags)中选择版本。例如，当前的最新版为 `{{< latest-version >}}`。

```shell
docker run --name tetragon --rm -d                   \
    --pid=host --cgroupns=host --privileged          \
    -v /sys/kernel/btf/vmlinux:/var/lib/tetragon/btf \
    quay.io/cilium/tetragon:{{< latest-version >}}
```

### 非稳定开发版本 {#unstable-development-versions}

要运行非稳定开发版，请使用 [Tetragon-CI Quay 仓库](https://quay.io/repository/cilium/tetragon-ci?tab=tags)的 `latest` 标签。它会运行从 Tetragon 主分支最新提交构建的镜像。

```shell
docker run --name tetragon --rm -d                  \
   --pid=host --cgroupns=host --privileged          \
   -v /sys/kernel/btf/vmlinux:/var/lib/tetragon/btf \
   quay.io/cilium/tetragon-ci:latest
```

{{< note >}}
如果 Tetragon 因 BTF 问题无法启动，请查阅[常见问题中的相关说明]({{< ref "/docs/installation/faq#tetragon-failed-to-start-complaining-about-a-missing-btf-file" >}})。
{{< /note >}}

## 配置 {#configuration}

有多种方式可以设置配置选项：

1. 在命令末尾追加 Tetragon 配置参数

    例如，可以通过 `--export-filename` 参数设置导出 JSON 事件的文件：
    ```shell
    docker run --name tetragon --rm -d \
        --pid=host --cgroupns=host --privileged \
        -v /sys/kernel:/sys/kernel \
        quay.io/cilium/tetragon:{{< latest-version >}} \
        /usr/bin/tetragon --export-filename /var/log/tetragon/tetragon.log
    ```

    命令行参数的完整列表见 [Tetragon 守护进程配置]({{< ref "/docs/reference/daemon-configuration" >}})。


2. 环境变量

    ```shell
    docker run --name tetragon --rm -d \
        --pid=host --cgroupns=host --privileged \
        --env "TETRAGON_EXPORT_FILENAME=/var/log/tetragon/tetragon.log" \
        -v /sys/kernel:/sys/kernel \
        quay.io/cilium/tetragon:{{< latest-version >}}
    ```

    每项配置都可以通过环境变量设置。将配置名称转成大写，连字符改成下划线，再加上 `TETRAGON_` 前缀。例如，用来指定 JSON 事件导出位置的 `--export-filename` 对应 `TETRAGON_EXPORT_FILENAME`。

    配置项的完整列表见 [Tetragon 守护进程配置]({{< ref "/docs/reference/daemon-configuration" >}})。

3. 通过卷挂载配置文件

    参照[配置示例]({{< ref "/docs/reference/daemon-configuration#configuration-examples" >}})，在宿主机的 `/etc/tetragon/tetragon.conf.d/` 目录中添加配置片段，再将该目录作为卷挂载：

    ```shell
    docker run --name tetragon --rm -d \
        --pid=host --cgroupns=host --privileged \
        -v /sys/kernel:/sys/kernel \
        -v /etc/tetragon/tetragon.conf.d/:/etc/tetragon/tetragon.conf.d/ \
        quay.io/cilium/tetragon:{{< latest-version >}}
    ```

    这会把宿主机上的 `/etc/tetragon/tetragon.conf.d/` 配置片段目录映射到容器中。

详情见 [Tetragon 守护进程配置]({{< ref "/docs/reference/daemon-configuration" >}})。

