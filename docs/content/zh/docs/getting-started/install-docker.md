---
title: "使用 Docker 在本地快速安装"
weight: 2
description: "在本地 Linux 宿主机上探索和试用 Tetragon"
aliases: ["/docs/tutorials/try-tetragon-linux"]
---

{{< note >}}
本指南已在 amd64 和 arm64 上验证，使用 Ubuntu 22.04（内核 `5.15.0`）以及 Ubuntu 22.10（内核 `5.19.0`）。其他使用较新内核的[近期发行版](https://github.com/libbpf/libbpf#bpf-co-re-compile-once--run-everywhere)也应能运行。有关[建议的内核版本]({{< ref "/docs/installation/faq#what-is-the-minimum-linux-kernel-version-to-run-tetragon" >}})，请参阅常见问题。

由于 Docker Desktop 的 Linux 虚拟机存在限制，无法使用 macOS 上的 Docker Desktop 运行 Tetragon。有关限制的详情及如何在 Mac 上运行 Tetragon，请参阅[常见问题中的相关说明](/docs/installation/faq#can-i-run-tetragon-on-mac-computers)。
{{< /note >}}

## 启动 Tetragon {#start-tetragon}

使用 Docker 运行已发布的容器镜像，是试用 Tetragon 最简单的方式。

```shell
docker run -d --name tetragon --rm --pull always \
    --pid=host --cgroupns=host --privileged             \
    -v /sys/kernel/btf/vmlinux:/var/lib/tetragon/btf    \
    quay.io/cilium/tetragon:{{< latest-version >}}
```

此操作会在后台的特权容器中启动 Tetragon。加载和挂接 BPF 程序需要以特权模式运行。详情见[安装与配置]({{< ref "/docs/installation" >}})。

## 运行演示应用 {#run-demo-application}

示例工作负载有助于探索 Tetragon。可以通过[此 Docker Compose 文件](https://github.com/cilium/tetragon/blob/main/examples/quickstart/docker-compose.yaml)运行 Cilium 演示应用，也可以使用其他工作负载：

```shell
curl -LO https://github.com/cilium/tetragon/raw/main/examples/quickstart/docker-compose.yaml
docker compose -f docker-compose.yaml up -d
```

可以使用 `docker container ls` 确认容器已启动并运行。下载容器镜像可能需要一点时间。

```shell
CONTAINER ID   IMAGE                             COMMAND                  CREATED          STATUS          PORTS                                   NAMES
cace79752d94   quay.io/cilium/json-mock:v1.3.8   "bash /run.sh"           34 seconds ago   Up 33 seconds                                           starwars-xwing-1
4f8422b43b5b   quay.io/cilium/json-mock:v1.3.8   "bash /run.sh"           34 seconds ago   Up 33 seconds                                           starwars-tiefighter-1
7b60618ca8bd   quay.io/cilium/starwars:v2.1      "/starwars-docker --…"   34 seconds ago   Up 33 seconds   0.0.0.0:8080->80/tcp, :::8080->80/tcp   starwars-deathstar-1
```

## 后续阅读 {#whats-next}

查看[执行事件]({{< ref "/docs/getting-started/execution" >}})。
