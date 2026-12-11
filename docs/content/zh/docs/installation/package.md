---
title: "使用软件包部署"
linkTitle: "软件包"
weight: 3
description: "通过已发布的软件包安装和管理 Tetragon。"
---

## 安装 {#install}

Tetragon 作为 systemd 服务管理。构建好的 tar 压缩包随[发布产物](https://github.com/cilium/tetragon/releases)一同分发。

{{< note >}}
从 1.0 起，Tetragon 支持 amd64 和 arm64 架构。
{{< /note >}}

1. 首先下载最新版的二进制压缩包。例如，使用 `curl` 下载 `amd64` 版本：

   ```shell
   curl -LO https://github.com/cilium/tetragon/releases/download/{{< latest-version >}}/tetragon-{{< latest-version >}}-amd64.tar.gz
   ```

2. 解压下载的文件并运行安装脚本。可以先检查脚本内容，再运行。

   ```shell
   tar -xvf tetragon-{{< latest-version >}}-amd64.tar.gz
   cd tetragon-{{< latest-version >}}-amd64/
   sudo ./install.sh
   ```

   若 Tetragon 安装成功，最后的输出应类似如下：

   ```
   Tetragon installed successfully!
   ```

3. 最后，检查 Tetragon 的 systemd 服务。

   ```shell
   sudo systemctl status tetragon
   ```

   输出应类似如下：

   ```
   ● tetragon.service - Tetragon eBPF-based Security Observability and Runtime Enforcement
    Loaded: loaded (/lib/systemd/system/tetragon.service; enabled; vendor preset: enabled)
    Active: active (running) since Mon 2023-01-23 20:08:16 CET; 5s ago
      Docs: https://github.com/cilium/tetragon/
   Main PID: 138819 (tetragon)
     Tasks: 17 (limit: 18985)
    Memory: 151.7M
       CPU: 913ms
    CGroup: /system.slice/tetragon.service
            └─138819 /usr/local/bin/tetragon
   ```

{{< note >}}
如果 Tetragon 因 BTF 问题无法启动，请查阅[常见问题中的相关说明]({{< ref "/docs/installation/faq#tetragon-failed-to-start-complaining-about-a-missing-btf-file" >}})。
{{< /note >}}

## 配置 {#configuration}

软件包自带的默认配置安装在 `/usr/local/lib/tetragon/tetragon.conf.d/`。本地管理员可以在 `/etc/tetragon/tetragon.conf.d/` 中添加配置片段以覆盖默认值，也可以使用命令行参数。删除 `/etc/tetragon/tetragon.conf.d/` 中新增的配置即可恢复默认值。

详情见 [Tetragon 守护进程配置]({{< ref "/docs/reference/daemon-configuration" >}})。

## 升级 {#upgrade}

按以下步骤升级 Tetragon：

1. 下载新的 tar 压缩包。

   ```shell
   curl -LO https://github.com/cilium/tetragon/releases/download/{{< latest-version >}}/tetragon-{{< latest-version >}}-amd64.tar.gz
   ```

2. 停止 Tetragon 服务。

   ```shell
   sudo systemctl stop tetragon
   ```

3. 删除旧版 Tetragon。

   ```shell
   sudo rm -fr /usr/lib/systemd/system/tetragon.service
   sudo rm -fr /usr/local/bin/tetragon
   sudo rm -fr /usr/local/lib/tetragon/
   ```

4. 安装新版 Tetragon。

   ```shell
   tar -xvf tetragon-{{< latest-version >}}-amd64.tar.gz
   cd tetragon-{{< latest-version >}}-amd64/
   sudo ./install.sh
   ```

## 卸载 {#uninstall}

要彻底移除 Tetragon，请运行压缩包自带的 `uninstall.sh` 脚本。

```shell
sudo ./uninstall.sh
```

也可以手动移除。

```shell
sudo systemctl stop tetragon
sudo systemctl disable tetragon
sudo rm -fr /usr/lib/systemd/system/tetragon.service
sudo systemctl daemon-reload
sudo rm -fr /usr/local/bin/tetragon
sudo rm -fr /usr/local/bin/tetra
sudo rm -fr /usr/local/lib/tetragon/
```

若只想清除自定义配置：

```shell
sudo rm -fr /etc/tetragon/
```

## 使用 {#operating}

### 访问 gRPC API {#grpc-api-access}

{{< note >}}
通过 tar 压缩包安装的 Tetragon 默认监听 `unix:///var/run/tetragon/tetragon.sock`。
{{< /note >}}

要使用 `tetra` 客户端访问 gRPC API，请将 `--server-address` 指向相应地址：

   ```shell
   sudo tetra --server-address unix:///var/run/tetragon/tetragon.sock getevents
   ```

详情见[限制 gRPC API 访问]({{< ref "/docs/reference/daemon-configuration#restrict-grpc-api-access" >}})。

### Tetragon 事件 {#tetragon-events}

默认情况下，JSON 事件记录到 `/var/log/tetragon/tetragon.log`。可更改日志位置，轮换后的日志始终存放在同一目录中。

跟踪日志文件即可实时读取 JSON 事件。

   ```shell
   sudo tail -f /var/log/tetragon/tetragon.log
   ```

Tetragon 也随附一个 gRPC 客户端，可以用来接收事件。

1. 使用 `tetra` gRPC 客户端以 `json` 格式输出事件：
   ```shell
   sudo tetra --server-address "unix:///var/run/tetragon/tetragon.sock" getevents
   ```

2. 以便于阅读的紧凑格式输出事件：
   ```shell
   sudo tetra --server-address "unix:///var/run/tetragon/tetragon.sock" getevents -o compact
   ```

## 后续阅读 {#whats-next}

参阅[查看安全可观测性事件](/docs/concepts/events/)，了解如何查看 Tetragon 事件。

