---
title: "守护进程配置"
description: "了解 Tetragon 的配置选项及其加载方式。"
weight: 1
---

Tetragon 在编译时设定默认选项。只有需要调整默认值时，才需要额外配置。本文列出了各项设置，并说明如何使用命令行参数或 YAML 文件设置这些选项。

## 选项 {#options}

下表列出了 Tetragon 守护进程支持的所有选项，由 tetragon 二进制文件的 `--generate-docs` 参数自动生成。也可用 `--help` 查看相同的信息。

{{< tetragon-options >}}

## 配置优先级 {#configuration-precedence}

Tetragon 也可从 [YAML](https://yaml.org/) 配置文件加载设置，加载顺序如下。

1. 从下列目录中的配置片段加载。每个文件的名称对应一个配置项，文件内容为该配置项的值。

   - `/usr/lib/tetragon/tetragon.conf.d/*`
   - `/usr/local/lib/tetragon/tetragon.conf.d/*`

2. 如果存在配置文件 `/etc/tetragon/tetragon.yaml`，则从中加载并覆盖先前的设置。

3. 从 `/etc/tetragon/tetragon.conf.d/*` 下的配置片段加载，同样覆盖先前的设置。

4. 如果指定了 `config-dir`，Tetragon 将从该选项指向目录中的文件加载设置，并覆盖先前的设置。`config-dir` 也可在 [Kubernetes ConfigMap](https://kubernetes.io/docs/concepts/configuration/configmap/) 中配置。

从目录读取配置时，每个文件名对应一个配置项。同一配置项设置多次时，以最后加载的值或文件内容为准。

配置来源按优先级从高到低排列如下。

1. `--config-dir` 指定的配置片段目录。

2. 配置片段目录 `/etc/tetragon/tetragon.conf.d/*`。

3. 配置文件 `/etc/tetragon/tetragon.yaml`。

4. 配置片段目录：

   - `/usr/local/lib/tetragon/tetragon.conf.d/*`
   - `/usr/lib/tetragon/tetragon.conf.d/*`

{{< note >}}
要清除先前设置的配置项，将其重新设为空值即可。

软件包管理器可以通过在 `/usr/` 下安装配置片段来定制配置。`/etc/tetragon/` 中的配置专供本地管理员使用。管理员可以利用上述优先级覆盖软件包管理器设置的值或默认安装配置。
{{< /note >}}

## 配置示例 {#configuration-examples}

[examples/configuration/tetragon.yaml](https://github.com/cilium/tetragon/blob/main/examples/configuration/tetragon.yaml) 列出了带默认值的配置项示例，供管理员参考。要设置本地覆盖项，可以编辑该文件并复制到 `/etc/tetragon/tetragon.yaml`，也可以编辑 [examples/configuration/tetragon.conf.d](https://github.com/cilium/tetragon/tree/main/examples/configuration/tetragon.conf.d) 目录中的配置片段，并复制到 `/etc/tetragon/tetragon.conf.d/` 子目录。一般推荐使用配置片段。

每个文件的名称对应一个配置项，文件内容为相应的值。这是推荐的配置方式。

可按以下示例调整配置。

* 将 `/etc/tetragon/tetragon.conf.d/bpf-lib` 的内容设为：

   ```
   /var/lib/tetragon/
   ```

* 将 `/etc/tetragon/tetragon.conf.d/log-format` 的内容设为：

   ```
   text
   ```

* 将 `/etc/tetragon/tetragon.conf.d/export-filename` 的内容设为：

   ```
   /var/log/tetragon/tetragon.log
   ```

{{< note >}}
删除 `/etc/tetragon/tetragon.yaml` 和 `/etc/tetragon/tetragon.conf.d/` 下的所有配置片段即可恢复默认设置。
{{< /note >}}

## 限制 gRPC API 访问 {#restrict-grpc-api-access}

gRPC API 支持 Unix 套接字。可以任选以下一种方式进行设置。

- 使用 `--server-address` 参数：

   ```
   --server-address unix:///var/run/tetragon/tetragon.sock
   ```

- 在配置片段 `/etc/tetragon/tetragon.conf.d/server-address` 中写入：

   ```
   unix:///var/run/tetragon/tetragon.sock
   ```

使用 `tetra` 客户端访问 gRPC API 时，为 `--server-address` 指定相应地址即可。

   ```
   sudo tetra --server-address unix:///var/run/tetragon/tetragon.sock getevents
   ```

{{< note >}}
使用 `tetra` 客户端读取事件时，如果未指定 `--server-address`，客户端会尝试检测同一宿主机上是否运行着 Tetragon 守护进程，并使用该守护进程的 `server-address` 配置。
{{< /note >}}

{{< caution >}}
gRPC Unix 套接字只允许特权用户访问。打开此套接字前，请确保具有足够权限。
{{< /caution >}}

## 配置追踪策略的位置 {#configure-tracing-policies-location}

Tetragon 守护进程会自动从默认目录 `/etc/tetragon/tetragon.tp.d/` 加载[追踪策略](/docs/concepts/tracing-policy)。可以在子目录中组织追踪策略，例如 `/etc/tetragon/tetragon.tp.d/file-access` 或 `/etc/tetragon/tetragon.tp.d/network-access`。

使用 `--tracing-policy-dir` 配置项，可以更改加载[追踪策略](/docs/concepts/tracing-policy)的默认目录。

使用 `--tracing-policy` 配置项，可以指定要加载的单个追踪策略的路径。
