---
title: "持久化 gRPC 策略"
weight: 2
description: "保存和恢复通过 gRPC 安装的追踪策略"
---

Tetragon 可以持久化通过 gRPC API 安装的追踪策略，并在代理重启后恢复其期望状态。为了让安全策略持续生效，Tetragon 可以在从已存储的策略加载替代程序时保持原 BPF 程序运行。

此功能仅适用于通过 gRPC 安装的策略，包括通过 `tetra tracingpolicy add` 添加的策略。Kubernetes 策略和静态加载的策略仍由各自的策略来源管理。

## 配置 {#configuration}

启动 Tetragon 时使用以下选项。

```shell
sudo ./tetragon \
  --btf /sys/kernel/btf/vmlinux \
  --bpf-lib ./bpf/objs/ \
  --keep-sensors-on-exit \
  --release-pinned-bpf=false \
  --persist-grpc-policies \
  --persist-grpc-policies-dir /var/run/tetragon/grpc-policies
```

每次启动 Tetragon 时都使用同样的选项。

{{< caution >}}
`--release-pinned-bpf` 默认为 `true`。如果需要让策略在代理重启期间持续生效，须显式将其设为 `false`。仅启用策略存储可以在启动时恢复策略，但无法保留原 BPF 文件树。
{{< /caution >}}

各选项的作用如下。

- `--keep-sensors-on-exit` 让已固定的传感器在 Tetragon 退出后保持活动。
- `--release-pinned-bpf=false` 防止 Tetragon 在启动时立即删除原 BPF 文件树。Tetragon 会先移动它，等替代策略加载后再删除。
- `--persist-grpc-policies` 启用通过 gRPC 安装的策略的保存和恢复功能。
- `--persist-grpc-policies-dir` 指定策略存储目录，默认为 `/var/run/tetragon/grpc-policies`。

## 重启顺序 {#restart-sequence}

正常重启时，Tetragon 按以下顺序交接。

1. 将 `/sys/fs/bpf/tetragon` 重命名为 `/sys/fs/bpf/tetragon_old`。固定在此目录下的链接使原 BPF 程序保持附加状态。
2. 创建新的 `/sys/fs/bpf/tetragon` 文件树并加载初始传感器。
3. 读取并校验 gRPC 策略存储中的所有记录。
4. 在新 BPF 文件树中重建每条已保存的策略。对于已禁用的策略，Tetragon 只注册策略，无须加载其 BPF 程序。
5. 删除 `/sys/fs/bpf/tetragon_old`，从而分离原有程序。

Tetragon 从持久化存储重建策略。原先的 `tetragon_old` BPF 文件树只用于让策略在交接期间持续生效。

{{< note >}}
启动过程中，原程序和替代程序会同时附加一段时间，确保策略在切换期间持续生效。
{{< /note >}}

## 管理已保存的策略 {#manage-persisted-policies}

通过 gRPC 添加的策略成功加载后会自动持久化。

```shell
sudo ./tetra tracingpolicy add policy.yaml
```

删除策略会同时从运行中的代理和持久化存储移除该策略。

```shell
sudo ./tetra tracingpolicy delete policy-name
```

启用、禁用操作会更新保存的期望状态。

```shell
sudo ./tetra tracingpolicy disable policy-name
sudo ./tetra tracingpolicy enable policy-name
```

变更模式也会更新保存的策略 YAML。

```shell
sudo ./tetra tracingpolicy set-mode policy-name monitor
sudo ./tetra tracingpolicy set-mode policy-name enforce
```

## 保存的期望状态 {#stored-desired-state}

策略存储为每条策略保存一份 JSON 记录。域、命名空间和名称唯一标识一条策略。

每条记录包含以下字段。

- `yaml` 保存完整的策略及其配置的模式。
- `enabled` 表示策略是否启用。

策略标识写入记录文件名，格式为 `<name>:<namespace>:<domain>.json`。

示例

```json
{
  "yaml": "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: lsm-file-open\nspec:\n  options:\n  - name: policy-mode\n    value: monitor\n  lsmhooks:\n  - hook: file_open\n",
  "enabled": true
}
```

## 失败处理 {#failure-behavior}

运行中的策略和保存的期望状态会同步更新。

- 如果向存储添加新记录失败，Tetragon 会移除刚加载的运行时策略，并恢复此前的存储状态。
- 启用、禁用和模式变更都会先写入期望状态，再修改运行中的策略。如果运行时变更失败，Tetragon 会恢复先前的记录。
- 删除策略时，会先删除记录，再删除运行中的策略。如果运行时删除失败，Tetragon 会恢复记录。

启动时，Tetragon 会先校验全部已保存的策略，再开始加载。如果加载某条策略失败，它会回滚此次启动过程中先前已恢复的策略，并报告错误。只有启动策略全部加载成功后，才会删除原 BPF 文件树。
