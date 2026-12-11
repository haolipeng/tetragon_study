---
title: "策略模式"
weight: 5
description: "配置追踪策略的执行模式"
---

Tetragon 追踪策略可以监控事件，也可以在匹配时执行[干预动作]({{< ref "/docs/concepts/enforcement" >}})。切换策略模式可以跳过干预动作，无需修改策略定义。

追踪策略支持三种模式。
 - `monitoring` 跳过策略配置的干预动作。
 - `enforcement` 执行策略配置的干预动作。
 - `monitor_only` 表示策略未配置干预动作，因此无法切换为 `enforcement` 模式。

可以用 `tetra` 命令行工具查看各策略的模式。示例如下。

```shell
tetra tracingpolicy list
```

输出应类似于下例。
```
ID   NAME                  DOMAIN   STATE     FILTERID   NAMESPACE   SENSORS          KERNELMEMORY   MODE           NPOST   NENFORCE   NMONITOR
2    trace-bash-readline   static   enabled   0          (global)    generic_uprobe   2.40 MB        monitor_only   5       0          0
3    read-etc-passwd       grpc     enabled   0          (global)    generic_kprobe   1.88 MB        monitor_only   33      0          0
```

策略模式可采用以下三种方式设置，优先级依次升高。

1. 在策略中设置模式。
2. 加载策略时设置模式。
3. 通过 gRPC 在运行时设置模式。

在运行时尝试为 `monitor_only` 策略设置模式会报错。加载该策略时，即使指定了 `mode` 也会成功，但会记录警告。

## 在策略中设置模式 {#setting-the-mode-in-the-policy-itself}

可以在 `spec.options` 字段的 `policy-mode` 键下设置策略模式。示例如下。

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: "enforce-policy"
  namespace: "default"
spec:
  options:
    - name: "policy-mode"
      value: "monitor"
   ...
```

## 加载策略时设置模式 {#setting-the-mode-when-loading-the-policy}

可用 `tetra` 命令行工具设置。

```shell
tetra tracingpolicy add --mode monitor policy.yaml
```

这会以 _monitor_ 模式加载 `policy.yaml`。

## 在运行时设置模式 {#setting-the-policy-at-runtime}

策略加载后，还可用 `tetra` 命令行工具设置其模式。示例如下。

```shell
tetra tp set-mode --namespace pizza enforce-security enforce
```
