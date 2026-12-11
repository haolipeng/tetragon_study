---
title: "指标"
weight: 7
description: "了解如何配置和访问 Prometheus 指标。"
aliases: ["/docs/concepts/metrics"]
---

Tetragon 提供多项 Prometheus 指标，主要有两种用途：

1. 监控 Tetragon 自身的健康状况
2. 监控 Tetragon 观测到的进程活动

{{< note >}}
  启动指标服务器后，Tetragon 默认同时公开健康指标和事件指标。使用 `--enable-event-metrics=false` 可只禁用事件指标，保留健康指标。
{{< /note >}}

指标完整列表见[指标参考]({{< ref "/docs/reference/metrics" >}})。

## 启用或禁用指标 {#enabledisable-metrics}

### Kubernetes

[在 Kubernetes 上安装]({{< ref "/docs/installation/kubernetes" >}})时，**默认启用指标**，通过 `/metrics` 端点公开。`tetragon` 服务在端口 `2112` 提供 Tetragon Agent 指标，`tetragon-operator-metrics` 服务在端口 `2113` 提供 Tetragon Operator 指标。

可以通过 Helm 配置调整端口：

```yaml
tetragon:
  prometheus:
    port: 2222 # default is 2112
tetragonOperator:
  prometheus:
    port: 3333 # default is 2113
```

也可以完全关闭指标服务器：

```yaml
tetragon:
  prometheus:
    enabled: false # default is true
tetragonOperator:
  prometheus:
    enabled: false # default is true
```

### 非 Kubernetes 环境 {#non-kubernetes}

在非 Kubernetes 安装中，**默认禁用指标**。要启用指标，可通过 `--metrics-server` 为 Tetragon Agent 设置指标服务器地址，例如 `:2112`。

如果使用 [systemd]({{< ref "/docs/installation/package" >}})，请在 `/etc/tetragon/tetragon.conf.d/` 目录下的文件中设置 `metrics-address`。

## 验证指标是否公开 {#verify-that-metrics-are-exposed}

查看 Tetragon 组件的日志，确认指标服务器是否已启动。以下以运行在 Kubernetes 上的 Tetragon Agent 为例：

```shell
kubectl -n <tetragon-namespace> logs ds/tetragon
```

日志应包含类似下面的一行：
```
time="2023-09-22T23:16:24+05:30" level=info msg="Starting metrics server" addr="localhost:2112"
```

可直接访问指标端点查看哪些指标已公开。在 Kubernetes 中，先转发指标端口：

```shell
kubectl -n <tetragon-namespace> port-forward svc/tetragon 2112:2112
```

在浏览器中访问 `localhost:2112/metrics`，也可以使用 `curl`。你应当看到类似下方的指标列表：

```
# HELP promhttp_metric_handler_errors_total Total number of internal errors encountered by the promhttp metric handler.
# TYPE promhttp_metric_handler_errors_total counter
promhttp_metric_handler_errors_total{cause="encoding"} 0
promhttp_metric_handler_errors_total{cause="gathering"} 0
# HELP tetragon_errors_total The total number of Tetragon errors. For internal use only.
# TYPE tetragon_errors_total counter
[...]
```

## 配置事件指标标签 {#configure-labels-on-events-metrics}

[事件指标]({{< ref "/docs/reference/metrics#tetragon-events-metrics" >}})的基数可能因工作负载而非常高。Kubernetes 环境尤其容易出现这种情况，因为每个 Pod 都会创建独立的时间序列。为避免 Prometheus 负载过高，Tetragon 支持选择事件指标要填充的标签。

可通过 Helm 配置或 `--metrics-label-filter` 配置标签。其值为逗号分隔的启用标签列表：

```yaml
tetragon:
  prometheus:
    metricsLabelFilter: "namespace,workload,binary" # "pod" label is disabled
```

## 启用 Prometheus ServiceMonitor {#enable-prometheus-servicemonitors}

通常由 Prometheus 或 OpenTelemetry Collector 等兼容代理抓取指标，并存入 Prometheus 或其他兼容数据库，再使用 Grafana 等工具查询和可视化。

在 Kubernetes 中，可用 [Kube-Prometheus-Stack](https://github.com/prometheus-community/helm-charts/tree/main/charts/kube-prometheus-stack) Helm Chart 安装 Prometheus 和 Grafana。Chart 包含 [Prometheus Operator](https://prometheus-operator.dev/)，可通过 Kubernetes 自定义资源配置 Prometheus。

```shell
helm repo add prometheus-community https://prometheus-community.github.io/helm-charts
helm install kube-prometheus-stack prometheus-community/kube-prometheus-stack \
  --namespace monitoring \
  --create-namespace \
  --set prometheus.prometheusSpec.serviceMonitorSelectorNilUsesHelmValues=false
```

{{< note >}}

  默认情况下，Prometheus Operator 只发现同一命名空间且发布标签与 prometheus-operator 的发布版本相同的 `PodMonitor` 和 `ServiceMonitor`。

  Tetragon 的 `ServiceMonitor` 不满足这些条件，因此需要配置 Prometheus 抓取其指标。安装 [Kube-Prometheus-Stack](https://github.com/prometheus-community/helm-charts/tree/main/charts/kube-prometheus-stack) 时可通过 `serviceMonitorSelectorNilUsesHelmValues` 参数进行配置。

{{< /note >}}

详情见 [Kube-Prometheus-Stack](https://github.com/prometheus-community/helm-charts/tree/main/charts/kube-prometheus-stack) 官方文档。

Tetragon 提供默认的 `ServiceMonitor` 资源，其中包含 Agent 和 Operator 的抓取配置。可通过 Helm 值将其启用：

```yaml
tetragon:
  prometheus:
    serviceMonitor:
      enabled: true
tetragonOperator:
  prometheus:
    serviceMonitor:
      enabled: true
```

通过以下步骤查看 Prometheus 的抓取目标，确认是否已发现 Tetragon 指标端点：

1. 打开 Prometheus 界面。
2. 前往“Status”选项卡并选择“Targets”。
3. 确认列表中显示 Tetragon 指标端点，且状态为 `UP`。
