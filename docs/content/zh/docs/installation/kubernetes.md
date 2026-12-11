---
title: "部署到 Kubernetes"
linkTitle: "Kubernetes"
weight: 1
description: "在 Kubernetes 上部署和管理 Tetragon"
---

建议通过 Helm 3 安装 Tetragon 的 Helm Chart，将其部署到 Kubernetes 集群。Tetragon 的 Chart 发布在 [helm.cilium.io](https://helm.cilium.io) 仓库。

## 安装 {#install}

使用以下命令安装最新版的 Tetragon Helm Chart。

{{< note >}}
Tetragon 仓库的 [install/kubernetes/tetragon](https://github.com/cilium/tetragon/tree/main/install/kubernetes/tetragon) 目录中提供了 Chart 和说明文档，并列出了所有可配置的值。可通过 `--set KEY1=VALUE1,KEY2=VALUE2` 覆盖这些值。
{{< /note >}}

```shell
helm repo add cilium https://helm.cilium.io
helm repo update
helm install tetragon cilium/tetragon -n kube-system
```

使用以下 `kubectl` 命令等待 Tetragon 部署就绪：
```shell
kubectl rollout status -n kube-system ds/tetragon -w
```

{{< note >}}
默认会过滤掉 `kube-system` 命名空间中的 Pod。
{{< /note >}}

{{< note >}}
如果 Tetragon 因 BTF 问题无法启动，请查阅[常见问题中的相关说明]({{< ref "/docs/installation/faq#tetragon-failed-to-start-complaining-about-a-missing-btf-file" >}})。
{{< /note >}}

## 配置 {#configuration}

可以通过 `helm upgrade` 修改 Tetragon 配置，如下例所示。

```shell
helm upgrade tetragon cilium/tetragon -n kube-system --set tetragon.grpc.address=unix:///var/run/tetragon/custom-tetragon.sock
```

也可以直接编辑 `tetragon-config` ConfigMap，然后重启 Tetragon DaemonSet：

```shell
kubectl edit cm tetragon-config -n kube-system
kubectl rollout restart ds/tetragon -n kube-system
```

<details><summary>Talos Linux（v1.12.0 及以上）的要求</summary>

在 Talos Linux 上安装 Tetragon 需要以下 Helm 配置：

```yaml
extraHostPathMounts:
  - name: sys-kernel-tracing
    mountPath: /sys/kernel/tracing
```
</details>

## 升级 {#upgrade}

指定新版 Helm Chart 以升级 Tetragon。

```shell
helm upgrade tetragon cilium/tetragon -n kube-system --version 0.9.0
```

## 卸载 {#uninstall}

使用以下命令卸载 Tetragon。

```shell
helm uninstall tetragon -n kube-system
```
