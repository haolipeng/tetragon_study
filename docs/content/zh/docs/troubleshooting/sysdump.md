---
title: "系统转储"
weight: 1
description: "了解如何收集系统转储。"
---

报告问题前，请先从集群中收集所需信息。

Tetragon 的 bugtool 会收集可能有助于调试的环境信息。此工具用于调试运行 Tetragon 代理的单个节点，也可以在集群中自动运行。在 Kubernetes 中，必须从 Tetragon Pod 的容器内执行命令。

bugtool 收集的关键信息如下。
- Tetragon 配置
- 网络配置
- 内核配置
- eBPF 映射
- 进程追踪数据（启用追踪时）

## 自动收集 Kubernetes 集群转储 {#automatic-kubernetes-cluster-sysdump}

可以使用 Cilium CLI 收集 Kubernetes 集群信息。

```shell
cilium sysdump
```

详情见 [Cilium 文档](https://docs.cilium.io/en/stable/operations/troubleshooting/#automatic-log-state-collection)。Cilium CLI 的 `sysdump` 命令会自动在所有运行 Tetragon 的节点上执行 `tetra bugtool`。

## 手动收集单节点转储 {#manual-single-node-sysdump}

也可以使用 `tetra bugtool` 手动收集单个节点的故障信息。

### Kubernetes 安装 {#kubernetes-installation}

1. 找到 Tetragon Pod。默认安装时，`<tetragon-namespace>` 通常为 `kube-system`。

   ```bash
   kubectl get pods -n <tetragon-namespace> -l app.kubernetes.io/name=tetragon
   ```

2. 在 Pod 中执行 tetra bugtool。

   ```bash
   kubectl exec -n <tetragon-namespace> <tetragon-pod-name> -c tetragon -- tetra bugtool
   ```

3. 从 Pod 的文件系统取回生成的归档文件。

   ```bash
   kubectl cp -c tetragon <tetragon-namespace>/<tetragon-pod-name>:tetragon-bugtool.tar.gz tetragon-bugtool.tar.gz
   ```

### 容器安装 {#container-installation}

1. 进入 Tetragon 容器。

   ```bash
   docker exec -it <tetragon-container-id> tetra bugtool
   ```

2. 使用 docker cp 取回归档文件。

   ```bash
   docker cp <tetragon-container-id>:/tetragon-bugtool.tar.gz tetragon-bugtool.tar.gz
   ```

### systemd 主机安装 {#systemd-host-installation}

1. 以提升的权限执行 tetra bugtool。

   ```bash
   sudo tetra bugtool
   ```
