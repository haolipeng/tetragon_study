---
title: "运行时挂钩"
weight: 3
description: "Tetragon 运行时挂钩"
---

应用 [Kubernetes 身份感知策略]({{< ref "/docs/concepts/tracing-policy/k8s-filtering/" >}})需要知道 Kubernetes（K8s）Pod 的命名空间、标签等信息。Tetragon 代理根据这些信息更新状态，以便在内核中通过 BPF 应用 Kubernetes 身份筛选。

Tetragon 代理可以通过 Kubernetes API 服务器获取这些信息，但采用此方式，策略可能在容器启动后一段时间才生效。对于限制工作负载行为的安全策略，这种延迟尤其值得关注。

运行时挂钩通过接入容器运行时系统解决这个问题，确保 Tetragon 代理在容器启动前就建立筛选所需的状态。


OCI 挂钩通过 `tetragon-oci-hook` 二进制程序实现。该程序负责通过 gRPC 套接字联系代理。连接 Tetragon 代理失败时，可配置 `tetragon-oci-hook` 返回失败或继续。这可以让 Tetragon 自身以及其他关键容器正常启动。

```
┌────────────────────┐         ┌────────────────────┐        ┌──────────────────┐
│  tetragon-oci-hook │         │   tetragon.sock    │        │  tetragon agent  │
│    (binary)        │─────────┤ (gRPC UNIX socket) │──────► │                  │
│                    │         │                    │        │                  │
└────────────────────┘         └────────────────────┘        └──────────────────┘
```


不同的容器运行时有各自的配置方式，均可让 `tetragon-oci-hook` 在容器启动前执行。

## CRI-O

CRI-O 实现了 OCI 挂钩的配置目录，详见 https://github.com/containers/common/blob/main/pkg/hooks/docs/oci-hooks.5.md 。启用挂钩需要将相应的配置文件添加到该目录。

## Containerd（使用 NRI） {#containerd-with-nri}

较新的 containerd 版本支持 [NRI](https://github.com/containerd/nri)。从 [1.7](https://github.com/containerd/containerd/releases/tag/v1.7.0) 起支持 NRI，从 [2.0](https://github.com/containerd/containerd/blob/main/docs/NRI.md#disabling-nri-support-in-containerd) 起默认启用。与 NRI 一同使用 `tetragon-oci-hook` 时，可用 `tetragon-nri-hook` 插件将其添加到容器规范。

## Containerd（不使用 NRI） {#containerd-without-nri}

可以将 containerd 配置为使用包含 `tetragon-oci-hook` 的自定义容器规范。

## 配置 {#configuration}

参阅[配置运行时挂钩]({{< ref "/docs/installation/runtime-hooks.md" >}})。
