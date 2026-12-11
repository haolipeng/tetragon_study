---
title: "Kubernetes 身份感知策略"
weight: 4
description: "Tetragon 按 Kubernetes 命名空间、Pod 标签和容器字段在内核中筛选"
---

## 设计动机 {#motivation}

使用[追踪策略]({{< ref "/docs/concepts/tracing-policy" >}})配置 Tetragon。追踪策略通常定义 Tetragon 应在_什么_情况下响应，以及_如何_响应。“什么”可以是某些参数取特定值的系统调用。“如何”定义这些情况发生后 Tetragon 代理应执行的操作，最常见的是生成事件，也可以返回错误而不调用函数，或终止相关进程。

本节介绍如何使用以下机制，只对系统中的部分 Pod 应用追踪策略。
- 命名空间级策略
- Pod 标签筛选
- 容器字段筛选

Tetragon 通过 eBPF 在内核中实现这些机制，以支持可观测性和策略执行。对可观测性而言，只将相关事件从内核空间复制到用户空间可以减少开销。在内核中执行策略的干预动作，可以避免在用户空间处理时的竞态。例如，要阻止应用发出某个系统调用，可以在内核中筛选，让应用无法完成该调用。用户空间只能在调用已经发生后采取干预措施，无法做到这一点。

为确保命名空间级追踪策略正确应用，Tetragon 需要在容器开始运行前执行一些操作。Tetragon 通过 [OCI 运行时挂钩](https://github.com/opencontainers/runtime-spec/blob/main/config.md#posix-platform-hooks)支持此过程。如果未添加挂钩，Tetragon 会根据 Kubernetes API 服务器的信息尽力应用策略。

## 命名空间筛选 {#namespace-filtering}

命名空间筛选使用 `TracingPolicyNamespaced`。它与 `TracingPolicy` 内容相同，但定义在指定的命名空间，且仅应用于该命名空间内的 Pod。

## Pod 标签筛选 {#pod-label-filters}

使用追踪策略的 `PodSelector` 字段，根据标签选择策略适用的 Pod。

## 容器字段筛选 {#container-field-filters}

使用追踪策略的 `containerSelector` 字段，根据容器字段选择策略适用的容器。目前仅支持 `name` 和 `repo` 字段。`repo` 指容器镜像仓库。

## 宿主机工作负载筛选 {#host-workload-filters}

通过追踪策略的 `hostSelector` 字段可选择是否将策略应用于宿主机工作负载。目前只支持用 `{}` 匹配所有宿主机工作负载，或用 `null` 表示不匹配宿主机工作负载。

{{< note >}}
`TracingPolicyNamespaced` 只能应用于指定 Kubernetes 命名空间内的 Pod。只要 `hostSelector` 非空，就会报错。
{{< /note >}}

使用上述字段，可以选择策略适用的工作负载。

## 节点筛选 {#node-filtering}

上述选择器（`podSelector`、`containerSelector` 和 `hostSelector`）控制哪些工作负载应用策略。默认情况下，各节点的 Tetragon 代理仍会加载策略。使用 `nodeSelector` 字段可将加载范围限制在特定节点。

`nodeSelector` 是标准的 Kubernetes 标签选择器，用于匹配各 Tetragon 代理所在节点的标签。只有自身所在节点的标签匹配，代理才会加载策略。这适用于开销较高、事件量较大或仅适合部分节点的策略。例如，只在 GPU 节点、特定架构或操作系统的节点、金丝雀节点池上加载。

`nodeSelector` 支持任意 `matchLabels` 和 `matchExpressions`。`hostSelector` 不支持这两类条件。`nodeSelector` 为空（`{}`）或省略时，沿用默认行为，在所有节点上加载策略。`TracingPolicy` 和 `TracingPolicyNamespaced` 都支持 `nodeSelector`。

下例只在标签为 `nodepool: gpu` 且架构为 `amd64` 的节点上加载策略。

```yaml
spec:
  nodeSelector:
    matchLabels:
      nodepool: gpu
    matchExpressions:
    - key: kubernetes.io/arch
      operator: In
      values:
      - amd64
  kprobes:
```

在运行时修改节点标签后，各代理会重新评估各自的策略，并按结果加载或卸载策略。

如果节点因为不匹配 `nodeSelector` 而未加载策略，`tetra tracingpolicy list` 会将该策略报告为 `skipped`。这样可以区分主动跳过的策略和不存在的策略。

{{< note >}}
Tetragon 代理基于运行所在的 Kubernetes 节点对 `nodeSelector` 求值，因此这个字段仅适用于通过 Kubernetes API 管理的策略（`TracingPolicy` 或 `TracingPolicyNamespaced`）。从文件或通过 gRPC API 直接加载的策略不受 `nodeSelector` 控制。
{{< /note >}}

{{< note >}}
如果代理无法对选择器求值，例如节点对象暂时不可用，会在该节点上加载策略。这样即使 `nodeSelector` 遇到暂时性错误，策略也不会被静默跳过。
{{< /note >}}

{{< warning >}}
`nodeSelector` 读取节点标签，因此有节点标签编辑权限的用户可以更改代理加载哪些策略，包含干预动作的策略也可能因此卸载。使用节点筛选来决定在哪些节点加载含干预动作（例如 `Sigkill`）的策略时，应限制对选择器所用节点标签的修改权限，优先使用节点置备阶段设置且不受信任的工作负载无法写入的标签。
{{< /warning >}}

## 筛选语义 {#filtering-semantics}

下表汇总 `hostSelector`、`podSelector` 和 `containerSelector` 不同组合的行为。

| `hostSelector` | `podSelector` | `containerSelector` | 结果 |
| ---------------- | ---------------- | ------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `null`（默认） | `null`（默认） | `null`（默认） | 选择所有宿主机、Pod 和容器工作负载。 |
| `null`（默认） | `null`（默认） | `{...}` | 在所有 Pod 中选择匹配 `containerSelector` 的容器。不会选择宿主机工作负载。 |
| `null`（默认） | `{...}` | `null`（默认） | 选择匹配 `podSelector` 的 Pod 中的所有容器。不会选择宿主机工作负载。 |
| `null`（默认） | `{...}` | `{...}` | 在匹配 `podSelector` 的 Pod 中选择匹配 `containerSelector` 的容器。不会选择宿主机工作负载。 |
| `{}` | `null`（默认） | `null`（默认） | 选择所有宿主机工作负载。 |
| `{}` | `null`（默认） | `{...}` | 选择所有宿主机工作负载，以及所有 Pod 中匹配 `containerSelector` 的容器。 |
| `{}` | `{...}` | `null`（默认） | 选择所有宿主机工作负载，以及匹配 `podSelector` 的 Pod 中的所有容器。 |
| `{}` | `{...}` | `{...}` | 选择所有宿主机工作负载，以及匹配 `podSelector` 的 Pod 中匹配 `containerSelector` 的容器。 |

{{< note >}}
如果省略 `hostSelector`、`podSelector` 和 `containerSelector`，让它们都保留默认值 `null`，则禁用工作负载筛选，并选择所有宿主机与 Pod 或容器中的工作负载。
{{< /note >}}


## 示例 {#examples}

默认情况下，策略匹配所有工作负载，如下例所示。

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "workload-filtering"
spec:
  kprobes:
```

此时，`hostSelector`、`podSelector` 和 `containerSelector` 均取默认值 `null`。

下例只匹配宿主机工作负载。

```yaml
spec:
  hostSelector: {}
  kprobes:
```

下例只匹配 Pod 工作负载。

```yaml
spec:
  podSelector: {}
  kprobes:
```

`containerSelector` 是 `podSelector` 的第二级筛选条件。Tetragon 先对 `podSelector` 求值，Pod 匹配后再应用 `containerSelector`。下例匹配 `kube-system` 命名空间中的所有 Pod 及所有宿主机工作负载。

```yaml
spec:
  hostSelector: {}
  podSelector:
    matchExpressions:
    - key: "k8s:io.kubernetes.pod.namespace"
      operator: In
      values:
      - "kube-system"
```

## 演示 {#demo}

### 环境设置 {#setup}

本演示使用 containerd，并配置对应的运行时挂钩。

先启动集群、构建并加载镜像，然后安装 Tetragon 和 OCI 挂钩。

{{< tabpane lang=shell >}}
{{< tab "minikube" >}}

minikube start --container-runtime=containerd
./contrib/tetragon-rthooks/scripts/minikube-install-hook.sh
make image image-operator
minikube image load --daemon=true cilium/tetragon:latest cilium/tetragon-operator:latest
minikube ssh -- sudo mount bpffs -t bpf /sys/fs/bpf
helm install --namespace kube-system \
	--set tetragonOperator.image.override=cilium/tetragon-operator:latest \
	--set tetragon.image.override=cilium/tetragon:latest  \
	--set tetragon.grpc.address="unix:///var/run/tetragon/tetragon.sock" \
	tetragon ./install/kubernetes/tetragon

{{< /tab >}}
{{< tab "kind" >}}

kind create cluster
./contrib/tetragon-rthooks/scripts/kind-hook-setup.sh
make image image-operator
kind load docker-image cilium/tetragon:latest cilium/tetragon-operator:latest
helm install --namespace kube-system \
	--set tetragonOperator.image.override=cilium/tetragon-operator:latest \
	--set tetragon.image.override=cilium/tetragon:latest  \
	--set tetragon.grpc.address="unix:///var/run/tetragon/tetragon.sock" \
	tetragon ./install/kubernetes/tetragon

{{< /tab >}}
{{< /tabpane >}}

Tetragon Pod 启动后，可以获取其名称，并将其保存在变量中供后续使用。
```shell
tetragon_pod=$(kubectl -n kube-system get pods -l app.kubernetes.io/name=tetragon -o custom-columns=NAME:.metadata.name --no-headers)
```

Tetragon Operator Pod 启动后，也可获取名称并保存到变量中。
```shell
tetragon_operator=$(kubectl -n kube-system get pods -l app.kubernetes.io/name=tetragon-operator -o custom-columns=NAME:.metadata.name --no-headers)
```

接下来检查 Tetragon Operator 日志和 Tetragon 代理日志，确认运行正常。

首先检查 Operator 是否已安装 TracingPolicyNamespaced CRD。


```shell
kubectl -n kube-system logs -c tetragon-operator $tetragon_operator
```

预期输出如下。
```
level=info msg="Tetragon Operator: " subsys=tetragon-operator
level=info msg="CRD (CustomResourceDefinition) is installed and up-to-date" name=TracingPolicy/v1alpha1 subsys=k8s
level=info msg="Creating CRD (CustomResourceDefinition)..." name=TracingPolicyNamespaced/v1alpha1 subsys=k8s
level=info msg="CRD (CustomResourceDefinition) is installed and up-to-date" name=TracingPolicyNamespaced/v1alpha1 subsys=k8s
level=info msg="Initialization complete" subsys=tetragon-operator
```

接着确认 policyfilter 已启用。它是实现此功能的底层机制。

```shell
kubectl -n kube-system logs -c tetragon $tetragon_pod
```

输出应包含以下内容。
```
level=info msg="Enabling policy filtering"
```

### 命名空间级策略 {#namespaced-policies}

演示会调用 lseek，并提供无效参数。这里第一个参数是无效的文件描述符 -1。通常，此操作会返回“无效的文件描述符”错误。

先在默认命名空间启动一个 Pod。

```shell
kubectl -n default run test --image=python -it --rm --restart=Never  -- python
```

上述命令会进入以下 Python 交互式解释器。
```
If you don't see a command prompt, try pressing enter.
>>>
```

目前还没有安装策略，尝试 lseek 操作只会返回错误。可以用 Python 交互式解释器执行 lseek，并查看返回的错误。
```
>>> import os
>>> os.lseek(-1,0,0)
Traceback (most recent call last):
  File "<stdin>", line 1, in <module>
OSError: [Errno 9] Bad file descriptor
>>>
```

在另一个终端中，把策略安装到默认命名空间。
```shell
cat << EOF | kubectl apply -n default -f -
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: "lseek-namespaced"
spec:
  kprobes:
  - call: "sys_lseek"
    syscall: true
    args:
    - index: 0
      type: "int"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "-1"
      matchActions:
      - action: Sigkill
EOF
```

上述追踪策略会终止以 `-1` 作为文件描述符调用 lseek 的进程。这里演示使用 `SigKill` 操作，便于观察其效果。

回到之前的终端再次尝试 lseek 操作，进程会被终止。
```
>>> os.lseek(-1, 0, 0)
pod "test" deleted
pod default/test terminated (Error)
```

新启动的容器中也会出现这一结果。

```shell
kubectl -n default run test --image=python -it --rm --restart=Never  -- python
```

```
If you don't see a command prompt, try pressing enter.
>>> import os
>>> os.lseek(-1, 0, 0)
pod "test" deleted
pod default/test terminated (Error)
```

在其他命名空间执行同样的操作。
```shell
kubectl create namespace test
kubectl -n test run test --image=python -it --rm --restart=Never  -- python
```

这时进程会返回错误，但不会终止。

```
If you don't see a command prompt, try pressing enter.
>>> import os
>>> os.lseek(-1, 0, 0)
Traceback (most recent call last):
  File "<stdin>", line 1, in <module>
OSError: [Errno 9] Bad file descriptor
```

### Pod 标签筛选 {#pod-label-filters-1}

安装一条使用 Pod 标签筛选的追踪策略。

```shell
cat << EOF | kubectl apply -f -
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "lseek-podfilter"
spec:
  podSelector:
    matchLabels:
      app: "lseek-test"
  kprobes:
  - call: "sys_lseek"
    syscall: true
    args:
    - index: 0
      type: "int"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "-1"
      matchActions:
      - action: Sigkill
EOF
```

没有这个标签的 Pod 不受影响。

```shell
kubectl run test  --image=python -it --rm --restart=Never  -- python
```

```
If you don't see a command prompt, try pressing enter.
>>> import os
>>> os.lseek(-1, 0, 0)
Traceback (most recent call last):
  File "<stdin>", line 1, in <module>
  OSError: [Errno 9] Bad file descriptor
  >>>
```

带有这个标签的 Pod 会受到策略影响。
```shell
kubectl run test --labels "app=lseek-test" --image=python -it --rm --restart=Never  -- python
```

```
If you don't see a command prompt, try pressing enter.
>>> import os
>>> os.lseek(-1, 0, 0)
pod "test" deleted
pod default/test terminated (Error)
```

### 容器字段筛选 {#container-field-filters-1}

安装一条使用容器字段筛选的追踪策略。

```shell
cat << EOF | kubectl apply -f -
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "lseek-containerfilter"
spec:
  containerSelector:
    matchExpressions:
      - key: name
        operator: In
        values:
        - main
  kprobes:
  - call: "sys_lseek"
    syscall: true
    args:
    - index: 0
      type: "int"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "-1"
      matchActions:
      - action: Sigkill
EOF
```

创建一个包含两个容器的 Pod。

```shell
cat << EOF | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata:
  name: lseek-pod
spec:
  containers:
  - name: main
    image: python
    command: ['sh', '-c', 'sleep infinity']
  - name: sidecar
    image: python
    command: ['sh', '-c', 'sleep infinity']
EOF
```

名称不是 `main` 的容器不受影响。

```shell
kubectl exec -it lseek-pod -c sidecar -- python3
```

```
>>> import os
>>> os.lseek(-1, 0, 0)
Traceback (most recent call last):
  File "<stdin>", line 1, in <module>
  OSError: [Errno 9] Bad file descriptor
>>>
```

名称匹配 `main` 的容器会受到策略影响。
```shell
kubectl exec -it lseek-pod -c main -- python3
```

```
>>> import os
>>> os.lseek(-1, 0, 0)
command terminated with exit code 137
```
