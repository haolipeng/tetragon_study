---
title: "示例"
weight: 1
description: "通过示例了解追踪策略的基础知识"
---


下面用一个示例介绍 `TracingPolicy`，并逐段解释其内容。

{{< warning >}}
此策略仅供演示，不适合用来限制文件访问。它无法覆盖通过硬链接等其他路径访问同一文件的情况。
{{< /warning >}}

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "fd-install"
spec:
  kprobes:
  - call: "fd_install"
    syscall: false
    args:
    - index: 0
      type: "int"
    - index: 1
      type: "file"
    selectors:
    - matchArgs:
      - index: 1
        operator: "Equal"
        values:
        - "/tmp/tetragon"
      matchActions:
      - action: Sigkill
```

此策略检查文件描述符的创建过程，并向任何为 `/tmp/tetragon` 文件创建文件描述符的进程发送 `SIGKILL` 信号。下面详细介绍该策略。

## 必填字段 {#required-fields}

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "fd-install"
```

开头部分遵循所有 Cilium 策略以及 [Kubernetes 对象](https://kubernetes.io/docs/concepts/overview/working-with-objects/kubernetes-objects/)通用的结构。它先声明所用的 Kubernetes API，然后指定该 API 下的对象类型和对象名称。名称可自行指定，但需符合 [Kubernetes 命名约定](https://kubernetes.io/docs/concepts/overview/working-with-objects/names/)。

## 挂钩点 {#hook-point}

```yaml
spec:
  kprobes:
  - call: "fd_install"
    syscall: false
    args:
    - index: 0
      type: "int"
    - index: 1
      type: "file"
```

规范的开头指定要使用的挂钩点。这里用 kprobe 挂接内核函数 `fd_install`。每当创建新的文件描述符时，内核都会调用它。配置中将其声明为普通内核函数。接着指定函数参数，供 Tetragon 的 BPF 代码提取，必要时也可用于筛选。

可用挂钩点及参数详见[挂钩点]({{< ref "/docs/concepts/tracing-policy/hooks" >}})。

## 选择器 {#selectors}

```yaml
    selectors:
    - matchArgs:
      - index: 1
        operator: "Equal"
        values:
        - "/tmp/tetragon"
      matchActions:
      - action: Sigkill
```

选择器可以按事件的不同属性筛选出所需的事件，并在需要时执行操作。

本示例按索引 1 处传给函数的 `file` 结构体参数筛选。Tetragon 可以对 Linux 内核的 `file` 结构应用 `Equal` 操作符，以匹配文件路径。

接着添加 `Sigkill` 操作。每次选择器匹配时，都会向触发事件的进程发送 SIGKILL 信号。

更多筛选方式见[选择器]({{< ref "/docs/concepts/tracing-policy/selectors" >}})。

## 消息 {#message}

`message` 字段可选，用于向生成的事件附加一条简短消息，说明发生了什么。

```yaml
spec:
  kprobes:
  - call: "fd_install"
    message: "Installing a file descriptor"
```

## 标签 {#tags}

标签是追踪策略的可选字段，用于为生成的事件分类。详见[标签文档]({{< ref "/docs/concepts/tracing-policy/tags" >}})。

## 策略效果 {#policy-effect}

首先，创建 `/tmp/tetragon` 文件并写入一些内容。
```shell
echo eBPF! > /tmp/tetragon
```

可以把策略保存为 `example.yaml`，在本地编译并启动 Tetragon。

```shell
sudo ./tetragon --bpf-lib bpf/objs --tracing-policy example.yaml
```

其他启动方式见 [Kubernetes 快速安装]({{< ref "/docs/getting-started/install-k8s" >}})和[使用 Docker 在本地快速安装]({{< ref "/docs/getting-started/install-docker" >}})。


{{< note >}}
按 <kbd>Ctrl</kbd>+<kbd>C</kbd> 停止 Tetragon，以禁用策略并移除 BPF 程序。
{{< /note >}}

Tetragon 启动后，可用命令行工具 `tetra` 监控事件。
```shell
./tetra getevents -o compact
```

使用 `cat` 读取 `/tmp/tetragon` 文件。
```shell
cat /tmp/tetragon
```

这会产生以下事件。
```
🚀 process  /usr/bin/cat /tmp/tetragon
📬 open     /usr/bin/cat /tmp/tetragon
💥 exit     /usr/bin/cat /tmp/tetragon SIGKILL
```

执行 `cat` 命令的 Shell 会输出以下内容。
```
Killed
```

## 延伸阅读 {#see-more}

Tetragon 仓库的 [examples/tracingpolicy](https://github.com/cilium/tetragon/tree/main/examples/tracingpolicy) 目录有更多追踪策略示例。还可继续阅读[挂钩点]({{< ref "/docs/concepts/tracing-policy/hooks" >}})和[选择器]({{< ref "/docs/concepts/tracing-policy/selectors" >}})。

