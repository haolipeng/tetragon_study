---
title: "事件"
weight: 1
description: "Tetragon 事件文档"
---

Tetragon 通过 gRPC 端点或 JSON 日志对外提供事件。本节命令沿用入门指南的环境。除所选命名空间外，这些命令具有通用性，可在多数环境中使用。

### JSON

第一种方式是查看容器标准输出日志中的原始 JSON。

```shell
kubectl logs -n kube-system -l app.kubernetes.io/name=tetragon -c export-stdout -f
```

原始 JSON 事件提供 Kubernetes API 和身份元数据，也提供操作系统层面的进程信息，包括执行的二进制文件、父进程和执行时间。基础的 Tetragon 安装会生成 JSON 编码的 `process_exec` 和 `process_exit` 事件。示例如下。

<details><summary>进程执行事件</summary>
<p>

```json
{
  "process_exec": {
    "process": {
      "exec_id": "Z2tlLWpvaG4tNjMyLWRlZmF1bHQtcG9vbC03MDQxY2FjMC05czk1OjEzNTQ4Njc0MzIxMzczOjUyNjk5",
      "pid": 52699,
      "uid": 0,
      "cwd": "/",
      "binary": "/usr/bin/curl",
      "arguments": "https://ebpf.io/applications/#tetragon",
      "flags": "execve rootcwd",
      "start_time": "2023-10-06T22:03:57.700327580Z",
      "auid": 4294967295,
      "pod": {
        "namespace": "default",
        "name": "xwing",
        "container": {
          "id": "containerd://551e161c47d8ff0eb665438a7bcd5b4e3ef5a297282b40a92b7c77d6bd168eb3",
          "name": "spaceship",
          "image": {
            "id": "docker.io/tgraf/netperf@sha256:8e86f744bfea165fd4ce68caa05abc96500f40130b857773186401926af7e9e6",
            "name": "docker.io/tgraf/netperf:latest"
          },
          "start_time": "2023-10-06T21:52:41Z",
          "pid": 49
        },
        "pod_labels": {
          "app.kubernetes.io/name": "xwing",
          "class": "xwing",
          "org": "alliance"
        },
        "workload": "xwing"
      },
      "docker": "551e161c47d8ff0eb665438a7bcd5b4",
      "parent_exec_id": "Z2tlLWpvaG4tNjMyLWRlZmF1bHQtcG9vbC03MDQxY2FjMC05czk1OjEzNTQ4NjcwODgzMjk5OjUyNjk5",
      "tid": 52699
    },
    "parent": {
      "exec_id": "Z2tlLWpvaG4tNjMyLWRlZmF1bHQtcG9vbC03MDQxY2FjMC05czk1OjEzNTQ4NjcwODgzMjk5OjUyNjk5",
      "pid": 52699,
      "uid": 0,
      "cwd": "/",
      "binary": "/bin/bash",
      "arguments": "-c \"curl https://ebpf.io/applications/#tetragon\"",
      "flags": "execve rootcwd clone",
      "start_time": "2023-10-06T22:03:57.696889812Z",
      "auid": 4294967295,
      "pod": {
        "namespace": "default",
        "name": "xwing",
        "container": {
          "id": "containerd://551e161c47d8ff0eb665438a7bcd5b4e3ef5a297282b40a92b7c77d6bd168eb3",
          "name": "spaceship",
          "image": {
            "id": "docker.io/tgraf/netperf@sha256:8e86f744bfea165fd4ce68caa05abc96500f40130b857773186401926af7e9e6",
            "name": "docker.io/tgraf/netperf:latest"
          },
          "start_time": "2023-10-06T21:52:41Z",
          "pid": 49
        },
        "pod_labels": {
          "app.kubernetes.io/name": "xwing",
          "class": "xwing",
          "org": "alliance"
        },
        "workload": "xwing"
      },
      "docker": "551e161c47d8ff0eb665438a7bcd5b4",
      "parent_exec_id": "Z2tlLWpvaG4tNjMyLWRlZmF1bHQtcG9vbC03MDQxY2FjMC05czk1OjEzNTQ4NjQ1MjQ1ODM5OjUyNjg5",
      "tid": 52699
    }
  },
  "node_name": "gke-john-632-default-pool-7041cac0-9s95",
  "time": "2023-10-06T22:03:57.700326678Z"
}

```
</p>
</details>

这里说明几个关键字段。完整的事件规范见参考文档。Tetragon 的所有事件都包含 `process_exec` 块，用来标识生成事件的进程。对于执行事件，这也是主要的事件数据。对于[追踪策略]({{< ref "/docs/concepts/tracing-policy" >}})事件，生成事件的挂钩会附加更多数据。`process_exec` 事件在 `process_exec.exec_id` 中提供集群范围内唯一的进程 ID，在 `process_exec.process.pod` 中提供 Kubernetes 集群的相关元数据。`process_exec.process.binary` 和 `process_exec.process.args` 分别记录执行的二进制文件及其参数。所有事件类型都包含 `node_name` 和 `time`，分别表示事件发生的节点和时间。

默认部署将 JSON 日志写入 `/var/log/tetragon/tetragon.log`，可用 Fluentd、Logstash 等常用日志采集工具导出。默认会轮转并压缩该文件。有关如何自定义位置的详细信息，见 [Helm Options]。

#### 导出筛选 {#export-filtering}

导出筛选器将 JSON 事件输出限制为需要的事件。配置由按行分隔的 JSON 对象组成，每个对象包含一个或多个筛选表达式。不同行的对象之间采用逻辑或，同一对象内的并列表达式之间采用逻辑与。以下为一份示例配置。

```json
{"event_set": ["PROCESS_EXEC", "PROCESS_EXIT"], "namespace": ["foo"]}
{"event_set": ["PROCESS_KPROBE"]}
```

上述配置会在满足下列任一条件时匹配。

- 事件类型是 `PROCESS_EXEC` 或 `PROCESS_EXIT`，且 Pod 命名空间为 `"foo"`。
- 事件类型是 `PROCESS_KPROBE`。

Tetragon 支持两组导出筛选器，即允许列表和拒绝列表。两者都未配置时会导出所有事件。只配置允许列表时，默认拒绝导出，只导出列表中的事件。如果同一事件同时匹配两组筛选器，则以拒绝列表为准。

可以通过提供的 Helm 选项、命令行标志或环境变量配置导出筛选器。

{{< caution >}}
上述 `denylist` 和 `allowlist` 筛选器仅应用于导出成 JSON 文件的事件，例如通过已配置的 `file` 输出端导出的事件。它们不影响 gRPC API 的事件流，`tetra` CLI 等工具通过此 API 接收事件。因此，即使某些事件在导出 JSON 时会被 `denylist` 或 `allowlist` 筛除，在 `tetra` CLI 中仍能看到它们。
{{< /caution >}}

##### 进程事件筛选条件 {#list-of-process-event-filters}

各筛选属性的类型可查阅 [events.proto](https://github.com/cilium/tetragon/blob/main/api/v1/tetragon/events.proto#L38)。

| 筛选字段 | 说明 |
| ------ | ----------- |
| `event_set` | 按事件类型筛选进程事件。支持 `PROCESS_EXEC`、`PROCESS_EXIT`、`PROCESS_KPROBE`、`PROCESS_UPROBE`、`PROCESS_TRACEPOINT` 和 `PROCESS_LOADER`。 |
| `binary_regex` | 使用一组匹配进程二进制文件名称的正则表达式筛选进程事件，例如 `"^/home/kubernetes/bin/kubelet$"`。[完整语法](https://github.com/google/re2/wiki/Syntax)。 |
| `health_check` | 根据二进制文件名称是否匹配对应 Pod 的 Kubernetes 存活探针或就绪探针命令，筛选进程事件。 |
| `namespace` | 按 Kubernetes Pod 命名空间筛选。空字符串（`""`）匹配不属于任何 Pod 命名空间的进程。 |
| `namespace_regex` | 使用一组正则表达式按 Kubernetes Pod 命名空间筛选。[完整语法](https://github.com/google/re2/wiki/Syntax)。 |
| `pid` | 按进程 PID 筛选。 |
| `pid_set` | 与 `pid` 类似，也包含所列 PID 的后代进程。 |
| `pod_regex` | 使用一组正则表达式按 Pod 名称筛选。[完整语法](https://github.com/google/re2/wiki/Syntax)。 |
| `arguments_regex` | 使用一组正则表达式按进程参数筛选。[完整语法](https://github.com/google/re2/wiki/Syntax)。 |
| `labels` | 使用 [Kubernetes 标签选择器语法](https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/#label-selectors)按 Pod 标签筛选事件。此条件不会匹配缺少 Pod 字段的事件，例如宿主机进程事件。 |
| `policy_names` | 按追踪策略名称筛选事件。 |
| `capabilities` | 按 Linux 进程能力筛选事件。 |
| `cel_expression` | 使用 CEL 表达式筛选。CEL 筛选支持 Kubernetes 项目的 IP 和 CIDR 表示法扩展。详见 https://pkg.go.dev/k8s.io/apiserver/pkg/cel/library#IP 和 https://pkg.go.dev/k8s.io/apiserver/pkg/cel/library#CIDR 。 |
| `parent_binary_regex` | 使用一组匹配父进程二进制文件名称的正则表达式筛选进程事件，例如 `"^/home/kubernetes/bin/kubelet$"`。[完整语法](https://github.com/google/re2/wiki/Syntax)。 |
| `parent_arguments_regex` | 使用一组正则表达式按父进程参数筛选。[完整语法](https://github.com/google/re2/wiki/Syntax)。 |
| `container_id` | 用 RE2 正则表达式按 process.docker 字段中的容器 ID 筛选。语法见 https://github.com/google/re2/wiki/Syntax 。 |
| `in_init_tree` | 按容器化进程是否为容器初始化进程的后代筛选。例如，可以用来监控由 docker exec、kubectl exec 或类似机制在容器中启动的进程。 |
| `ancestor_binary_regex` | 使用一组匹配祖先进程二进制文件名称的正则表达式筛选进程事件，例如 `"^/home/kubernetes/bin/kubelet$"`。[完整语法](https://github.com/google/re2/wiki/Syntax)。 |

#### 字段筛选 {#field-filtering}

在某些情况下，Tetragon 默认导出的字段太多。可以用字段筛选器限制指定事件类型所导出的字段集合。其配置方式与导出筛选器类似，由按行分隔的 JSON 对象列表组成。

字段筛选器在 `"fields"` 键下使用 [protobuf 字段掩码语法](https://protobuf.dev/reference/protobuf/google.protobuf/#field-mask)选择字段。用点号（`.`）分隔字段名称可以指定字段路径，用逗号（`,`）分隔多条路径可在同一个筛选器中指定它们。例如，`"fields":"process.binary,parent.binary,pod.name"` 只会选择 `process.binary`、`parent.binary` 和 `pod.name`。

字段筛选器默认适用于所有进程事件，可通过 `"event_set"` 键调整。在筛选器定义中指定 `"event_set":["PROCESS_KPROBE","PROCESS_TRACEPOINT"]`，可将其应用于 `PROCESS_KPROBE` 和 `PROCESS_TRACEPOINT` 事件。

每个字段筛选器都有 `"action"`，用来决定如何处理所选字段。支持 `"INCLUDE"` 和 `"EXCLUDE"`。`"INCLUDE"` 让字段出现在事件中，`"EXCLUDE"` 则隐藏字段。如果某个事件类型没有任何字段筛选器，默认导出其全部字段。为指定事件类型定义一个或多个 `"INCLUDE"` 筛选器后，默认会排除其他事件类型。

例如，假设要在 `PROCESS_EXEC` 以外所有类型的事件中仅包含 `exec_id` 和 `parent_exec_id`。

```json
{"fields":"process.exec_id,process.parent_exec_id", "event_set": ["PROCESS_EXEC"], "invert_event_set": true, "action": "INCLUDE"}
```

#### 敏感信息脱敏 {#redacting-sensitive-information}

Tetragon 追踪整个系统，因此导出的事件有时会包含敏感信息，例如通过命令行参数传给进程的密钥。为防止敏感信息经由 Tetragon JSON 导出泄露，可用脱敏筛选器指定字符串模式，在导出的进程参数和环境变量中隐去匹配的内容。筛选器采用 JSON 格式，通过 `--redaction-filters` 命令行标志或 `redactionFilters` Helm 值传给 Tetragon 代理。

脱敏筛选器在 `redact` 字段中定义 RE2 正则表达式。正则表达式中捕获组匹配到的内容会被替换成 `"*****"`。

{{< note >}}
此功能使用 RE2 正则表达式库。按 RE2 规则编写表达式，以免收到意外的结果。详见 [RE2 语法](https://github.com/google/re2/wiki/Syntax)。
{{< /note >}}

{{< warning >}}
在 JSON 中编写正则表达式时，应转义反斜杠。例如，`\Wpasswd\W?` 写为 `{"redact": "\\Wpasswd\\W?"}`。
{{< /warning >}}

如需细化控制，可以用 `binary_regex` 指定对哪些二进制程序的参数或环境变量进行脱敏。

下面的示例会脱敏通过 `"--password"` 参数传给进程的所有密码。

```json
{"redact": ["--password(?:\\s+|=)(\\S*)"]}
```

事件中的 `"--password=foo"` 会替换为 `"--password=*****"`。

假设某个名为 foo 的二进制程序还通过缩写参数 -p 接收密码。可以用下列方式进行脱敏。

```json
{"binary_regex": ["(?:^|/)foo$"], "redact": ["-p(?:\\s+|=)(\\S*)"]}
```

同时配置上述两条脱敏筛选器后，这两种写法传入的密码参数都会被脱敏。

也可以用下列方式脱敏 `SSHPASS` 环境变量。

```json
{"redact": ["(?:SSHPASS=)+(\\S+)"]}
```

事件中的 `"SSHPASS=password"` 会替换为 `"SSHPASS=*****"`。

可以用 `redact_str` 字段指定自定义替代字符串，覆盖默认值 `"*****"`，便于在告警中区分不同的脱敏规则。

```json
{"redact": ["--password(?:\\\\s+|=)(\\\\S*)"], "redact_str": "<redacted:password>"}
```

事件中的 `"--password=foo"` 会替换为 `"--password=<redacted:password>"`。

```json
{"redact": ["(?i)--private[-_]?key(?:\\\\s+|=)(\\\\S+)"], "redact_str": "<redacted:private-key>"}
{"redact": ["(?i)[a-z][a-z0-9+.-]*://[^\\\\s:/@]*:([^\\\\s@/]+)@"], "redact_str": "<redacted:url-credential>"}
```

还可使用 `--filter-environment-variables VAR1[,VAR2..]` 选项，仅存储指定的环境变量。

### `tetra` 命令行工具 {#tetra-cli}

第二种方法是使用 [`tetra`](https://github.com/cilium/tetragon/tree/main/cmd/tetra) 命令行工具，可以筛选并格式化输出。它支持按进程、Pod 和其他字段筛选。安装步骤见 [Tetra 安装指南]({{< ref "/docs/installation/tetra-cli" >}})。

运行下列命令开始输出事件。
```shell
kubectl logs -n kube-system -l app.kubernetes.io/name=tetragon -c export-stdout -f | tetra getevents -o compact
```

`tetragon` 容器内也提供 `tetra` 命令行工具。

```shell
kubectl exec -it -n kube-system ds/tetragon -c tetragon -- tetra getevents -o compact
```

快速入门中使用了该工具来格式化事件输出。还可以按指定的二进制文件、Pod 或两者同时筛选。

```shell
kubectl logs -n kube-system -l app.kubernetes.io/name=tetragon -c export-stdout -f | tetra getevents -o compact --processes curl --pod xwing
```

这样只会报告相关事件。

```
🚀 process default/xwing /usr/bin/curl https://ebpf.io/applications/#tetragon
💥 exit    default/xwing /usr/bin/curl https://ebpf.io/applications/#tetragon 60
```

### gRPC

Tetragon 也可以公开供监听客户端连接的 gRPC 端点。默认 Helm 安装在 `unix:///var/run/tetragon/tetragon.sock` 提供 gRPC 服务。可以用 `--server-address` 选项修改地址，也可在 Helm 中设置 `tetragon.grpc.address`。如需完全禁用 gRPC，可用 `tetragon.grpc.enabled`。

```shell
helm install tetragon cilium/tetragon -n kube-system --set tetragon.grpc.enabled=true --set tetragon.grpc.address=unix:///var/run/tetragon/tetragon.sock
```

直接调用 Tetra CLI 且不从管道传入 JSON 输出时，它便通过 gRPC 端点接收事件。

```shell
 kubectl exec -ti -n kube-system ds/tetragon -c tetragon -- tetra getevents -o compact
```
