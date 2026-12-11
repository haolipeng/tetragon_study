---
title: "事件限流"
weight: 5
description: "监控和限制 cgroup 事件速率"
---

本页介绍如何按 cgroup 配置事件速率监控。


## 原理 {#concept}

Tetragon 按 cgroup 监控事件速率。一旦速率超过配置的阈值，就会对该 cgroup 限流，停止发布其事件。

Tetragon 会继续监控已限流的 cgroup。流量重新稳定在限值以下时，会解除限流并恢复接收该 cgroup 的事件。

限流操作会生成以下事件。

- cgroup 速率超过上限时发送 `THROTTLE` 开始事件。
- cgroup 速率重新降至上限以下且持续 5 秒时，发送 `THROTTLE` 停止事件。

{{< note >}}
每个 cgroup 的阈值按 *CPU* 分别监控。事件由多个 CPU 处理时，只对超出阈值的 CPU 进行限流。
{{< /note >}}

{{< note >}}
目前支持监控和限制以下基础传感器事件。
  - `PROCESS_EXEC`
  - `PROCESS_EXIT`
{{< /note >}}

## 设置 {#setup}

通过 `--cgroup-rate` 选项配置 cgroup 速率。

```
--cgroup-rate string
  Base sensor events cgroup rate <events,interval> disabled by default
  ('1000,1s' means rate 1000 events per second)
```

- `--cgroup-rate=10,1s`

   将 cgroup 阈值设为每秒 10 个事件。

- `--cgroup-rate=1000,1s`

   将 cgroup 阈值设为每秒 1000 个事件。

- `--cgroup-rate=100,1m`

    将 cgroup 阈值设为每分钟 100 个事件。

- `--cgroup-rate=10000,10m`

    将 cgroup 阈值设为每 10 分钟 10000 个事件。


## 事件 {#events}

限流事件包含以下字段。

- `THROTTLE_START`

  ```json
  {
    "process_throttle": {
      "type": "THROTTLE_START",
      "cgroup": "session-429.scope"
    },
    "node_name": "ubuntu-22",
    "time": "2024-07-26T13:07:43.178407128Z"
  }
  ```

- `THROTTLE_STOP`

  ```json
  {
    "process_throttle": {
      "type": "THROTTLE_STOP",
      "cgroup": "session-429.scope"
    },
    "node_name": "ubuntu-22",
    "time": "2024-07-26T13:07:55.501718877Z"
  }
  ```


## 示例 {#example}

本例展示启用 cgroup 速率监控后如何生成限流事件。

1. 启动 Tetragon，并将 cgroup 速率监控阈值设为每秒 10 个事件。

   ```shell
   tetragon --bpf-lib ./bpf/objs/ --cgroup-rate=10,1s
   ```

   Tetragon 日志会显示配置已生效。

   ```
   ...
   time="2024-07-26T13:33:19Z" level=info msg="Cgroup rate started (10/1s)"
   ...
   ```

1. 每秒产生超过 10 个事件。

   ```shell
   while :; do sleep 0.001s; done
   ```

1. 监控事件以查看限流情况。


   ```shell
   tetra getevents -o compact
   ```

   输出应类似于下例。

   ```
   🚀 process ubuntu-22 /usr/bin/sleep 0.001s
   💥 exit    ubuntu-22 /usr/bin/sleep 0.001s 0
   🚀 process ubuntu-22 /usr/bin/sleep 0.001s
   💥 exit    ubuntu-22 /usr/bin/sleep 0.001s 0
   🚀 process ubuntu-22 /usr/bin/sleep 0.001s
   💥 exit    ubuntu-22 /usr/bin/sleep 0.001s 0
   🚀 process ubuntu-22 /usr/bin/sleep 0.001s
   💥 exit    ubuntu-22 /usr/bin/sleep 0.001s 0
   🚀 process ubuntu-22 /usr/bin/sleep 0.001s
   💥 exit    ubuntu-22 /usr/bin/sleep 0.001s 0
   🚀 process ubuntu-22 /usr/bin/sleep 0.001s
   💥 exit    ubuntu-22 /usr/bin/sleep 0.001s 0
   🚀 process ubuntu-22 /usr/bin/sleep 0.001s
   🧬 throttle START session-429.scope
   🚀 process ubuntu-22 /usr/bin/sleep 0.001s
   💥 exit    ubuntu-22 /usr/bin/sleep 0.001s 0
   🚀 process ubuntu-22 /usr/bin/sleep 0.001s
   💥 exit    ubuntu-22 /usr/bin/sleep 0.001s 0
   🚀 process ubuntu-22 /usr/bin/sleep 0.001s
   💥 exit    ubuntu-22 /usr/bin/sleep 0.001s 0
   🚀 process ubuntu-22 /usr/bin/sleep 0.001s
   💥 exit    ubuntu-22 /usr/bin/sleep 0.001s 0
   🚀 process ubuntu-22 /usr/bin/sleep 0.001s
   🚀 process ubuntu-22 /usr/bin/sleep 0.001s
   💥 exit    ubuntu-22 /usr/bin/sleep 0.001s 0
   🚀 process ubuntu-22 /usr/bin/sleep 0.001s
   💥 exit    ubuntu-22 /usr/bin/sleep 0.001s 0
   🚀 process ubuntu-22 /usr/bin/sleep 0.001s
   💥 exit    ubuntu-22 /usr/bin/sleep 0.001s 0
   🚀 process ubuntu-22 /usr/bin/sleep 0.001s

   🧬 throttle STOP  session-429.scope
   ```

   在另一个终端停止 while 循环后，5 秒后会收到上面的 `throttle STOP` 事件。


## 限制 {#limitations}

- cgroup 速率按 CPU 分别监控。
- 目前仅监控和限制来自基础传感器的以下事件。
  - `PROCESS_EXEC`
  - `PROCESS_EXIT`

