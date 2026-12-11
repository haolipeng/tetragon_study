---
title: "BPF 程序统计"
weight: 3
description: "监控 BPF 程序统计信息"
aliases: ["/docs/concepts/performance-stats"]
---

本页介绍如何监控 BPF 程序的统计信息。

## 工作原理 {#concept}

BPF 子系统为每个已加载的程序提供性能数据。Tetragon 可以将这些数据导出为指标，或者通过类似 top 的工具在终端显示。

## 在终端查看 {#in-terminal}

使用以下 tetra 命令可在终端查看已加载的 BPF 程序。

```shell
tetra debug progs
```

默认仅显示 Tetragon 的程序，输出如下。

```
2024-10-31 11:12:45.94715546 +0000 UTC m=+8.038098448

Ovh(%)  Id      Cnt     Time    Name                            Pin
  0.00  22201   0       0       event_execve                    /sys/fs/bpf/tetragon/__base__/event_execve/prog
  0.00  22198   0       0       event_exit_acct_process         /sys/fs/bpf/tetragon/__base__/event_exit/prog
  0.00  22200   0       0       event_wake_up_new_task          /sys/fs/bpf/tetragon/__base__/kprobe_pid_clear/prog
  0.00  22207   0       0       tg_cgroup_rmdir                 /sys/fs/bpf/tetragon/__base__/tg_cgroup_rmdir/prog
  0.00  22206   0       0       tg_kp_bprm_committing_creds     /sys/fs/bpf/tetragon/__base__/tg_kp_bprm_committing_creds/prog
  0.00  22221   0       0       generic_kprobe_event            /sys/fs/bpf/tetragon/syswritefollowfdpsswd/generic_kprobe/__x64_sys_close/prog
  0.00  22225   0       0       generic_kprobe_event            /sys/fs/bpf/tetragon/syswritefollowfdpsswd/generic_kprobe/__x64_sys_write/prog
  0.00  22211   0       0       generic_kprobe_event            /sys/fs/bpf/tetragon/syswritefollowfdpsswd/generic_kprobe/fd_install/prog
```

各字段的含义如下。

- `Ovh` 表示 BPF 程序在整个系统中的开销。
- `Id` 表示程序的全局 BPF ID，与 `bpftool prog` 显示的 ID 相同。
- `Cnt` 表示 BPF 程序的执行次数。
- `Time` 表示 BPF 程序所有执行的总耗时。
- `Pin` 表示 BPF 程序在 bpffs 中的固定路径。

使用 `--all` 可显示所有 BPF 程序。

```shell
tetra debug progs --all
```

输出如下。

```
2024-10-31 11:19:37.720137195 +0000 UTC m=+7.165535117

Ovh(%)  Id      Cnt     Time    Name            Pin
  0.00  159     2       82620   event_execve    -
  0.00  171     68      18564   iter            -
  0.00  158     2       10170   event_wake_up_n -
  0.00  164     2       4254    tg_kp_bprm_comm -
  0.00  157     2       3868    event_exit_acct -
  0.00  97      2       1680                    -
  0.00  35      2       1442                    -
  0.00  83      0       0       sd_devices      -
  0.00  9       0       0                       -
  0.00  7       0       0                       -
  0.00  8       0       0                       -
  0.00  87      0       0       sd_devices      -
...
```

默认会自动检测 bpffs 挂载点和迭代器对象路径。可使用 `--bpf-dir` 和 `--bpf-lib` 手动指定，示例如下。

```shell
kubectl exec -ti -n kube-system tetragon-66rk4 -c tetragon -- tetra debug progs --bpf-dir /run/cilium/bpffs/tetragon/ --all --bpf-lib /var/lib/tetragon/
```

还可以使用其他选项调整行为。

```shell
tetra debug progs --help
```
```
Retrieve information about BPF programs on the host.

Examples:
- tetragon BPF programs top style
  # tetra debug progs
- all BPF programs top style
  # tetra debug progs --all
- one shot mode (displays one interval data)
  # tetra debug progs --once
- change interval to 10 seconds
  # tetra debug progs  --timeout 10
- change interval to 10 seconds in one shot mode
  # tetra debug progs --once --timeout 10

Usage:
  tetra debug progs [flags]

Aliases:
  progs, top

Flags:
      --all              Get all programs
      --bpf-dir string   Location of bpffs tetragon directory (auto detect by default)
      --bpf-lib string   Location of Tetragon libs, btf and bpf files (auto detect by default)
  -h, --help             help for progs
      --no-clear         Do not clear screen between rounds
      --once             Run in one shot mode
      --timeout int      Interval in seconds (delay in one shot mode) (default 1)
```

## 指标 {#metrics}

BPF 子系统提供每个已加载程序的性能数据，Tetragon 将其导出为指标。

每个已加载程序提供以下统计数据。
- `run count` 统计 BPF 程序的执行次数。
- `run time` 累计 BPF 程序所有执行的耗时。


因此，每个已加载的 BPF 程序都会导出以下两个相关指标。

- `tetragon_overhead_time_program_total[namespace,policy,sensor,attach]`
- `tetragon_overhead_cnt_program_total[namespace,policy,sensor,attach]`


通过以下标签区分已加载的程序。

- `namespace` 是策略所属的 Kubernetes 命名空间。
- `policy` 是策略名称。
- `sensor` 是传感器名称。
- `attach` 是程序挂载点的名称。


如果 `syswritefollowfdpsswd` 策略中的 `generic_kprobe` 传感器挂载到内核函数 `__x64_sys_close`，相关指标如下。

```
tetragon_overhead_program_runs_total{attach="__x64_sys_close",policy="syswritefollowfdpsswd",policy_namespace="",sensor="generic_kprobe"} 15894
tetragon_overhead_program_seconds_total{attach="__x64_sys_close",policy="syswritefollowfdpsswd",policy_namespace="",sensor="generic_kprobe"} 1.03908217e+08
```


##  限制 {#limitations}

收集 BPF 程序统计信息会引入额外开销，默认关闭。需要手动启用。

- 可以通过 `sysctl` 启用。

  ```shell
  sysctl kernel.bpf_stats_enabled=1
  ```

  用完后务必关闭统计功能。

  ```shell
  sysctl kernel.bpf_stats_enabled=0
  ```

- 也可以用下面的 `tetra` 命令启用。

  ```shell
  tetra debug enable-stats
  ^C
  ```

  只要该命令仍在运行（实际处于休眠状态），统计功能就会保持开启。
