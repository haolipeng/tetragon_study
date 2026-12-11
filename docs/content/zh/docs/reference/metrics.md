---
title: "指标"
description: >
  本参考文档由 Tetragon 的 Prometheus 指标注册表自动生成。
weight: 4
---
{{< comment >}}
本页由 `make metrics-doc` 自动生成，请勿直接编辑。
{{< /comment >}}
## Tetragon 健康指标 {#tetragon-health-metrics}

### `tetragon_bpf_error_metrics_total`

通过 BPF 错误指标 API 提供的错误总数和类型。仅供内部使用。

| 标签 | 值 |
| ----- | ------ |
| `error` | `   22` |
| `error_name` | `EINVAL` |
| `file_name` | `bpf_d_path.h` |
| `helper_func` | `FnProbeRead` |
| `line_number` | `  166` |

### `tetragon_bpf_missed_events_total`

内核未能发送的 Tetragon perf 事件数。

| 标签 | 值 |
| ----- | ------ |
| `error` | `E2BIG, EAGAIN, EBUSY, EINVAL, ENOENT, ENOSPC, unknown` |
| `opcode` | `13, 14, 15, 16, 23, 24, 25, 26, 27, 28, 5, 7` |
| `opstr` | `Cgroup, Clone, Data, Execve, Exit, GenericKprobe, GenericLSM, GenericTracepoint, GenericUSDT, GenericUprobe, Loader, Throttle` |

### `tetragon_build_info`

Tetragon 构建信息。

| 标签 | 值 |
| ----- | ------ |
| `commit` | `931b70f2c9878ba985ba6b589827bea17da6ec33` |
| `go_version` | `go1.27.5` |
| `modified` | `false` |
| `time ` | `2022-05-13T15:54:45Z` |
| `version` | `v1.2.0` |

### `tetragon_cgroup_rate_total`

Tetragon 各类 cgroup 限速计数。仅供内部使用。

| 标签 | 值 |
| ----- | ------ |
| `type ` | `check, delete, delete_fail, lookup_fail, process, throttle_start, throttle_stop, update_fail` |

### `tetragon_cri_cgidmap_resolutions_errors_total`

通过 CRI 解析 cgroup ID 映射（cgidmap）失败的次数。

### `tetragon_cri_cgidmap_resolutions_total`

通过 CRI 解析 cgroup ID 映射（cgidmap）的总次数。

### `tetragon_data_cache_capacity`

数据缓存的容量。

### `tetragon_data_cache_evictions_total`

数据缓存中通过 LRU 策略逐出的条目数。

### `tetragon_data_cache_misses_total`

数据缓存的未命中次数。

| 标签 | 值 |
| ----- | ------ |
| `operation` | `get, remove` |

### `tetragon_data_cache_size`

数据缓存的大小。

### `tetragon_data_event_size`

收到的数据事件的大小。

| 标签 | 值 |
| ----- | ------ |
| `status` | `bad, ok` |

### `tetragon_data_events_total`

各类型数据事件的数量。仅供内部使用。

| 标签 | 值 |
| ----- | ------ |
| `event` | `Added, Appended, Bad, Matched, NotMatched, Received` |

### `tetragon_debug_events_total`

Tetragon 调试事件的总数。仅供内部使用。

| 标签 | 值 |
| ----- | ------ |
| `type ` | `process_metadata_username_ignored_not_in_host_namespaces` |

### `tetragon_enforcer_missed_notifications_total`

执行器漏掉的通知数量。

| 标签 | 值 |
| ----- | ------ |
| `info ` | `syscall` |
| `policy` | `policy-name` |
| `reason` | `reason` |

### `tetragon_errors_total`

Tetragon 错误总数。仅供内部使用。

| 标签 | 值 |
| ----- | ------ |
| `error` | `event_finalize_process_info_failed, process_metadata_username_failed, process_pid_tid_mismatch_clone, process_pid_tid_mismatch_exec, process_pid_tid_mismatch_exit` |

### `tetragon_event_cache_entries`

事件缓存中的条目数。

### `tetragon_event_cache_errors_total`

从缓存获取进程 exec 信息时遇到的错误总数。

| 标签 | 值 |
| ----- | ------ |
| `error` | `nil_process_pid` |
| `event_type` | `PROCESS_EXEC, PROCESS_EXIT, PROCESS_KPROBE, PROCESS_LOADER, PROCESS_LSM, PROCESS_THROTTLE, PROCESS_TRACEPOINT, PROCESS_UPROBE, PROCESS_USDT, RATE_LIMIT_INFO` |

### `tetragon_event_cache_fetch_failures_total`

从事件缓存获取信息失败的次数。此处计入的失败已超过重试上限，因此不会再重试。

| 标签 | 值 |
| ----- | ------ |
| `entry_type` | `ancestors_info, parent_info, pod_info, process_info` |
| `event_type` | `PROCESS_EXEC, PROCESS_EXIT, PROCESS_KPROBE, PROCESS_LOADER, PROCESS_LSM, PROCESS_THROTTLE, PROCESS_TRACEPOINT, PROCESS_UPROBE, PROCESS_USDT, RATE_LIMIT_INFO` |

### `tetragon_event_cache_fetch_retries_total`

从事件缓存获取信息时的重试次数。

| 标签 | 值 |
| ----- | ------ |
| `entry_type` | `ancestors_info, parent_info, pod_info, process_info` |

### `tetragon_event_cache_inserts_total`

写入事件缓存的次数。

### `tetragon_events_export_failed_total`

导出失败的事件总数。

### `tetragon_events_exported_bytes_total`

已导出事件的字节数。

### `tetragon_events_exported_total`

已导出的事件总数。

### `tetragon_events_last_exported_timestamp`

最近一次导出事件的时间戳。

### `tetragon_events_missing_process_info_total`

缺少进程信息的事件数。

### `tetragon_export_ratelimit_events_dropped_total`

导出时因限速被丢弃的事件数。

### `tetragon_field_filter_failed_total`

因字段过滤失败而丢弃的事件数。

### `tetragon_flags_total`

Tetragon 标志的总数。仅供内部使用。

| 标签 | 值 |
| ----- | ------ |
| `type ` | `clone, dataArgs, dataFilename, errorArgs, errorCWD, errorCgroupID, errorCgroupName, errorCgroupSubsys, errorCgroupSubsysCgrp, errorCgroups, errorEnvs, errorFilename, errorPathResolutionCwd, execve, inInitTree, miss, nocwd, procFS, rootcwd, truncArgs, unknown` |

### `tetragon_generic_kprobe_merge_pushed_total`

已推送以供后续合并的事件总数。

### `tetragon_generic_kprobe_merge_total`

尝试合并 kprobe 和 kretprobe 事件的总次数。

| 标签 | 值 |
| ----- | ------ |
| `curr_fn` | `example_kprobe` |
| `curr_type` | `enter, exit` |
| `prev_fn` | `example_kprobe` |
| `prev_type` | `enter, exit` |
| `status` | `error, ok` |

### `tetragon_handler_errors_total`

事件处理错误的总数。仅供内部使用。

| 标签 | 值 |
| ----- | ------ |
| `error` | `event_handler_failed, perf_empty_data, unknown_opcode` |
| `opcode` | `0, 13, 14, 15, 16, 23, 24, 25, 26, 27, 28, 5, 7` |
| `opstr` | `Cgroup, Clone, Data, Execve, Exit, GenericKprobe, GenericLSM, GenericTracepoint, GenericUSDT, GenericUprobe, Loader, Throttle, Undef` |

### `tetragon_handling_latency`

消息处理延迟，单位为微秒。

| 标签 | 值 |
| ----- | ------ |
| `opcode` | `13, 14, 15, 16, 23, 24, 25, 26, 27, 28, 5, 7` |
| `opstr` | `Cgroup, Clone, Data, Execve, Exit, GenericKprobe, GenericLSM, GenericTracepoint, GenericUSDT, GenericUprobe, Loader, Throttle` |

### `tetragon_map_capacity`

BPF 映射的容量，预期为常量。

| 标签 | 值 |
| ----- | ------ |
| `map  ` | `execve_map, tg_execve_joined_info_map` |

### `tetragon_map_entries`

每个映射中正在使用的条目总数。

| 标签 | 值 |
| ----- | ------ |
| `map  ` | `execve_map, tg_execve_joined_info_map` |

### `tetragon_map_errors_delete_total`

每个映射中删除失败的次数。

| 标签 | 值 |
| ----- | ------ |
| `map  ` | `execve_map, tg_execve_joined_info_map` |

### `tetragon_map_errors_update_total`

每个映射中更新失败的次数。

| 标签 | 值 |
| ----- | ------ |
| `map  ` | `execve_map, tg_execve_joined_info_map` |

### `tetragon_missed_link_probes_total`

按 BPF link 统计的 Tetragon 探针漏触发总次数。

| 标签 | 值 |
| ----- | ------ |
| `attach` | `sys_panic` |
| `policy` | `monitor_panic` |

### `tetragon_missed_prog_probes_total`

按 BPF 程序统计的 Tetragon 探针漏触发总次数。

| 标签 | 值 |
| ----- | ------ |
| `attach` | `sys_panic` |
| `policy` | `monitor_panic` |

### `tetragon_msg_op_total`

遇到指定消息操作码的总次数。仅供内部使用。

| 标签 | 值 |
| ----- | ------ |
| `opcode` | `13, 14, 15, 16, 23, 24, 25, 26, 27, 28, 5, 7` |
| `opstr` | `Cgroup, Clone, Data, Execve, Exit, GenericKprobe, GenericLSM, GenericTracepoint, GenericUSDT, GenericUprobe, Loader, Throttle` |

### `tetragon_notify_overflowed_events_total`

因监听器缓冲区已满而丢弃的事件总数。

### `tetragon_observer_ringbuf_errors_total`

读取 Tetragon 环形缓冲区时遇到的错误数。

### `tetragon_observer_ringbuf_events_lost_total`

Tetragon 环形缓冲区丢失的 perf 事件数。

### `tetragon_observer_ringbuf_events_received_total`

Tetragon 环形缓冲区接收的 perf 事件数。

### `tetragon_observer_ringbuf_queue_events_lost_total`

Tetragon 环形缓冲区事件队列丢失的 perf 事件数。

### `tetragon_observer_ringbuf_queue_events_received_total`

Tetragon 环形缓冲区事件队列接收的 perf 事件数。

### `tetragon_overhead_program_runs_total`

BPF 程序的执行总次数。

| 标签 | 值 |
| ----- | ------ |
| `attach` | `sys_open` |
| `policy` | `enforce` |
| `policy_namespace` | `   ns` |
| `section` | `kprobe/sys_open` |
| `sensor` | `generic_kprobe` |

### `tetragon_overhead_program_seconds_total`

BPF 程序运行的总时长。

| 标签 | 值 |
| ----- | ------ |
| `attach` | `sys_open` |
| `policy` | `enforce` |
| `policy_namespace` | `   ns` |
| `section` | `kprobe/sys_open` |
| `sensor` | `generic_kprobe` |

### `tetragon_policyfilter_hook_container_image_missing_total`

OCI 挂钩中缺少容器镜像时的操作总数。

### `tetragon_policyfilter_hook_container_name_missing_total`

OCI 挂钩中缺少容器名称时的操作总数。

### `tetragon_policyfilter_operations_total`

策略过滤器操作的次数。

| 标签 | 值 |
| ----- | ------ |
| `error` | `generic-error, pod-namespace-conflict` |
| `operation` | `add, add-container, delete, update` |
| `subsys` | `pod-handlers, rthooks` |

### `tetragon_process_cache_capacity`

进程缓存的容量，预期为常量。

### `tetragon_process_cache_early_deletions_total`

垃圾回收尝试删除已标记为删除的进程的次数。这可能表明垃圾回收过早删除进程。

### `tetragon_process_cache_evictions_total`

进程缓存中通过 LRU 策略逐出的条目数，包含显式逐出和因容量不足导致的隐式逐出。

### `tetragon_process_cache_misses_total`

进程缓存的未命中次数。

| 标签 | 值 |
| ----- | ------ |
| `operation` | `get, remove` |

### `tetragon_process_cache_size`

进程缓存的大小。

### `tetragon_process_loader_stats`

Process Loader 事件统计。仅供内部使用。

| 标签 | 值 |
| ----- | ------ |
| `count` | `LoaderReceived, LoaderResolvedImm, LoaderResolvedRetry` |

### `tetragon_tracingpolicy_kernel_memory_bytes`

策略传感器的非共享 BPF 映射所用的内核锁定内存（memlock），单位为字节。

| 标签 | 值 |
| ----- | ------ |
| `policy` | `example-tracingpolicy` |
| `policy_namespace` | `example-namespace` |

### `tetragon_tracingpolicy_loaded`

按状态统计的已加载追踪策略数量。

| 标签 | 值 |
| ----- | ------ |
| `state` | `disabled, enabled, error, load_error, partially_enabled, skipped` |

### `tetragon_tracingpolicy_selector_actions_total`

按选择器统计的已观测到的追踪策略操作总数。

| 标签 | 值 |
| ----- | ------ |
| `action` | `monitor_notify_enforcer, monitor_override, monitor_set, monitor_signal, nopost, notify_enforcer, override, post, set, signal` |
| `hook ` | `example_kprobe` |
| `hook_index` | `    0` |
| `policy` | `example-tracingpolicy` |
| `policy_namespace` | `example-namespace` |
| `selector_index` | `    0` |
| `selector_label` | `example-selector` |

### `tetragon_watcher_delete_pod_cache_evictions`

已删除 Pod 缓存中的条目逐出总次数。

### `tetragon_watcher_delete_pod_cache_hits`

在已删除 Pod 缓存中查找 Pod 信息时的命中总次数。

### `tetragon_watcher_errors_total`

指定类型监视器的错误总数。

| 标签 | 值 |
| ----- | ------ |
| `error` | `failed_to_get_pod` |
| `watcher` | `  k8s` |

### `tetragon_watcher_events_total`

指定类型监视器的事件总数。

| 标签 | 值 |
| ----- | ------ |
| `watcher` | `  k8s` |

## Tetragon 资源指标 {#tetragon-resources-metrics}

### `go_gc_duration_seconds`

垃圾回收周期中暂停程序执行（Stop the World）的实际时长汇总。

### `go_gc_gogc_percent`

用户配置的堆大小目标百分比，默认为 100。可通过环境变量 `GOGC` 或 `runtime/debug.SetGCPercent` 函数设置。数据来自 `/gc/gogc:percent`。

### `go_gc_gomemlimit_bytes`

用户配置的 Go 运行时内存限制，默认为 `math.MaxInt64`。可通过环境变量 `GOMEMLIMIT` 或 `runtime/debug.SetMemoryLimit` 函数设置。数据来自 `/gc/gomemlimit:bytes`。

### `go_goroutines`

当前存在的 goroutine 数量。

### `go_info`

Go 环境信息。

| 标签 | 值 |
| ----- | ------ |
| `version` | `go1.27.5` |

### `go_memstats_alloc_bytes`

在堆中分配且正在使用的字节数，等于 `/memory/classes/heap/objects:bytes`。

### `go_memstats_alloc_bytes_total`

迄今在堆中分配的字节总数，含已释放的字节，等于 `/gc/heap/allocs:bytes`。

### `go_memstats_buck_hash_sys_bytes`

性能分析存储桶哈希表使用的字节数，等于 `/memory/classes/profiling/buckets:bytes`。

### `go_memstats_frees_total`

已释放的堆对象总数，等于 `/gc/heap/frees:objects + /gc/heap/tiny/allocs:objects`。

### `go_memstats_gc_sys_bytes`

垃圾回收系统元数据使用的字节数，等于 `/memory/classes/metadata/other:bytes`。

### `go_memstats_heap_alloc_bytes`

已分配且正在使用的堆字节数，与 `go_memstats_alloc_bytes` 相同，等于 `/memory/classes/heap/objects:bytes`。

### `go_memstats_heap_idle_bytes`

尚未使用的堆字节数，等于 `/memory/classes/heap/released:bytes + /memory/classes/heap/free:bytes`。

### `go_memstats_heap_inuse_bytes`

正在使用的堆字节数，等于 `/memory/classes/heap/objects:bytes + /memory/classes/heap/unused:bytes`。

### `go_memstats_heap_objects`

当前已分配的对象数，等于 `/gc/heap/objects:objects`。

### `go_memstats_heap_released_bytes`

已归还给操作系统的堆字节数，等于 `/memory/classes/heap/released:bytes`。

### `go_memstats_heap_sys_bytes`

从系统获取的堆字节数，等于 `/memory/classes/heap/objects:bytes + /memory/classes/heap/unused:bytes + /memory/classes/heap/released:bytes + /memory/classes/heap/free:bytes`。

### `go_memstats_last_gc_time_seconds`

最近一次垃圾回收发生的时间，以自 1970 年起经过的秒数表示。

### `go_memstats_mallocs_total`

已分配的堆对象总数，包括仍存活和已被垃圾回收的对象。其含义相当于 `go_memstats_heap_objects` 这个仪表指标的计数器版本，等于 `/gc/heap/allocs:objects + /gc/heap/tiny/allocs:objects`。

### `go_memstats_mcache_inuse_bytes`

正在供 mcache 结构使用的字节数，等于 `/memory/classes/metadata/mcache/inuse:bytes`。

### `go_memstats_mcache_sys_bytes`

从系统获取供 mcache 结构使用的字节数，等于 `/memory/classes/metadata/mcache/inuse:bytes + /memory/classes/metadata/mcache/free:bytes`。

### `go_memstats_mspan_inuse_bytes`

正在供 mspan 结构使用的字节数，等于 `/memory/classes/metadata/mspan/inuse:bytes`。

### `go_memstats_mspan_sys_bytes`

从系统获取供 mspan 结构使用的字节数，等于 `/memory/classes/metadata/mspan/inuse:bytes + /memory/classes/metadata/mspan/free:bytes`。

### `go_memstats_next_gc_bytes`

下次触发垃圾回收时的堆字节数，等于 `/gc/heap/goal:bytes`。

### `go_memstats_other_sys_bytes`

其他系统分配使用的字节数，等于 `/memory/classes/other:bytes`。

### `go_memstats_stack_inuse_bytes`

非 CGO 环境中为栈分配器从系统获取的字节数，等于 `/memory/classes/heap/stacks:bytes`。

### `go_memstats_stack_sys_bytes`

为栈分配器从系统获取的字节数，等于 `/memory/classes/heap/stacks:bytes + /memory/classes/os-stacks:bytes`。

### `go_memstats_sys_bytes`

从系统获取的字节数，等于 `/memory/classes/total:byte`。

### `go_sched_gomaxprocs_threads`

当前的 `runtime.GOMAXPROCS` 设置，即可同时执行用户级 Go 代码的操作系统线程数。数据来自 `/sched/gomaxprocs:threads`。

### `go_sched_latencies_seconds`

goroutine 在调度器中处于可运行状态到实际运行之间的等待时间分布。各桶的计数单调递增。数据来自 `/sched/latencies:seconds`。

### `go_threads`

已创建的操作系统线程数。

### `process_cpu_seconds_total`

用户态和系统态的 CPU 总耗时，单位为秒。

### `process_max_fds`

可打开的文件描述符数上限。

### `process_network_receive_bytes_total`

进程通过网络接收的字节数。

### `process_network_transmit_bytes_total`

进程通过网络发送的字节数。

### `process_open_fds`

已打开的文件描述符数。

### `process_resident_memory_bytes`

常驻内存大小，单位为字节。

### `process_start_time_seconds`

进程的启动时间，以距 Unix 纪元的秒数表示。

### `process_virtual_memory_bytes`

虚拟内存大小，单位为字节。

### `process_virtual_memory_max_bytes`

可用虚拟内存大小的上限，单位为字节。

## Tetragon 事件指标 {#tetragon-events-metrics}

### `tetragon_events_total`

Tetragon 事件总数。

| 标签 | 值 |
| ----- | ------ |
| `binary` | `example-binary` |
| `event_type` | `PROCESS_EXEC, PROCESS_EXIT, PROCESS_KPROBE, PROCESS_LOADER, PROCESS_LSM, PROCESS_THROTTLE, PROCESS_TRACEPOINT, PROCESS_UPROBE, PROCESS_USDT, RATE_LIMIT_INFO` |
| `namespace` | `example-namespace` |
| `node_name` | `example-node-name` |
| `pod  ` | `example-pod` |
| `workload` | `example-workload` |

### `tetragon_policy_events_total`

观测到的策略事件调用次数。

| 标签 | 值 |
| ----- | ------ |
| `binary` | `example-binary` |
| `hook ` | `example_kprobe` |
| `namespace` | `example-namespace` |
| `node_name` | `example-node-name` |
| `pod  ` | `example-pod` |
| `policy` | `example-tracingpolicy` |
| `workload` | `example-workload` |

### `tetragon_syscalls_total`

观测到的系统调用次数。

| 标签 | 值 |
| ----- | ------ |
| `binary` | `example-binary` |
| `namespace` | `example-namespace` |
| `node_name` | `example-node-name` |
| `pod  ` | `example-pod` |
| `syscall` | `example_syscall` |
| `workload` | `example-workload` |

