---
title: "选项"
weight: 3
description: "向挂钩传递选项"
---

可以在规范文件中以键值对数组的形式传递选项。

```yaml
spec:
  options:
    - name: "option-1"
      value: "True"
    - name: "option-2"
      value: "10"
```

规范文件中支持选项的挂钩都会收到并处理该选项数组。目前支持 kprobe、uprobe、fentry 和 LSM 挂钩。

- [`Kprobe 选项`](#kprobe-options)适用于 kprobe 挂钩。
- [`Uprobe 选项`](#uprobe-options)适用于 uprobe 挂钩。
- [`Fentry 选项`](#fentry-options)适用于 fentry 挂钩。
- [`LSM 选项`](#lsm-options)适用于 LSM 挂钩。

## Kprobe 选项 {#kprobe-options}

- [`disable-kprobe-multi`](#disable-kprobe-multi)禁用 kprobe 多点链接

### disable-kprobe-multi

此选项对规范文件中定义的所有 kprobe 禁用 kprobe 多点链接接口。启用此选项后，所有已定义的 kprobe 都会通过标准 kprobe 接口附加。未设置此选项的其他规范文件仍使用多点链接接口。

该选项接受布尔值，默认为 false。

示例

```yaml
  options:
    - name: "disable-kprobe-multi"
      value: "1"
```

## Uprobe 选项 {#uprobe-options}

- [`disable-uprobe-multi`](#disable-uprobe-multi)禁用 uprobe 多点链接
- [`uprobe-heap-size`](#uprobe-heap-size)设置进程调用堆映射大小

### disable-uprobe-multi

此选项对规范文件中定义的所有 uprobe 禁用 uprobe 多点链接接口。启用此选项后，所有已定义的 uprobe 都会通过标准 uprobe 接口附加。未设置此选项的其他规范文件仍使用多点链接接口。

该选项接受布尔值，默认为 false。

示例

```yaml
  options:
    - name: "disable-uprobe-multi"
      value: "1"
```

### uprobe-heap-size

此选项设置以下堆映射的最大条目数。

- `process_call_heap`
- `ratelimit_heap`
- `string_postfix_maps_heap`
- `string_prefix_maps_heap`
- `string_maps_heap`
- `buffer_heap_map`

这些映射由 uprobe 和 USDT 传感器使用。此选项适用于规范文件中定义的所有 `uprobes` 和 `usdts`。

未设置时，所有策略全局共享以上映射，大小由守护进程标志 `--uprobe-heap-size` 指定，默认为 `32768`。设置此选项后，规范文件改用指定大小的专用映射。

该选项接受正整数。

示例

```yaml
  options:
    - name: "uprobe-heap-size"
      value: "65536"
```

## Fentry 选项 {#fentry-options}

- [`fentry-heap-size`](#fentry-heap-size)设置进程调用堆映射大小

### fentry-heap-size

此选项设置以下堆映射的最大条目数。

- `process_call_heap`
- `ratelimit_heap`
- `string_postfix_maps_heap`
- `string_prefix_maps_heap`
- `string_maps_heap`
- `buffer_heap_map`

这些映射由 fentry 传感器使用。该选项适用于规范文件中定义的所有 `fentries`，包括它们的返回探针（fexit）。

未设置时，所有策略全局共享以上映射，大小由守护进程标志 `--fentry-heap-size` 指定，默认为 `32768`。设置后，规范文件改用指定大小的专用映射。

该选项接受正整数。

示例

```yaml
  options:
    - name: "fentry-heap-size"
      value: "65536"
```

## LSM 选项 {#lsm-options}

- [`lsm-heap-size`](#lsm-heap-size)设置进程调用堆映射大小

### lsm-heap-size

此选项设置以下堆映射的最大条目数。

- `process_call_heap`
- `ratelimit_heap`
- `string_postfix_maps_heap`
- `string_prefix_maps_heap`
- `string_maps_heap`
- `buffer_heap_map`

这些映射由 LSM 传感器使用。该选项适用于规范文件中定义的所有 `lsmhooks`。

未设置时，所有策略全局共享以上映射，大小由守护进程标志 `--lsm-heap-size` 指定，默认为 `32768`。设置后，规范文件改用指定大小的专用映射。

该选项接受正整数。

示例

```yaml
  options:
    - name: "lsm-heap-size"
      value: "65536"
```
