# Tetragon 反弹 Shell 检测 — 主机 vs 容器深度差异分析

## 前言

### 文档定位

本文档**专门且系统地**从主机 vs 容器视角，对全部 7 种反弹 Shell 类型的检测差异进行深度分析。现有文档体系中，`tetragon-host-vs-container-detection-analysis.md` 覆盖了主机与容器的通用检测差异（高危命令、文件监控、容器特有威胁等），反弹 Shell 只是其中一个章节。6 篇反弹 Shell 系列文档则不区分环境地分析了检测原理。本文档填补二者之间的空白——将 7 种攻击类型 × 2 种运行环境的检测差异展开为完整的分析矩阵。

> **关联文档**:
> - [主机与容器检测差异通用分析](tetragon-host-vs-container-detection-analysis.md) — 通用差异框架
> - [Doc 0: 基础架构](tetragon-reverse-shell-detection-foundation.md) — Kprobe 框架、Tail Call 管道
> - [Doc 1: 进程执行检测](tetragon-reverse-shell-process-execution-detection.md) — execve 监控
> - [Doc 2: 网络连接检测](tetragon-reverse-shell-network-connection-detection.md) — tcp_connect
> - [Doc 3: FD 重定向检测](tetragon-reverse-shell-fd-redirection-detection.md) — dup2/dup3
> - [Doc 4: 文件访问检测](tetragon-reverse-shell-file-access-detection.md) — fd_install、mkfifo、memfd
> - [Doc 5: 多维关联与综合防御](tetragon-reverse-shell-correlation-and-defense.md)

### 术语表

| 术语 | 英文 | 含义 |
|------|------|------|
| 主机环境 | Host Environment | 进程直接运行在主机命名空间（PID NS inode == PID 1 的 NS inode） |
| 容器环境 | Container Environment | 进程运行在非主机命名空间（通过 Docker/containerd/CRI-O 创建） |
| NS inode | Namespace Inode | Linux 命名空间的唯一标识符（`/proc/<pid>/ns/<type>` 的 inode 号） |
| IsHost | — | Tetragon 用于判断进程是否在主机命名��间的布尔标志 |
| TracingPolicy | — | Tetragon 集群级检测策略 CRD |
| TracingPolicyNamespaced | — | Tetragon K8s 命名空间级检测策略 CRD |
| CIDR | Classless Inter-Domain Routing | 无类域间路由，IP 地址范围表示法 |
| LPM Trie | Longest Prefix Match Trie | BPF Map 类型，用于 CIDR 地址匹配 |
| OverlayFS | — | 容器使用的联合文件系统 |

---

### 目录

- [第一部分：检测原理差异](#第一部分检测原理差异)
- [第二部分：攻击面差异](#第二部分攻击面差异)
- [第三部分：策略配置差异](#第三部分策略配置差异)
- [第四部分：7 类反弹 Shell 主机/容器检测全景对比](#第四部分7-类反弹-shell-主机容器检测全景对比)
- [第五部分：误报差异分析](#第五部分误报差异分析)
- [第六部分：漏报差异分析](#第六部分漏报差异分析)
- [第七部分：四维度 × 七类型 × 两环境综合比较矩阵](#第七部分四维度--七类型--两环境综合比较矩阵)
- [第八部分：生产级策略模板](#第八部分生产级策略模板)
- [第九部分：运维与部署建议](#第九部分运维与部署建议)
- [第十部分：结论与关键洞察](#第十部分结论与关键洞察)
- [附录](#附录)

---

## 第一部分：检测原理差异

### 1.1 内核 Hook 的环境无关性

Tetragon 的检测能力建立在 eBPF 的 Kprobe/Tracepoint/LSM Hook 之上。这些 Hook 位于 Linux 内核函数的入口或出口处，对所有进程一视同仁——无论进程运行在主机命名空间还是容器命名空间内，只要触发了相应的内核函数，eBPF 程序就会执行。

反弹 Shell 检测涉及的全部 Hook 点在主机和容器中的触发行为完全相同：

| 内核函数 | Hook 类型 | 检测维度 | 主机触发 | 容器触发 | 差异 |
|---------|----------|---------|:-------:|:-------:|------|
| `sched_process_exec` | Tracepoint | 进程执行 | ✅ | ✅ | 无 |
| `tcp_connect` | Kprobe | 网络外连 | ✅ | ✅ | 无 |
| `fd_install` | Kprobe | 文件描述符 | ✅ | ✅ | 无 |
| `sys_dup2` / `sys_dup3` | Kprobe | FD 重定向 | ✅ | ✅ | 无 |
| `sys_mknodat` | Kprobe | mkfifo | ✅ | ✅ | 无 |
| `sys_memfd_create` | Kprobe | 无文件执行 | ✅ | ✅ | 无 |
| `security_socket_connect` | LSM | 全协议连接 | ✅ | ✅ | 无 |
| `inet_csk_listen_start` | Kprobe | 端口监听 | ✅ | ✅ | 无 |

**核心论点**：内核 Hook 层面，主机与容器的检测能力完全对等。真正的差异体现在 Hook 之上的**命名空间感知、元数据富化、策略作用域、网络拓扑**四个维度。

### 1.2 BPF 侧命名空间感知

**源码位置**: `bpf/process/bpf_process_event.h:166-254`

Tetragon 的 eBPF 程序通过 `get_namespaces()` 函数从当前进程的 `task_struct→nsproxy` 读取 8 种命名空间 inode 编号：

```c
get_namespaces(struct msg_ns *msg, struct task_struct *task)
{
    struct nsproxy *nsproxy;
    struct nsproxy nsp;

    // 1. 从 task_struct 获取 nsproxy 指针
    probe_read(&nsproxy, sizeof(nsproxy), _(&task->nsproxy));
    probe_read(&nsp, sizeof(nsp), _(nsproxy));

    // 2. 读取各命名空间 inode（兼容 RHEL7）
    if (bpf_core_field_exists(nsproxy->uts_ns->ns)) {
        probe_read(&msg->uts_inum, sizeof(msg->uts_inum),
                   _(&nsp.uts_ns->ns.inum));
    }

    // 3. PID 命名空间需要特殊处理 — 从 thread_pid→numbers[level] 获取
    if (bpf_core_field_exists(task->thread_pid)) {
        struct pid *p = 0;
        probe_read(&p, sizeof(p), _(&task->thread_pid));
        if (p) {
            int level = 0;
            struct upid up;
            probe_read(&level, sizeof(level), _(&p->level));
            probe_read(&up, sizeof(up), _(&p->numbers[level]));
            probe_read(&msg->pid_inum, sizeof(msg->pid_inum),
                       _(&up.ns->ns.inum));
        }
    }
}
```

读取的 8 种命名空间 inode：

| 命名空间 | 字段 | 内核结构 | 环境区分意义 |
|---------|------|---------|------------|
| UTS | `uts_inum` | `nsproxy→uts_ns→ns.inum` | 主机名隔离 |
| IPC | `ipc_inum` | `nsproxy→ipc_ns→ns.inum` | IPC 隔离 |
| MNT | `mnt_inum` | `nsproxy→mnt_ns→ns.inum` | 文件���统视图隔离 |
| PID | `pid_inum` | `thread_pid→numbers[level]→ns.inum` | 进程 ID 隔离 |
| PID_FOR_CHILDREN | `pid_for_children_inum` | `nsproxy→pid_ns_for_children` | 子进程 PID 隔离 |
| NET | `net_inum` | `nsproxy→net_ns→ns.inum` | 网络栈隔离 |
| TIME | `time_inum` | `nsproxy→time_ns→ns.inum` | 时钟隔离 |
| CGROUP | `cgroup_inum` | `nsproxy→cgroup_ns→ns.inum` | Cgroup 隔离 |

**对反弹 Shell 检测的影响**：命名空间 inode 是 `matchNamespaces` 选择器的数据来源。BPF 侧在 Tail Call 管道的 `TAIL_CALL_FILTER` 阶段执行命名空间过滤，决定事件是否需要继续处理。

### 1.3 Go 侧 IsHost 判定

**源码位置**: `pkg/reader/namespace/namespace_linux.go`

用户空间通过 `InitHostNamespace()` 在启动时缓存 PID 1 的命名空间 inode（PID 1 即 init/systemd，必定运行在主机命名空间）：

```go
func initHostNamespace() (*tetragon.Namespaces, error) {
    knownNamespaces := make(map[string]*tetragon.Namespace)
    for _, n := range listNamespaces {
        // 读取 /proc/1/ns/{nstype} 获取主机命名空间 inode
        ino, err := GetPidNsInode(1, n)
        knownNamespaces[n] = &tetragon.Namespace{
            Inum:   ino,
            IsHost: true,
        }
    }
    return &tetragon.Namespaces{...}, nil
}
```

对每个事件中的进程，通过**与 PID 1 的 inode 对比**判断 IsHost：

```
进程命名空间 inode == PID 1 命名空间 inode  →  IsHost = true  (主机进程)
进程命名空间 inode != PID 1 命名空间 inode  →  IsHost = false (容器进程)
```

**对反弹 Shell 检测的影响**：`IsHost` 标志体现在事件输出的 `namespaces` 字段中，是告警分级和上下文关联的关键依据。容器内的反弹 Shell 通常被视为更高威胁等级（容器不应有交互式 Shell）。

### 1.4 Pod 元数据映射

**源码位置**: `pkg/watcher/pod.go`

在 Kubernetes 环境中，Tetragon 通过 Pod Informer 维护容器 ID 到 Pod 的映射关系：

```go
// FindContainer: 通过容器 ID 查找 Pod 和容器状态
func FindContainer(containerID string, podInformer cache.SharedIndexInformer,
    deletedPodCache *DeletedPodCache) (*corev1.Pod, *corev1.ContainerStatus, bool) {
    // 1. 通过索引快速查找
    objs, _ := podInformer.GetIndexer().ByIndex(ContainerIdx, indexedContainerID)
    // 2. 回退到全量遍历
    if len(objs) != 1 {
        objs = podInformer.GetStore().List()
    }
    // 3. 尝试已删除 Pod 缓存
    return deletedPodCache.FindContainer(indexedContainerID)
}
```

映射结果决定了事件中是否包含 Pod 元数据：

```
主机进程事件:                        容器进程事件:
┌─────────────────────┐             ┌─────────────────────────────┐
│ process:            │             │ process:                    │
│   binary: /usr/bin/ │             │   binary: /usr/bin/curl     │
│   pid: 12345        │             │   pid: 67890                │
│   namespaces:       │             │   namespaces:               │
│     pid: {isHost:   │             │     pid: {isHost: false}    │
│       true}         │             │   pod:                      │
│                     │             │     namespace: "default"    │
│ (无 Pod 字段)       │             │     name: "webapp-abc123"   │
│                     │             │     container:              │
│                     │             │       name: "app"           │
│                     │             │     workload: "webapp"      │
└─────────────────────┘             └─────────────────────────────┘
```

### 1.5 Cgroup 策略过滤

**源码位置**: `pkg/policyfilter/namespace.go`

Tetragon 使用 `tg_cgroup_namespace_map` BPF Map 实现基于 Cgroup 的策略过滤：

```go
const CgrpNsMapName = "tg_cgroup_namespace_map"

type NSID struct {
    Namespace string  // K8s Namespace
    Workload  string  // 工作负载名称
    Kind      string  // 工作负载类型
}
```

这套机制实现了**策略的 Kubernetes Namespace 级别隔离**：`TracingPolicyNamespaced` 资源只对其所在的 K8s Namespace 中的 Pod 生效，而主机进程不受其约束。这对反弹 Shell 检测的影响是：

- **集群级策略**（TracingPolicy）：可以同时覆盖主机和所有容器
- **命名空间级策略**（TracingPolicyNamespaced）：仅覆盖指定 K8s Namespace 的容器，实现精细化的策略管理

### 表 1-1：检测原理差异总结矩阵

| 维度 | 主机环境 | 容器环境 | 差异程度 |
|------|---------|---------|---------|
| **内核 Hook 触发** | 完全触发 | 完全触发 | 无差异 |
| **BPF 命名空间读取** | 读取到主机 NS inode | 读取到容器 NS inode | 值不同，机制相同 |
| **IsHost 判定** | `true` | `false` | 布尔标志不同 |
| **Pod 元数据** | 无 Pod 字段 | 包含完整 K8s 元数据 | 容器事件更丰富 |
| **策略过滤** | 受 TracingPolicy 约束 | 受 TracingPolicy + TracingPolicyNamespaced 约束 | 容器有额外粒度 |
| **Cgroup 映射** | 不参与 Cgroup 策略过滤 | 通过 Cgroup→Namespace Map 过滤 | 容器有额外隔离 |

---

## 第二部分：攻击面差异

### 2.1 工具可用性

主机和容器的文件系统内容存在显著差异，直接影响攻击者可用的反弹 Shell 工具和相应的 `matchBinaries` 策略设计：

| 工具类别 | 主机环境 | Alpine 容器 | Distroless 容器 | 应用镜像（如 Python） |
|---------|---------|------------|----------------|-------------------|
| Bash | `/bin/bash` ✅ | 无（仅 `/bin/sh` busybox） | 无 Shell | 可能有 |
| Netcat | `nc`/`ncat` 通常可安装 | `busybox nc`（无 `-e`） | 无 | 通常无 |
| Python | 按需安装 | 通常无 | 无 | `/usr/local/bin/python3` ✅ |
| Perl | 按需安装 | 通常无 | 无 | 通常无 |
| PHP | 按需安装 | 通常无 | 无 | 视应用而定 |
| OpenSSL | 通常预装 | 可能有 | 无 | 可能有 |
| Socat | 可安装 | 通常无 | 无 | 通常无 |
| curl/wget | 通常预装 | `wget`（busybox） | 无 | 可能有 |

**检测启示**：
- **主机**：攻击者有更多工具可用，`matchBinaries` 需覆盖更广泛的路径
- **容器**：工具受限但并非没有。攻击者可能：(1) 利用容器内已有的运行时（如 Python 应用中直接用 Python 反弹 Shell）；(2) 下载工具（`curl | sh`）；(3) 使用 busybox 的内建命令
- **Distroless 容器**：几乎不可能执行传统反弹 Shell，但 memfd 无文件执行仍然可能

### 2.2 网络拓扑差异

网络拓扑是反弹 Shell 检测中**主机与容器差异最大**的维度之一，直接影响 CIDR 过滤策略。

```
主机网络拓扑:                           K8s 容器网络拓扑:
─────────────                          ──────────────────
                                       ┌─ Pod CIDR: 10.244.0.0/16
物理网络 ─── 主机 IP                    ├─ Service CIDR: 10.96.0.0/12
  │           192.168.1.100             ├─ CoreDNS: 10.96.0.10
  │                                     ├─ Node CIDR: 192.168.0.0/16
  └─ 直接外连                            │
     saddr = 192.168.1.100              Pod ─── veth ─── Node ─── 外网
     daddr = 攻击者IP                      │     IP:10.244.1.5
                                           │
                                           ├─ Pod→外网: saddr=Pod IP, daddr=攻击者IP
                                           ├─ Pod→Service: daddr=ClusterIP (pre-NAT)
                                           └─ hostNetwork Pod: saddr=Node IP
```

`tcp_connect` 捕获 pre-NAT 地址（来自内核 `sock` 结构），关键差异：

| 场景 | 源 IP (`saddr`) | 目标 IP (`daddr`) | CIDR 过滤影响 |
|------|----------------|-------------------|-------------|
| 主机进程外连 | 主机物理 IP | 攻击者真实 IP | 排除 RFC 1918 即可 |
| 容器 bridge 外连 | Pod IP（如 `10.244.1.5`） | 攻击者真实 IP | 需额外排除 Pod CIDR |
| 容器 hostNetwork | 主机物理 IP | 攻击者真实 IP | 同主机 |
| Pod→K8s Service | Pod IP | ClusterIP（如 `10.96.0.1`） | 需排除 Service CIDR |
| Pod→CoreDNS | Pod IP | `10.96.0.10` | 需排除 CoreDNS IP |

### 2.3 文件系统差异

容器使用 OverlayFS，其路径解析行为影响 `matchArgs` 的文件路径过滤。

**源码位置**: `bpf/lib/bpf_d_path.h:156-352`

BPF 的 dentry walking 从 `task→fs→root` 开始遍历。容器进程的 root dentry 指向 overlay 的 merged 层，因此解析出的路径是**容器内视角的路径**：

```
主机进程访问 /etc/shadow → 事件路径: /etc/shadow
容器进程访问 /etc/shadow → 事件路径: /etc/shadow（不是 /var/lib/docker/overlay2/.../etc/shadow）
```

**对反弹 Shell 检测的影响**：
- mkfifo 创建的 FIFO 路径（如 `/tmp/f`）在主机和容器中的事件表示相同
- 路径过滤策略无需区分环境，使用容器内路径即可
- 但容器的 OverlayFS 写入层是临时的，容器重启后 FIFO 文件消失

### 2.4 进程树结构差异

主机与容器的进程层级结构显著不同，直接影响反弹 Shell 的异常检测逻辑：

```
主机进程树（典型）:                      容器进程树（典型）:
────────────────                        ────────────────
systemd (PID 1)                         python app.py (PID 1 in container)
  ├── sshd                                └── sh           ← 高度异常！
  │     └── bash (合法用户)                      └── nc    ← 反弹 Shell
  │           └── vim
  ├── nginx                             --- 或 ---
  │     └── nginx worker
  ├── cron                              java -jar app.jar (PID 1)
  │     └── backup.sh                     └── bash         ← 高度异常！
  └── dockerd                                  └── whoami  ← 信息收集
```

| 特征 | 主机 | 容器 |
|------|------|------|
| 进程树深度 | 深：`systemd→sshd→bash→cmd` | 浅：`entrypoint→app→cmd` |
| PID 1 | `systemd`/`init` | 应用进程（python/java/nginx） |
| 合法 Shell 出现 | 常见（SSH 登录） | 罕见（`kubectl exec` 除外） |
| 异常判定 | Web 服务器→Shell 异常 | **任何** Shell 子进程都可能异常 |
| 检测置信度 | Shell 出现不一定是攻击 | Shell 出现 = 高度可疑 |

**关键洞察**：容器环境中，反弹 Shell 的进程树异常信号更强。容器的 PID 1 通常是应用进程，任何非预期的 Shell 派生都是强异常信号。

### 2.5 容器逃逸与反弹 Shell 的攻击链关系

容器逃逸和反弹 Shell 经常作为攻击链的不同阶段出现：

```
攻击链 A（容器内反弹 Shell → 容器逃逸）:
  1. Web 漏洞利用 → 容器内 RCE
  2. 容器内反弹 Shell（本文档分析范围）
  3. 信息收集（K8s SA Token、环境变量）
  4. 容器逃逸（mount /host、cgroup release_agent）
  5. 主机级反弹 Shell

攻击链 B（容器逃逸 → 主机反弹 Shell）:
  1. 特权容器利用
  2. 直接挂载主机文件系统
  3. 主机命名空间中执行反弹 Shell
  4. 此时 Tetragon 事件的 IsHost = true（尽管入口是容器）
```

**检测启示**：应同时部署容器级和主机级反弹 Shell 检测策略，因为攻击者可能在两个层面建立反弹 Shell。

### 表 2-1：攻击面差异总结矩阵

| 维度 | 主机环境 | 容器环境 | 检测影响 |
|------|---------|---------|---------|
| **工具可用性** | 完整工具链 | 取决于基础镜像，通常受限 | 容器中异常工具出现更可疑 |
| **网络拓扑** | 物理 IP，简单 NAT | Pod IP/veth，K8s Service/CIDR | 容器 CIDR 排除列表更复杂 |
| **文件系统** | 真实根 FS | OverlayFS merged 层 | 路径过滤实际无差异 |
| **进程树** | 深层树，Shell 常见 | 浅层树，Shell 罕见 | 容器异常信号更强 |
| **攻击链** | 独立攻击面 | 可能是逃逸前/后阶段 | 需要两层检测覆盖 |
| **网络出口** | 直接外连 | 可能经过 Service Mesh sidecar | Sidecar 可能干扰检测 |

---

## 第三部分：策略配置差异

### 3.1 matchNamespaces 三模式

**源码位置**: `pkg/selectors/kernel.go:1183-1202`

`matchNamespaces` 支持 `In` 和 `NotIn` 操作符，配合 `host_ns` 关键字实现三种作用域模式：

```go
// 当值为 "host_ns" 时，自动替换为主机命名空间 inode
if v == "host_ns" {
    n, err := namespace.GetHostNsInode(nstype)
    val = uint64(n)
}
```

**模式一：仅主机** — 监控主机特有行为：

```yaml
selectors:
- matchNamespaces:
  - namespace: Pid
    operator: In
    values:
    - "host_ns"
```

**模式二：仅容器** — 监控容器特有威胁：

```yaml
selectors:
- matchNamespaces:
  - namespace: Pid
    operator: NotIn
    values:
    - "host_ns"
```

**模式三：通用（无 matchNamespaces）** — 同时覆盖主机和容器：

```yaml
selectors:
- matchArgs:
  - index: 0
    operator: "NotDAddr"
    values:
    - "10.0.0.0/8"
  # 无 matchNamespaces — 所有进程都会被检查
```

**反弹 Shell 检测的模式选择建议**：

| 检测目标 | 推荐模式 | 原因 |
|---------|---------|------|
| FD 重定向（dup2→0/1/2） | 通用 | 行为在两种环境完全相同 |
| mkfifo 创建 | 通用 | 内核行为一致 |
| memfd_create | 通用 | 内核行为一致 |
| tcp_connect 外连 | 分开配置 | CIDR 排除列表不同 |
| 可疑进程执行 | 分开配置 | 工具集和基线不同 |

### 3.2 matchBinaries 路径适配

主机和容器的二进制路径分布不同，`matchBinaries` 需要相应调整：

**主机策略** — 需覆盖完整工具链：

```yaml
matchBinaries:
- operator: "In"
  values:
  - "/usr/bin/bash"
  - "/bin/bash"
  - "/usr/bin/sh"
  - "/bin/sh"
  - "/usr/bin/zsh"
  - "/usr/bin/nc"
  - "/usr/bin/ncat"
  - "/usr/bin/netcat"
  - "/bin/nc"
  - "/usr/bin/nc.openbsd"
  - "/usr/bin/nc.traditional"
  - "/usr/bin/python3"
  - "/usr/bin/python"
  - "/usr/local/bin/python3"
  - "/usr/bin/perl"
  - "/usr/bin/php"
  - "/usr/bin/ruby"
  - "/usr/bin/openssl"
  - "/usr/bin/socat"
  - "/usr/local/bin/socat"
```

**容器策略** — 聚焦异常二进制出现：

```yaml
# 容器中出现 Shell/网络工具本身就是高度可疑信号
# 可以更激进地匹配
matchBinaries:
- operator: "In"
  values:
  - "/bin/sh"           # Alpine/busybox
  - "/bin/bash"
  - "/usr/bin/bash"
  - "/usr/bin/curl"     # 可能用于下载工具
  - "/usr/bin/wget"
  - "/usr/bin/nc"
  - "/usr/local/bin/python3"  # Python 应用镜像中的路径
  - "/usr/bin/python3"
```

**关键差异**：
- 主机需要覆盖更多路径变体（如 `/usr/bin/nc.openbsd`）
- 容器路径更可预测（基于已知基础镜像）
- 容器中可以对 Shell 出现采用更低的触发阈值

### 3.3 matchArgs CIDR 排除列表

主机和 K8s 容器环境需要不同的 CIDR 排除列表：

**主机环境 CIDR 排除**：

```yaml
matchArgs:
- index: 0
  operator: "NotDAddr"
  values:
  - "10.0.0.0/8"         # RFC 1918 私有地址
  - "172.16.0.0/12"      # RFC 1918 私有地址
  - "192.168.0.0/16"     # RFC 1918 私有地址
  - "127.0.0.0/8"        # Loopback
  - "169.254.0.0/16"     # Link-local
  - "::1/128"            # IPv6 loopback
  - "fe80::/10"          # IPv6 link-local
```

**容器/K8s 环境 CIDR 排除**（需额外排除 K8s 内部流量）：

```yaml
matchArgs:
- index: 0
  operator: "NotDAddr"
  values:
  - "10.0.0.0/8"         # 包含 Pod CIDR 和部分 Service CIDR
  - "172.16.0.0/12"      # RFC 1918
  - "192.168.0.0/16"     # RFC 1918 + 通常的 Node CIDR
  - "127.0.0.0/8"        # Loopback
  - "169.254.0.0/16"     # Link-local
  # 如果 Pod/Service CIDR 不在上述范围内，需要额外添加：
  # - "100.64.0.0/10"    # 某些 CNI 使用 CGNAT 地址段
```

**注意**：如果使用 RFC 1918 的宽范围排除（`10.0.0.0/8`），通常已经覆盖了大多数 K8s 集群的 Pod CIDR（`10.244.0.0/16`）和 Service CIDR（`10.96.0.0/12`）。但某些集群配置可能使用非标准 CIDR，需要与集群网络配置同步。

### 3.4 TracingPolicy vs TracingPolicyNamespaced

| 维度 | TracingPolicy | TracingPolicyNamespaced |
|------|---------------|----------------------|
| 作用域 | 集群全局（主机 + 所有容器） | 单个 K8s Namespace |
| 创建权限 | cluster-admin | namespace admin |
| 主机进程覆盖 | 是 | 否 |
| CRD Kind | `TracingPolicy` | `TracingPolicyNamespaced` |
| 策略文件交付 | 也支持 `/etc/tetragon/tetragon.tp.d/` | 仅 CRD |
| 反弹 Shell 用途 | 基线检测（通用策略） | 应用特定策略（如仅对 production NS��� |

**主机环境交付**：

```bash
# 文件方式（非 K8s 环境）
ls /etc/tetragon/tetragon.tp.d/
  reverse-shell-baseline.yaml
  host-network-monitor.yaml
```

**K8s 环境交付**：

```bash
# 集群级基线策略
kubectl apply -f reverse-shell-baseline.yaml  # kind: TracingPolicy

# 生产命名空间专用策略
kubectl apply -n production -f production-strict.yaml  # kind: TracingPolicyNamespaced
```

### 3.5 podSelector 与 Pod Label 过滤

`TracingPolicyNamespaced` 支持通过 `podSelector` 进一步缩小策略作用域到匹配特定标签的 Pod：

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: "high-risk-app-monitor"
  namespace: production
spec:
  podSelector:
    matchLabels:
      security-tier: "high-risk"
  kprobes:
  - call: "tcp_connect"
    syscall: false
    args:
    - index: 0
      type: "sock"
    selectors:
    - matchArgs:
      - index: 0
        operator: "NotDAddr"
        values:
        - "10.0.0.0/8"
        - "172.16.0.0/12"
        - "192.168.0.0/16"
        - "127.0.0.0/8"
```

**主机环境无此机制**：主机进程没有 Pod 标签，只能通过 `matchBinaries`、`matchPIDs` 等选择器缩小范围。

### 3.6 事件输出 JSON 结构对比

**主机进程反弹 Shell 告警**：

```json
{
  "process_kprobe": {
    "process": {
      "binary": "/usr/bin/bash",
      "arguments": "-i",
      "pid": {"value": 12345},
      "uid": {"value": 0},
      "namespaces": {
        "pid": {"inum": 4026531836, "is_host": true},
        "net": {"inum": 4026531840, "is_host": true}
      }
    },
    "parent": {
      "binary": "/usr/sbin/sshd"
    },
    "function_name": "tcp_connect",
    "args": [{
      "sock_arg": {
        "family": "AF_INET",
        "daddr": "203.0.113.50",
        "dport": 4444
      }
    }]
  }
}
```

**容器进程反弹 Shell 告警**（额外包含完整 K8s 元数据）：

```json
{
  "process_kprobe": {
    "process": {
      "binary": "/usr/local/bin/python3",
      "arguments": "-c import socket,subprocess...",
      "pid": {"value": 67890},
      "uid": {"value": 0},
      "namespaces": {
        "pid": {"inum": 4026532456, "is_host": false},
        "net": {"inum": 4026532460, "is_host": false}
      },
      "pod": {
        "namespace": "production",
        "name": "webapp-deploy-7b8c9d-x4k2p",
        "container": {
          "id": "containerd://a1b2c3d4e5f6...",
          "name": "webapp",
          "image": {"name": "python:3.11-slim"},
          "pid": {"value": 15}
        },
        "pod_labels": {
          "app": "webapp",
          "version": "v2.1"
        },
        "workload": "webapp-deploy",
        "workload_kind": "Deployment"
      }
    },
    "parent": {
      "binary": "/usr/local/bin/python3"
    },
    "function_name": "tcp_connect",
    "args": [{
      "sock_arg": {
        "family": "AF_INET",
        "daddr": "203.0.113.50",
        "dport": 4444
      }
    }]
  }
}
```

**关键差异**：容器事件包含 `pod` 字段，提供了 K8s Namespace、Pod 名称、容器镜像、Pod 标签、Workload 信息。这些元数据对于告警关联、影响范围评估、自动化响应至关重要。

### 表 3-1：策略配置差异总结矩阵

| 配置维度 | 主机环境 | 容器环境 | 差异程度 |
|---------|---------|---------|---------|
| **matchNamespaces** | `In host_ns` 或省略 | `NotIn host_ns` 或省略 | 中 |
| **matchBinaries** | 需覆盖多路径变体 | 可聚焦异常二进制 | 中 |
| **matchArgs CIDR** | RFC 1918 排除 | RFC 1918 + K8s CIDR 排除 | 中 |
| **策略类型** | TracingPolicy / 文件 | TracingPolicy + TracingPolicyNamespaced | 大 |
| **podSelector** | 不可用 | 可用（按 Pod 标签过滤） | 大 |
| **事件输出** | 基本进程信息 | 进程 + Pod/Container/Workload | 大 |
| **告警上下文** | 主机用户、SSH 会话 | K8s Namespace、Deployment、镜像 | 大 |

---
