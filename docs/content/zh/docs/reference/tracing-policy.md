---
title: "追踪策略"
description: "本参考文档根据追踪策略 CRD 的规范生成，介绍各字段及其用法。"
weight: 5
---

[TracingPolicy](#tracingpolicy) 是用户可配置的 Kubernetes 自定义资源（CR），定义 Tetragon 如何通过 eBPF 观测内核和用户态事件。它支持多种挂钩点，包括 [kprobe](#tracingpolicyspeckprobesindex)、[fentry/fexit](#tracingpolicyspecfentriesindex)、[uprobe](#tracingpolicyspecuprobesindex)、[追踪点](#tracingpolicyspectracepointsindex)、[LSM 挂钩](#tracingpolicyspeclsmhooksindex)和 [USDT](#tracingpolicyspecusdtsindex)。你可以精确指定要追踪的内容和要执行的操作。策略包含挂钩点、用于在内核中进行过滤的选择器，以及匹配时可执行的可选操作。

追踪策略可在运行时动态加载和卸载，也可通过配置标志在启动时应用。追踪策略采用 Kubernetes 自定义资源的结构，也可在 Kubernetes 以外的环境中通过 [Tetragon CLI](https://tetragon.io/docs/installation/tetra-cli/)或[守护进程标志](https://tetragon.io/docs/reference/daemon-configuration/)使用。在 Kubernetes 中，可使用 [kubectl](https://kubernetes.io/docs/reference/kubectl/) 或 [Argo CD](https://argo-cd.readthedocs.io/en/stable/) 等工具管理策略。

## 追踪策略 API 参考 {#tracing-policy-api-reference}

软件包

- [cilium.io/v1alpha1](#ciliumiov1alpha1)

## cilium.io/v1alpha1

资源类型
   
- [TracingPolicy](#tracingpolicy)   
- [TracingPolicyNamespaced](#tracingpolicynamespaced)

   

## TracingPolicy
<sup><sup>[↩ 上一级](#ciliumiov1alpha1 )</sup></sup>







<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
      <td><b>apiVersion</b></td>
      <td>string</td>
      <td>cilium.io/v1alpha1</td>
      <td>true</td>
      </tr>
      <tr>
      <td><b>kind</b></td>
      <td>string</td>
      <td>TracingPolicy</td>
      <td>true</td>
      </tr>
      <tr>
      <td><b><a href="https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.27/#objectmeta-v1-meta">metadata</a></b></td>
      <td>object</td>
      <td>`metadata` 的子字段见 Kubernetes API 文档。</td>
      <td>true</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspec">spec</a></b></td>
        <td>object</td>
        <td>
          追踪策略规范。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec
<sup><sup>[↩ 上一级](#tracingpolicy)</sup></sup>


追踪策略规范。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspeccontainerselector">containerSelector</a></b></td>
        <td>object</td>
        <td>
          ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 name 字段。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecenforcersindex">enforcers</a></b></td>
        <td>[]object</td>
        <td>
          一项强制执行器（enforcer）规范。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecfentriesindex">fentries</a></b></td>
        <td>[]object</td>
        <td>
          fentry 规范列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspechostselector">hostSelector</a></b></td>
        <td>object</td>
        <td>
          HostSelector 选出适用此策略的主机。目前只支持 ~（不选中任何主机）和 {}（选中所有主机）。<br/>
          <br/>
            <i>校验规则</i>:<li>!has(self.matchLabels) && !has(self.matchExpressions): hostSelector 必须为 null 或 {}。</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeckprobesindex">kprobes</a></b></td>
        <td>[]object</td>
        <td>
          kprobe 规范列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeclistsindex">lists</a></b></td>
        <td>[]object</td>
        <td>
          列表规范的集合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>loader</b></td>
        <td>boolean</td>
        <td>
          启用加载器事件。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindex">lsmhooks</a></b></td>
        <td>[]object</td>
        <td>
          uprobe 规范列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecnodeselector">nodeSelector</a></b></td>
        <td>object</td>
        <td>
          NodeSelector 根据标签选出加载此策略的节点。这些节点上的 Tetragon 代理负责加载策略。如果留空或未设置，所有节点都会加载该策略。nodeSelector 决定在哪些节点上加载策略，hostSelector 决定已加载的策略适用于哪些工作负载（主机或 Pod），且不影响节点是否加载策略。可用 nodeSelector 选择 GPU 节点、特定架构或操作系统的节点，或者金丝雀发布使用的节点池。可用 hostSelector 将已加载的策略限制在主机工作负载内。nodeSelector 支持任意 matchLabels 和 matchExpressions，hostSelector 则不支持。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecoptionsindex">options</a></b></td>
        <td>[]object</td>
        <td>
          用于覆盖默认设置的选项列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecpodselector">podSelector</a></b></td>
        <td>object</td>
        <td>
          PodSelector 选出适用此策略的 Pod。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecselectorsmacroskey">selectorsMacros</a></b></td>
        <td>map[string]object</td>
        <td>
          SelectorsMacros 定义选择器宏，探针和挂钩的选择器可按名称引用这些宏。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecstateindex">state</a></b></td>
        <td>[]object</td>
        <td>
          策略内所有探针共享的状态对象列表。各条目必须唯一，最多可定义 10 项。<br/>
          <br/>
            <i>校验规则</i>:<li>self.all(x, self.exists_one(y, x.name == y.name)): 状态名称必须唯一</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspectracepointsindex">tracepoints</a></b></td>
        <td>[]object</td>
        <td>
          追踪点规范列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecuprobesindex">uprobes</a></b></td>
        <td>[]object</td>
        <td>
          uprobe 规范列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecusdtsindex">usdts</a></b></td>
        <td>[]object</td>
        <td>
          USDT 规范列表。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.containerSelector
<sup><sup>[↩ 上一级](#tracingpolicyspec)</sup></sup>


ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 `name` 字段。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspeccontainerselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.containerSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeccontainerselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.enforcers[index]
<sup><sup>[↩ 上一级](#tracingpolicyspec)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>calls</b></td>
        <td>[]string</td>
        <td>
          执行强制执行器的调用位置。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index]
<sup><sup>[↩ 上一级](#tracingpolicyspec)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>call</b></td>
        <td>string</td>
        <td>
          应用此 kprobe 规范的函数名。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexargsindex">args</a></b></td>
        <td>[]object</td>
        <td>
          纳入追踪输出的函数参数列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexdataindex">data</a></b></td>
        <td>[]object</td>
        <td>
          纳入追踪输出的数据列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexignore">ignore</a></b></td>
        <td>object</td>
        <td>
          忽略此 kprobe 的条件。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>message</b></td>
        <td>string</td>
        <td>
          事件输出中用于说明事件的简短消息，最多 256 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>return</b></td>
        <td>boolean</td>
        <td>
          是否采集被追踪函数的返回值。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexreturnarg">returnArg</a></b></td>
        <td>object</td>
        <td>
          纳入追踪输出的返回值参数。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnArgAction</b></td>
        <td>enum</td>
        <td>
          对返回值执行的操作。使用 returnArg 将返回值纳入事件输出。支持 TrackSock 和 UntrackSock。<br/>
          <br/>
            <i>枚举</i>: TrackSock, UntrackSock<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexselectorsindex">selectors</a></b></td>
        <td>[]object</td>
        <td>
          生成追踪输出前应用的选择器。各选择器按逻辑或组合，首次匹配后即停止判断。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>syscall</b></td>
        <td>boolean</td>
        <td>
          被追踪的函数是否为系统调用。<br/>
          <br/>
            <i>默认值</i>: true<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>tags</b></td>
        <td>[]string</td>
        <td>
          对事件进行分类的标签，随事件一同输出。最多支持 16 个标签。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].args[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          参数的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          参数类型。<br/>
          <br/>
            <i>枚举</i>: auto, int, sint8, int8, uint8, sint16, int16, uint16, uint32, sint32, int32, ulong, uint64, size_t, long, sint64, int64, char_buf, char_iovec, skb, sock, sockaddr, socket, sockaddr_un, string, fd, file, filename, path, nop, bpf_attr, perf_event, bpf_map, user_namespace, capability, kiocb, iov_iter, cred, const_buf, load_info, module, syscall64, kernel_cap_t, cap_inheritable, cap_permitted, cap_effective, linux_binprm, data_loc, net_device, bpf_cmd, dentry, bpf_prog<br/>
            <i>默认值</i>: auto<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>btfType</b></td>
        <td>string</td>
        <td>
          解析时使用的初始类型。对于 kprobe 参数，Tetragon 在内核 BTF 中查找指定名称的结构体，将参数转换为该类型，再沿解析路径查找。对于 UprobeSpecs 和 UsdtSpecs，Tetragon 从 BTFPath 指定的 BTF 文件中查找类型。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfTypeModule</b></td>
        <td>string</td>
        <td>
          包含 BTFType 的内核模块。仅用于 kprobe 参数。该模块必须已经加载，并通过 /sys/kernel/btf 公开 BTF。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          在 JSON 中输出的标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>maxData</b></td>
        <td>boolean</td>
        <td>
          读取数据量上限（目前为 327360 字节）。此字段仅用于 char_buff 数据。设为 false（默认值）时，BPF 程序最多读取 4096 字节。在 5.4 及以上版本的内核中启用此标志后，Tetragon 最多可读取 327360 字节。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>resolve</b></td>
        <td>string</td>
        <td>
          解析指向指定属性的路径。<br/>
          <br/>
            <i>默认值</i>: <br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnCopy</b></td>
        <td>boolean</td>
        <td>
          此字段仅用于 char_buf 和 char_iovec 类型。所设参数在函数入口触发 kprobe 时可能尚未填充，因此要等到该符号的 kretprobe 触发时再读取。例如，传给 read(2) 的缓冲区要到 kretprobe 触发时才有内容。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeArgIndex</b></td>
        <td>integer</td>
        <td>
          已弃用，请改用 sizeFromArgIndex。指定与此参数对应的长度参数的位置，偏移量为 1。例如，索引为 2 时，sizeArgIndex 应设为 3。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeFromArgIndex</b></td>
        <td>integer</td>
        <td>
          与此参数对应的长度参数的位置。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>source</b></td>
        <td>string</td>
        <td>
          数据的来源。未指定时默认为函数参数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].data[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          参数的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          参数类型。<br/>
          <br/>
            <i>枚举</i>: auto, int, sint8, int8, uint8, sint16, int16, uint16, uint32, sint32, int32, ulong, uint64, size_t, long, sint64, int64, char_buf, char_iovec, skb, sock, sockaddr, socket, sockaddr_un, string, fd, file, filename, path, nop, bpf_attr, perf_event, bpf_map, user_namespace, capability, kiocb, iov_iter, cred, const_buf, load_info, module, syscall64, kernel_cap_t, cap_inheritable, cap_permitted, cap_effective, linux_binprm, data_loc, net_device, bpf_cmd, dentry, bpf_prog<br/>
            <i>默认值</i>: auto<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>btfType</b></td>
        <td>string</td>
        <td>
          解析时使用的初始类型。对于 kprobe 参数，Tetragon 在内核 BTF 中查找指定名称的结构体，将参数转换为该类型，再沿解析路径查找。对于 UprobeSpecs 和 UsdtSpecs，Tetragon 从 BTFPath 指定的 BTF 文件中查找类型。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfTypeModule</b></td>
        <td>string</td>
        <td>
          包含 BTFType 的内核模块。仅用于 kprobe 参数。该模块必须已经加载，并通过 /sys/kernel/btf 公开 BTF。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          在 JSON 中输出的标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>maxData</b></td>
        <td>boolean</td>
        <td>
          读取数据量上限（目前为 327360 字节）。此字段仅用于 char_buff 数据。设为 false（默认值）时，BPF 程序最多读取 4096 字节。在 5.4 及以上版本的内核中启用此标志后，Tetragon 最多可读取 327360 字节。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>resolve</b></td>
        <td>string</td>
        <td>
          解析指向指定属性的路径。<br/>
          <br/>
            <i>默认值</i>: <br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnCopy</b></td>
        <td>boolean</td>
        <td>
          此字段仅用于 char_buf 和 char_iovec 类型。所设参数在函数入口触发 kprobe 时可能尚未填充，因此要等到该符号的 kretprobe 触发时再读取。例如，传给 read(2) 的缓冲区要到 kretprobe 触发时才有内容。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeArgIndex</b></td>
        <td>integer</td>
        <td>
          已弃用，请改用 sizeFromArgIndex。指定与此参数对应的长度参数的位置，偏移量为 1。例如，索引为 2 时，sizeArgIndex 应设为 3。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeFromArgIndex</b></td>
        <td>integer</td>
        <td>
          与此参数对应的长度参数的位置。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>source</b></td>
        <td>string</td>
        <td>
          数据的来源。未指定时默认为函数参数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].ignore
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindex)</sup></sup>


忽略此 kprobe 的条件。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>callNotFound</b></td>
        <td>boolean</td>
        <td>
          忽略系统中不存在的调用。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].returnArg
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindex)</sup></sup>


纳入追踪输出的返回值参数。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          参数的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          参数类型。<br/>
          <br/>
            <i>枚举</i>: auto, int, sint8, int8, uint8, sint16, int16, uint16, uint32, sint32, int32, ulong, uint64, size_t, long, sint64, int64, char_buf, char_iovec, skb, sock, sockaddr, socket, sockaddr_un, string, fd, file, filename, path, nop, bpf_attr, perf_event, bpf_map, user_namespace, capability, kiocb, iov_iter, cred, const_buf, load_info, module, syscall64, kernel_cap_t, cap_inheritable, cap_permitted, cap_effective, linux_binprm, data_loc, net_device, bpf_cmd, dentry, bpf_prog<br/>
            <i>默认值</i>: auto<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>btfType</b></td>
        <td>string</td>
        <td>
          解析时使用的初始类型。对于 kprobe 参数，Tetragon 在内核 BTF 中查找指定名称的结构体，将参数转换为该类型，再沿解析路径查找。对于 UprobeSpecs 和 UsdtSpecs，Tetragon 从 BTFPath 指定的 BTF 文件中查找类型。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfTypeModule</b></td>
        <td>string</td>
        <td>
          包含 BTFType 的内核模块。仅用于 kprobe 参数。该模块必须已经加载，并通过 /sys/kernel/btf 公开 BTF。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          在 JSON 中输出的标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>maxData</b></td>
        <td>boolean</td>
        <td>
          读取数据量上限（目前为 327360 字节）。此字段仅用于 char_buff 数据。设为 false（默认值）时，BPF 程序最多读取 4096 字节。在 5.4 及以上版本的内核中启用此标志后，Tetragon 最多可读取 327360 字节。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>resolve</b></td>
        <td>string</td>
        <td>
          解析指向指定属性的路径。<br/>
          <br/>
            <i>默认值</i>: <br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnCopy</b></td>
        <td>boolean</td>
        <td>
          此字段仅用于 char_buf 和 char_iovec 类型。所设参数在函数入口触发 kprobe 时可能尚未填充，因此要等到该符号的 kretprobe 触发时再读取。例如，传给 read(2) 的缓冲区要到 kretprobe 触发时才有内容。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeArgIndex</b></td>
        <td>integer</td>
        <td>
          已弃用，请改用 sizeFromArgIndex。指定与此参数对应的长度参数的位置，偏移量为 1。例如，索引为 2 时，sizeArgIndex 应设为 3。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeFromArgIndex</b></td>
        <td>integer</td>
        <td>
          与此参数对应的长度参数的位置。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>source</b></td>
        <td>string</td>
        <td>
          数据的来源。未指定时默认为函数参数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].selectors[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindex)</sup></sup>


KProbeSelector 根据 PID 和函数参数为 kprobe 选出函数调用。`MatchPIDs` 和 `MatchArgs` 的结果按逻辑与组合。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          显示在状态和指标中的可读选择器标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>macros</b></td>
        <td>[]string</td>
        <td>
          在 spec.selectorsMacros 中定义的宏名列表。宏中的过滤条件追加到选择器相应的过滤条件列表中。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexselectorsindexmatchactionsindex">matchActions</a></b></td>
        <td>[]object</td>
        <td>
          此选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexselectorsindexmatchargsindex">matchArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexselectorsindexmatchbinariesindex">matchBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexselectorsindexmatchcel">matchCEL</a></b></td>
        <td>object</td>
        <td>
          用于匹配的 CEL 表达式，可引用以下变量。
 argX（如 arg0）：X 是参数在 Args 数组中的索引。
 dataX：X 是数据在 Data 数组中的索引。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexselectorsindexmatchcapabilitiesindex">matchCapabilities</a></b></td>
        <td>[]object</td>
        <td>
          能力及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexselectorsindexmatchcapabilitychangesindex">matchCapabilityChanges</a></b></td>
        <td>[]object</td>
        <td>
          能力变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexselectorsindexmatchcmdargsindex">matchCmdArgs</a></b></td>
        <td>[]object</td>
        <td>
          命令行参数过滤条件列表。MatchCmdArgs 中各条件按逻辑与组合。索引从零开始，不计入 argv[0]。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexselectorsindexmatchdataindex">matchData</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchData 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexselectorsindexmatchnamespacechangesindex">matchNamespaceChanges</a></b></td>
        <td>[]object</td>
        <td>
          命名空间变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexselectorsindexmatchnamespacesindex">matchNamespaces</a></b></td>
        <td>[]object</td>
        <td>
          命名空间及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexselectorsindexmatchpidsindex">matchPIDs</a></b></td>
        <td>[]object</td>
        <td>
          进程 ID 过滤条件列表。MatchPIDs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexselectorsindexmatchparentbinariesindex">matchParentBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按父进程执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexselectorsindexmatchreturnactionsindex">matchReturnActions</a></b></td>
        <td>[]object</td>
        <td>
          MatchReturnArgs 选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexselectorsindexmatchreturnargsindex">matchReturnArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchReturnArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexselectorsindexmatchstatesindex">matchStates</a></b></td>
        <td>[]object</td>
        <td>
          待匹配的状态谓词。MatchStates 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexselectorsindexmatchusercallersindex">matchUserCallers</a></b></td>
        <td>[]object</td>
        <td>
          调用者过滤条件列表。MatchUserCallers 中各条件按逻辑与组合。仅 uprobe 支持。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexselectorsindexmatchworkloads">matchWorkloads</a></b></td>
        <td>object</td>
        <td>
          待匹配的工作负载。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].selectors[index].matchActions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexselectorsindexmatchactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].selectors[index].matchActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindexselectorsindexmatchactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].selectors[index].matchArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].selectors[index].matchBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].selectors[index].matchCEL
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindexselectorsindex)</sup></sup>


用于匹配的 CEL 表达式，可引用以下变量。
 `argX`（如 `arg0`）：`X` 是参数在 `Args` 数组中的索引。
 `dataX`：`X` 是数据在 `Data` 数组中的索引。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>expr</b></td>
        <td>string</td>
        <td>
          <br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].selectors[index].matchCapabilities[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].selectors[index].matchCapabilityChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].selectors[index].matchCmdArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的命令行参数位置。索引从零开始，不计入表示二进制文件的 argv[0]。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
            <i>最大值</i>: 31<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与命令行参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].selectors[index].matchData[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].selectors[index].matchNamespaceChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间类型，例如 Mnt、Pid。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].selectors[index].matchNamespaces[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>namespace</b></td>
        <td>enum</td>
        <td>
          命名空间选择器名称。<br/>
          <br/>
            <i>枚举</i>: Uts, Ipc, Mnt, Pid, PidForChildren, Net, Time, TimeForChildren, Cgroup, User<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间 ID。可用 host_ns 表示主机命名空间。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].selectors[index].matchPIDs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          PID 选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]integer</td>
        <td>
          要匹配的进程 ID。内核仅匹配前 4 项。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followForks</b></td>
        <td>boolean</td>
        <td>
          匹配指定 PID 的所有后代进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>isNamespacePID</b></td>
        <td>boolean</td>
        <td>
          所给 PID 是否为命名空间内的 PID。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].selectors[index].matchParentBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].selectors[index].matchReturnActions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexselectorsindexmatchreturnactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].selectors[index].matchReturnActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindexselectorsindexmatchreturnactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].selectors[index].matchReturnArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].selectors[index].matchStates[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要匹配的状态对象名称。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          <br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          与状态值比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].selectors[index].matchUserCallers[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>depth</b></td>
        <td>string</td>
        <td>
          Depth 表示被探测函数到调用者的距离。深度为 1 时匹配直接调用者，为 2 时匹配上一层调用者，以此类推。设为 "any" 时，匹配调用栈上最近的 15 个调用者中的任意一个。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>endRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>path</b></td>
        <td>string</td>
        <td>
          调用函数所在二进制文件的路径。未指定时，在探针路径所指的二进制文件中查找符号。调用函数与被探测函数分别位于不同的二进制文件时可使用该字段，例如探测共享库中的函数时。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>startRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可从二进制文件的符号表获取这两个值。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>symbol</b></td>
        <td>string</td>
        <td>
          调用函数在 Path 指定的二进制文件中的符号。未指定 Path 时，在探针路径所指的二进制文件中查找该符号。可指定本字段，也可指定 StartRange 和 EndRange 来匹配调用函数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].selectors[index].matchWorkloads
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindexselectorsindex)</sup></sup>


待匹配的工作负载。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexselectorsindexmatchworkloadscontainerselector">containerSelector</a></b></td>
        <td>object</td>
        <td>
          ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 name 字段。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexselectorsindexmatchworkloadshostselector">hostSelector</a></b></td>
        <td>object</td>
        <td>
          HostSelector 选出适用此策略的主机。目前只支持 ~（不选中任何主机）和 {}（选中所有主机）。<br/>
          <br/>
            <i>校验规则</i>:<li>!has(self.matchLabels) && !has(self.matchExpressions): hostSelector 必须为 null 或 {}。</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexselectorsindexmatchworkloadspodselector">podSelector</a></b></td>
        <td>object</td>
        <td>
          PodSelector 选出适用此策略的 Pod。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].selectors[index].matchWorkloads.containerSelector
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindexselectorsindexmatchworkloads)</sup></sup>


ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 `name` 字段。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexselectorsindexmatchworkloadscontainerselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].selectors[index].matchWorkloads.containerSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindexselectorsindexmatchworkloadscontainerselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].selectors[index].matchWorkloads.hostSelector
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindexselectorsindexmatchworkloads)</sup></sup>


HostSelector 选出适用此策略的主机。目前只支持 `~`（不选中任何主机）和 `{}`（选中所有主机）。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexselectorsindexmatchworkloadshostselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].selectors[index].matchWorkloads.hostSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindexselectorsindexmatchworkloadshostselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].selectors[index].matchWorkloads.podSelector
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindexselectorsindexmatchworkloads)</sup></sup>


PodSelector 选出适用此策略的 Pod。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspecfentriesindexselectorsindexmatchworkloadspodselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.fentries[index].selectors[index].matchWorkloads.podSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecfentriesindexselectorsindexmatchworkloadspodselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.hostSelector
<sup><sup>[↩ 上一级](#tracingpolicyspec)</sup></sup>


HostSelector 选出适用此策略的主机。目前只支持 `~`（不选中任何主机）和 `{}`（选中所有主机）。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspechostselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.hostSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspechostselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index]
<sup><sup>[↩ 上一级](#tracingpolicyspec)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>call</b></td>
        <td>string</td>
        <td>
          应用此 kprobe 规范的函数名。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexargsindex">args</a></b></td>
        <td>[]object</td>
        <td>
          纳入追踪输出的函数参数列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexdataindex">data</a></b></td>
        <td>[]object</td>
        <td>
          纳入追踪输出的数据列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexignore">ignore</a></b></td>
        <td>object</td>
        <td>
          忽略此 kprobe 的条件。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>message</b></td>
        <td>string</td>
        <td>
          事件输出中用于说明事件的简短消息，最多 256 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>return</b></td>
        <td>boolean</td>
        <td>
          是否采集被追踪函数的返回值。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexreturnarg">returnArg</a></b></td>
        <td>object</td>
        <td>
          纳入追踪输出的返回值参数。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnArgAction</b></td>
        <td>enum</td>
        <td>
          对返回值执行的操作。使用 returnArg 将返回值纳入事件输出。支持 TrackSock 和 UntrackSock。<br/>
          <br/>
            <i>枚举</i>: TrackSock, UntrackSock<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexselectorsindex">selectors</a></b></td>
        <td>[]object</td>
        <td>
          生成追踪输出前应用的选择器。各选择器按逻辑或组合，首次匹配后即停止判断。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>syscall</b></td>
        <td>boolean</td>
        <td>
          被追踪的函数是否为系统调用。<br/>
          <br/>
            <i>默认值</i>: true<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>tags</b></td>
        <td>[]string</td>
        <td>
          对事件进行分类的标签，随事件一同输出。最多支持 16 个标签。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].args[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          参数的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          参数类型。<br/>
          <br/>
            <i>枚举</i>: auto, int, sint8, int8, uint8, sint16, int16, uint16, uint32, sint32, int32, ulong, uint64, size_t, long, sint64, int64, char_buf, char_iovec, skb, sock, sockaddr, socket, sockaddr_un, string, fd, file, filename, path, nop, bpf_attr, perf_event, bpf_map, user_namespace, capability, kiocb, iov_iter, cred, const_buf, load_info, module, syscall64, kernel_cap_t, cap_inheritable, cap_permitted, cap_effective, linux_binprm, data_loc, net_device, bpf_cmd, dentry, bpf_prog<br/>
            <i>默认值</i>: auto<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>btfType</b></td>
        <td>string</td>
        <td>
          解析时使用的初始类型。对于 kprobe 参数，Tetragon 在内核 BTF 中查找指定名称的结构体，将参数转换为该类型，再沿解析路径查找。对于 UprobeSpecs 和 UsdtSpecs，Tetragon 从 BTFPath 指定的 BTF 文件中查找类型。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfTypeModule</b></td>
        <td>string</td>
        <td>
          包含 BTFType 的内核模块。仅用于 kprobe 参数。该模块必须已经加载，并通过 /sys/kernel/btf 公开 BTF。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          在 JSON 中输出的标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>maxData</b></td>
        <td>boolean</td>
        <td>
          读取数据量上限（目前为 327360 字节）。此字段仅用于 char_buff 数据。设为 false（默认值）时，BPF 程序最多读取 4096 字节。在 5.4 及以上版本的内核中启用此标志后，Tetragon 最多可读取 327360 字节。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>resolve</b></td>
        <td>string</td>
        <td>
          解析指向指定属性的路径。<br/>
          <br/>
            <i>默认值</i>: <br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnCopy</b></td>
        <td>boolean</td>
        <td>
          此字段仅用于 char_buf 和 char_iovec 类型。所设参数在函数入口触发 kprobe 时可能尚未填充，因此要等到该符号的 kretprobe 触发时再读取。例如，传给 read(2) 的缓冲区要到 kretprobe 触发时才有内容。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeArgIndex</b></td>
        <td>integer</td>
        <td>
          已弃用，请改用 sizeFromArgIndex。指定与此参数对应的长度参数的位置，偏移量为 1。例如，索引为 2 时，sizeArgIndex 应设为 3。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeFromArgIndex</b></td>
        <td>integer</td>
        <td>
          与此参数对应的长度参数的位置。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>source</b></td>
        <td>string</td>
        <td>
          数据的来源。未指定时默认为函数参数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].data[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          参数的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          参数类型。<br/>
          <br/>
            <i>枚举</i>: auto, int, sint8, int8, uint8, sint16, int16, uint16, uint32, sint32, int32, ulong, uint64, size_t, long, sint64, int64, char_buf, char_iovec, skb, sock, sockaddr, socket, sockaddr_un, string, fd, file, filename, path, nop, bpf_attr, perf_event, bpf_map, user_namespace, capability, kiocb, iov_iter, cred, const_buf, load_info, module, syscall64, kernel_cap_t, cap_inheritable, cap_permitted, cap_effective, linux_binprm, data_loc, net_device, bpf_cmd, dentry, bpf_prog<br/>
            <i>默认值</i>: auto<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>btfType</b></td>
        <td>string</td>
        <td>
          解析时使用的初始类型。对于 kprobe 参数，Tetragon 在内核 BTF 中查找指定名称的结构体，将参数转换为该类型，再沿解析路径查找。对于 UprobeSpecs 和 UsdtSpecs，Tetragon 从 BTFPath 指定的 BTF 文件中查找类型。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfTypeModule</b></td>
        <td>string</td>
        <td>
          包含 BTFType 的内核模块。仅用于 kprobe 参数。该模块必须已经加载，并通过 /sys/kernel/btf 公开 BTF。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          在 JSON 中输出的标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>maxData</b></td>
        <td>boolean</td>
        <td>
          读取数据量上限（目前为 327360 字节）。此字段仅用于 char_buff 数据。设为 false（默认值）时，BPF 程序最多读取 4096 字节。在 5.4 及以上版本的内核中启用此标志后，Tetragon 最多可读取 327360 字节。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>resolve</b></td>
        <td>string</td>
        <td>
          解析指向指定属性的路径。<br/>
          <br/>
            <i>默认值</i>: <br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnCopy</b></td>
        <td>boolean</td>
        <td>
          此字段仅用于 char_buf 和 char_iovec 类型。所设参数在函数入口触发 kprobe 时可能尚未填充，因此要等到该符号的 kretprobe 触发时再读取。例如，传给 read(2) 的缓冲区要到 kretprobe 触发时才有内容。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeArgIndex</b></td>
        <td>integer</td>
        <td>
          已弃用，请改用 sizeFromArgIndex。指定与此参数对应的长度参数的位置，偏移量为 1。例如，索引为 2 时，sizeArgIndex 应设为 3。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeFromArgIndex</b></td>
        <td>integer</td>
        <td>
          与此参数对应的长度参数的位置。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>source</b></td>
        <td>string</td>
        <td>
          数据的来源。未指定时默认为函数参数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].ignore
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindex)</sup></sup>


忽略此 kprobe 的条件。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>callNotFound</b></td>
        <td>boolean</td>
        <td>
          忽略系统中不存在的调用。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].returnArg
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindex)</sup></sup>


纳入追踪输出的返回值参数。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          参数的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          参数类型。<br/>
          <br/>
            <i>枚举</i>: auto, int, sint8, int8, uint8, sint16, int16, uint16, uint32, sint32, int32, ulong, uint64, size_t, long, sint64, int64, char_buf, char_iovec, skb, sock, sockaddr, socket, sockaddr_un, string, fd, file, filename, path, nop, bpf_attr, perf_event, bpf_map, user_namespace, capability, kiocb, iov_iter, cred, const_buf, load_info, module, syscall64, kernel_cap_t, cap_inheritable, cap_permitted, cap_effective, linux_binprm, data_loc, net_device, bpf_cmd, dentry, bpf_prog<br/>
            <i>默认值</i>: auto<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>btfType</b></td>
        <td>string</td>
        <td>
          解析时使用的初始类型。对于 kprobe 参数，Tetragon 在内核 BTF 中查找指定名称的结构体，将参数转换为该类型，再沿解析路径查找。对于 UprobeSpecs 和 UsdtSpecs，Tetragon 从 BTFPath 指定的 BTF 文件中查找类型。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfTypeModule</b></td>
        <td>string</td>
        <td>
          包含 BTFType 的内核模块。仅用于 kprobe 参数。该模块必须已经加载，并通过 /sys/kernel/btf 公开 BTF。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          在 JSON 中输出的标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>maxData</b></td>
        <td>boolean</td>
        <td>
          读取数据量上限（目前为 327360 字节）。此字段仅用于 char_buff 数据。设为 false（默认值）时，BPF 程序最多读取 4096 字节。在 5.4 及以上版本的内核中启用此标志后，Tetragon 最多可读取 327360 字节。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>resolve</b></td>
        <td>string</td>
        <td>
          解析指向指定属性的路径。<br/>
          <br/>
            <i>默认值</i>: <br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnCopy</b></td>
        <td>boolean</td>
        <td>
          此字段仅用于 char_buf 和 char_iovec 类型。所设参数在函数入口触发 kprobe 时可能尚未填充，因此要等到该符号的 kretprobe 触发时再读取。例如，传给 read(2) 的缓冲区要到 kretprobe 触发时才有内容。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeArgIndex</b></td>
        <td>integer</td>
        <td>
          已弃用，请改用 sizeFromArgIndex。指定与此参数对应的长度参数的位置，偏移量为 1。例如，索引为 2 时，sizeArgIndex 应设为 3。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeFromArgIndex</b></td>
        <td>integer</td>
        <td>
          与此参数对应的长度参数的位置。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>source</b></td>
        <td>string</td>
        <td>
          数据的来源。未指定时默认为函数参数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].selectors[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindex)</sup></sup>


KProbeSelector 根据 PID 和函数参数为 kprobe 选出函数调用。`MatchPIDs` 和 `MatchArgs` 的结果按逻辑与组合。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          显示在状态和指标中的可读选择器标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>macros</b></td>
        <td>[]string</td>
        <td>
          在 spec.selectorsMacros 中定义的宏名列表。宏中的过滤条件追加到选择器相应的过滤条件列表中。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexselectorsindexmatchactionsindex">matchActions</a></b></td>
        <td>[]object</td>
        <td>
          此选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexselectorsindexmatchargsindex">matchArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexselectorsindexmatchbinariesindex">matchBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexselectorsindexmatchcel">matchCEL</a></b></td>
        <td>object</td>
        <td>
          用于匹配的 CEL 表达式，可引用以下变量。
 argX（如 arg0）：X 是参数在 Args 数组中的索引。
 dataX：X 是数据在 Data 数组中的索引。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexselectorsindexmatchcapabilitiesindex">matchCapabilities</a></b></td>
        <td>[]object</td>
        <td>
          能力及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexselectorsindexmatchcapabilitychangesindex">matchCapabilityChanges</a></b></td>
        <td>[]object</td>
        <td>
          能力变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexselectorsindexmatchcmdargsindex">matchCmdArgs</a></b></td>
        <td>[]object</td>
        <td>
          命令行参数过滤条件列表。MatchCmdArgs 中各条件按逻辑与组合。索引从零开始，不计入 argv[0]。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexselectorsindexmatchdataindex">matchData</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchData 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexselectorsindexmatchnamespacechangesindex">matchNamespaceChanges</a></b></td>
        <td>[]object</td>
        <td>
          命名空间变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexselectorsindexmatchnamespacesindex">matchNamespaces</a></b></td>
        <td>[]object</td>
        <td>
          命名空间及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexselectorsindexmatchpidsindex">matchPIDs</a></b></td>
        <td>[]object</td>
        <td>
          进程 ID 过滤条件列表。MatchPIDs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexselectorsindexmatchparentbinariesindex">matchParentBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按父进程执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexselectorsindexmatchreturnactionsindex">matchReturnActions</a></b></td>
        <td>[]object</td>
        <td>
          MatchReturnArgs 选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexselectorsindexmatchreturnargsindex">matchReturnArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchReturnArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexselectorsindexmatchstatesindex">matchStates</a></b></td>
        <td>[]object</td>
        <td>
          待匹配的状态谓词。MatchStates 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexselectorsindexmatchusercallersindex">matchUserCallers</a></b></td>
        <td>[]object</td>
        <td>
          调用者过滤条件列表。MatchUserCallers 中各条件按逻辑与组合。仅 uprobe 支持。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexselectorsindexmatchworkloads">matchWorkloads</a></b></td>
        <td>object</td>
        <td>
          待匹配的工作负载。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].selectors[index].matchActions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexselectorsindexmatchactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].selectors[index].matchActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindexselectorsindexmatchactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].selectors[index].matchArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].selectors[index].matchBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].selectors[index].matchCEL
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindexselectorsindex)</sup></sup>


用于匹配的 CEL 表达式，可引用以下变量。
 `argX`（如 `arg0`）：`X` 是参数在 `Args` 数组中的索引。
 `dataX`：`X` 是数据在 `Data` 数组中的索引。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>expr</b></td>
        <td>string</td>
        <td>
          <br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].selectors[index].matchCapabilities[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].selectors[index].matchCapabilityChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].selectors[index].matchCmdArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的命令行参数位置。索引从零开始，不计入表示二进制文件的 argv[0]。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
            <i>最大值</i>: 31<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与命令行参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].selectors[index].matchData[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].selectors[index].matchNamespaceChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间类型，例如 Mnt、Pid。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].selectors[index].matchNamespaces[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>namespace</b></td>
        <td>enum</td>
        <td>
          命名空间选择器名称。<br/>
          <br/>
            <i>枚举</i>: Uts, Ipc, Mnt, Pid, PidForChildren, Net, Time, TimeForChildren, Cgroup, User<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间 ID。可用 host_ns 表示主机命名空间。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].selectors[index].matchPIDs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          PID 选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]integer</td>
        <td>
          要匹配的进程 ID。内核仅匹配前 4 项。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followForks</b></td>
        <td>boolean</td>
        <td>
          匹配指定 PID 的所有后代进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>isNamespacePID</b></td>
        <td>boolean</td>
        <td>
          所给 PID 是否为命名空间内的 PID。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].selectors[index].matchParentBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].selectors[index].matchReturnActions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexselectorsindexmatchreturnactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].selectors[index].matchReturnActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindexselectorsindexmatchreturnactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].selectors[index].matchReturnArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].selectors[index].matchStates[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要匹配的状态对象名称。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          <br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          与状态值比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].selectors[index].matchUserCallers[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>depth</b></td>
        <td>string</td>
        <td>
          Depth 表示被探测函数到调用者的距离。深度为 1 时匹配直接调用者，为 2 时匹配上一层调用者，以此类推。设为 "any" 时，匹配调用栈上最近的 15 个调用者中的任意一个。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>endRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>path</b></td>
        <td>string</td>
        <td>
          调用函数所在二进制文件的路径。未指定时，在探针路径所指的二进制文件中查找符号。调用函数与被探测函数分别位于不同的二进制文件时可使用该字段，例如探测共享库中的函数时。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>startRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可从二进制文件的符号表获取这两个值。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>symbol</b></td>
        <td>string</td>
        <td>
          调用函数在 Path 指定的二进制文件中的符号。未指定 Path 时，在探针路径所指的二进制文件中查找该符号。可指定本字段，也可指定 StartRange 和 EndRange 来匹配调用函数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].selectors[index].matchWorkloads
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindexselectorsindex)</sup></sup>


待匹配的工作负载。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexselectorsindexmatchworkloadscontainerselector">containerSelector</a></b></td>
        <td>object</td>
        <td>
          ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 name 字段。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexselectorsindexmatchworkloadshostselector">hostSelector</a></b></td>
        <td>object</td>
        <td>
          HostSelector 选出适用此策略的主机。目前只支持 ~（不选中任何主机）和 {}（选中所有主机）。<br/>
          <br/>
            <i>校验规则</i>:<li>!has(self.matchLabels) && !has(self.matchExpressions): hostSelector 必须为 null 或 {}。</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexselectorsindexmatchworkloadspodselector">podSelector</a></b></td>
        <td>object</td>
        <td>
          PodSelector 选出适用此策略的 Pod。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].selectors[index].matchWorkloads.containerSelector
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindexselectorsindexmatchworkloads)</sup></sup>


ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 `name` 字段。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexselectorsindexmatchworkloadscontainerselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].selectors[index].matchWorkloads.containerSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindexselectorsindexmatchworkloadscontainerselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].selectors[index].matchWorkloads.hostSelector
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindexselectorsindexmatchworkloads)</sup></sup>


HostSelector 选出适用此策略的主机。目前只支持 `~`（不选中任何主机）和 `{}`（选中所有主机）。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexselectorsindexmatchworkloadshostselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].selectors[index].matchWorkloads.hostSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindexselectorsindexmatchworkloadshostselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].selectors[index].matchWorkloads.podSelector
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindexselectorsindexmatchworkloads)</sup></sup>


PodSelector 选出适用此策略的 Pod。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspeckprobesindexselectorsindexmatchworkloadspodselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.kprobes[index].selectors[index].matchWorkloads.podSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeckprobesindexselectorsindexmatchworkloadspodselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lists[index]
<sup><sup>[↩ 上一级](#tracingpolicyspec)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          列表名称。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>pattern</b></td>
        <td>string</td>
        <td>
          generated 列表使用的模式。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          列表中各值的类型。<br/>
          <br/>
            <i>枚举</i>: syscalls, generated_syscalls, generated_ftrace<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>validated</b></td>
        <td>boolean</td>
        <td>
          列表是否通过校验。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          列表中的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index]
<sup><sup>[↩ 上一级](#tracingpolicyspec)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>hook</b></td>
        <td>string</td>
        <td>
          应用此 kprobe 规范的函数名。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindexargsindex">args</a></b></td>
        <td>[]object</td>
        <td>
          纳入追踪输出的函数参数列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>message</b></td>
        <td>string</td>
        <td>
          事件输出中用于说明事件的简短消息，最多 256 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindexselectorsindex">selectors</a></b></td>
        <td>[]object</td>
        <td>
          生成追踪输出前应用的选择器。各选择器按逻辑或组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>tags</b></td>
        <td>[]string</td>
        <td>
          对事件进行分类的标签，随事件一同输出。最多支持 16 个标签。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index].args[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeclsmhooksindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          参数的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          参数类型。<br/>
          <br/>
            <i>枚举</i>: auto, int, sint8, int8, uint8, sint16, int16, uint16, uint32, sint32, int32, ulong, uint64, size_t, long, sint64, int64, char_buf, char_iovec, skb, sock, sockaddr, socket, sockaddr_un, string, fd, file, filename, path, nop, bpf_attr, perf_event, bpf_map, user_namespace, capability, kiocb, iov_iter, cred, const_buf, load_info, module, syscall64, kernel_cap_t, cap_inheritable, cap_permitted, cap_effective, linux_binprm, data_loc, net_device, bpf_cmd, dentry, bpf_prog<br/>
            <i>默认值</i>: auto<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>btfType</b></td>
        <td>string</td>
        <td>
          解析时使用的初始类型。对于 kprobe 参数，Tetragon 在内核 BTF 中查找指定名称的结构体，将参数转换为该类型，再沿解析路径查找。对于 UprobeSpecs 和 UsdtSpecs，Tetragon 从 BTFPath 指定的 BTF 文件中查找类型。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfTypeModule</b></td>
        <td>string</td>
        <td>
          包含 BTFType 的内核模块。仅用于 kprobe 参数。该模块必须已经加载，并通过 /sys/kernel/btf 公开 BTF。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          在 JSON 中输出的标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>maxData</b></td>
        <td>boolean</td>
        <td>
          读取数据量上限（目前为 327360 字节）。此字段仅用于 char_buff 数据。设为 false（默认值）时，BPF 程序最多读取 4096 字节。在 5.4 及以上版本的内核中启用此标志后，Tetragon 最多可读取 327360 字节。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>resolve</b></td>
        <td>string</td>
        <td>
          解析指向指定属性的路径。<br/>
          <br/>
            <i>默认值</i>: <br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnCopy</b></td>
        <td>boolean</td>
        <td>
          此字段仅用于 char_buf 和 char_iovec 类型。所设参数在函数入口触发 kprobe 时可能尚未填充，因此要等到该符号的 kretprobe 触发时再读取。例如，传给 read(2) 的缓冲区要到 kretprobe 触发时才有内容。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeArgIndex</b></td>
        <td>integer</td>
        <td>
          已弃用，请改用 sizeFromArgIndex。指定与此参数对应的长度参数的位置，偏移量为 1。例如，索引为 2 时，sizeArgIndex 应设为 3。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeFromArgIndex</b></td>
        <td>integer</td>
        <td>
          与此参数对应的长度参数的位置。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>source</b></td>
        <td>string</td>
        <td>
          数据的来源。未指定时默认为函数参数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index].selectors[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeclsmhooksindex)</sup></sup>


KProbeSelector 根据 PID 和函数参数为 kprobe 选出函数调用。`MatchPIDs` 和 `MatchArgs` 的结果按逻辑与组合。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          显示在状态和指标中的可读选择器标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>macros</b></td>
        <td>[]string</td>
        <td>
          在 spec.selectorsMacros 中定义的宏名列表。宏中的过滤条件追加到选择器相应的过滤条件列表中。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindexselectorsindexmatchactionsindex">matchActions</a></b></td>
        <td>[]object</td>
        <td>
          此选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindexselectorsindexmatchargsindex">matchArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindexselectorsindexmatchbinariesindex">matchBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindexselectorsindexmatchcel">matchCEL</a></b></td>
        <td>object</td>
        <td>
          用于匹配的 CEL 表达式，可引用以下变量。
 argX（如 arg0）：X 是参数在 Args 数组中的索引。
 dataX：X 是数据在 Data 数组中的索引。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindexselectorsindexmatchcapabilitiesindex">matchCapabilities</a></b></td>
        <td>[]object</td>
        <td>
          能力及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindexselectorsindexmatchcapabilitychangesindex">matchCapabilityChanges</a></b></td>
        <td>[]object</td>
        <td>
          能力变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindexselectorsindexmatchcmdargsindex">matchCmdArgs</a></b></td>
        <td>[]object</td>
        <td>
          命令行参数过滤条件列表。MatchCmdArgs 中各条件按逻辑与组合。索引从零开始，不计入 argv[0]。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindexselectorsindexmatchdataindex">matchData</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchData 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindexselectorsindexmatchnamespacechangesindex">matchNamespaceChanges</a></b></td>
        <td>[]object</td>
        <td>
          命名空间变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindexselectorsindexmatchnamespacesindex">matchNamespaces</a></b></td>
        <td>[]object</td>
        <td>
          命名空间及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindexselectorsindexmatchpidsindex">matchPIDs</a></b></td>
        <td>[]object</td>
        <td>
          进程 ID 过滤条件列表。MatchPIDs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindexselectorsindexmatchparentbinariesindex">matchParentBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按父进程执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindexselectorsindexmatchreturnactionsindex">matchReturnActions</a></b></td>
        <td>[]object</td>
        <td>
          MatchReturnArgs 选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindexselectorsindexmatchreturnargsindex">matchReturnArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchReturnArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindexselectorsindexmatchstatesindex">matchStates</a></b></td>
        <td>[]object</td>
        <td>
          待匹配的状态谓词。MatchStates 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindexselectorsindexmatchusercallersindex">matchUserCallers</a></b></td>
        <td>[]object</td>
        <td>
          调用者过滤条件列表。MatchUserCallers 中各条件按逻辑与组合。仅 uprobe 支持。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindexselectorsindexmatchworkloads">matchWorkloads</a></b></td>
        <td>object</td>
        <td>
          待匹配的工作负载。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index].selectors[index].matchActions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindexselectorsindexmatchactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index].selectors[index].matchActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicyspeclsmhooksindexselectorsindexmatchactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index].selectors[index].matchArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index].selectors[index].matchBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index].selectors[index].matchCEL
<sup><sup>[↩ 上一级](#tracingpolicyspeclsmhooksindexselectorsindex)</sup></sup>


用于匹配的 CEL 表达式，可引用以下变量。
 `argX`（如 `arg0`）：`X` 是参数在 `Args` 数组中的索引。
 `dataX`：`X` 是数据在 `Data` 数组中的索引。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>expr</b></td>
        <td>string</td>
        <td>
          <br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index].selectors[index].matchCapabilities[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index].selectors[index].matchCapabilityChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index].selectors[index].matchCmdArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的命令行参数位置。索引从零开始，不计入表示二进制文件的 argv[0]。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
            <i>最大值</i>: 31<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与命令行参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index].selectors[index].matchData[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index].selectors[index].matchNamespaceChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间类型，例如 Mnt、Pid。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index].selectors[index].matchNamespaces[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>namespace</b></td>
        <td>enum</td>
        <td>
          命名空间选择器名称。<br/>
          <br/>
            <i>枚举</i>: Uts, Ipc, Mnt, Pid, PidForChildren, Net, Time, TimeForChildren, Cgroup, User<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间 ID。可用 host_ns 表示主机命名空间。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index].selectors[index].matchPIDs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          PID 选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]integer</td>
        <td>
          要匹配的进程 ID。内核仅匹配前 4 项。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followForks</b></td>
        <td>boolean</td>
        <td>
          匹配指定 PID 的所有后代进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>isNamespacePID</b></td>
        <td>boolean</td>
        <td>
          所给 PID 是否为命名空间内的 PID。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index].selectors[index].matchParentBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index].selectors[index].matchReturnActions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindexselectorsindexmatchreturnactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index].selectors[index].matchReturnActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicyspeclsmhooksindexselectorsindexmatchreturnactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index].selectors[index].matchReturnArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index].selectors[index].matchStates[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要匹配的状态对象名称。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          <br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          与状态值比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index].selectors[index].matchUserCallers[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>depth</b></td>
        <td>string</td>
        <td>
          Depth 表示被探测函数到调用者的距离。深度为 1 时匹配直接调用者，为 2 时匹配上一层调用者，以此类推。设为 "any" 时，匹配调用栈上最近的 15 个调用者中的任意一个。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>endRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>path</b></td>
        <td>string</td>
        <td>
          调用函数所在二进制文件的路径。未指定时，在探针路径所指的二进制文件中查找符号。调用函数与被探测函数分别位于不同的二进制文件时可使用该字段，例如探测共享库中的函数时。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>startRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可从二进制文件的符号表获取这两个值。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>symbol</b></td>
        <td>string</td>
        <td>
          调用函数在 Path 指定的二进制文件中的符号。未指定 Path 时，在探针路径所指的二进制文件中查找该符号。可指定本字段，也可指定 StartRange 和 EndRange 来匹配调用函数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index].selectors[index].matchWorkloads
<sup><sup>[↩ 上一级](#tracingpolicyspeclsmhooksindexselectorsindex)</sup></sup>


待匹配的工作负载。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindexselectorsindexmatchworkloadscontainerselector">containerSelector</a></b></td>
        <td>object</td>
        <td>
          ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 name 字段。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindexselectorsindexmatchworkloadshostselector">hostSelector</a></b></td>
        <td>object</td>
        <td>
          HostSelector 选出适用此策略的主机。目前只支持 ~（不选中任何主机）和 {}（选中所有主机）。<br/>
          <br/>
            <i>校验规则</i>:<li>!has(self.matchLabels) && !has(self.matchExpressions): hostSelector 必须为 null 或 {}。</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindexselectorsindexmatchworkloadspodselector">podSelector</a></b></td>
        <td>object</td>
        <td>
          PodSelector 选出适用此策略的 Pod。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index].selectors[index].matchWorkloads.containerSelector
<sup><sup>[↩ 上一级](#tracingpolicyspeclsmhooksindexselectorsindexmatchworkloads)</sup></sup>


ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 `name` 字段。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindexselectorsindexmatchworkloadscontainerselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index].selectors[index].matchWorkloads.containerSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeclsmhooksindexselectorsindexmatchworkloadscontainerselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index].selectors[index].matchWorkloads.hostSelector
<sup><sup>[↩ 上一级](#tracingpolicyspeclsmhooksindexselectorsindexmatchworkloads)</sup></sup>


HostSelector 选出适用此策略的主机。目前只支持 `~`（不选中任何主机）和 `{}`（选中所有主机）。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindexselectorsindexmatchworkloadshostselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index].selectors[index].matchWorkloads.hostSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeclsmhooksindexselectorsindexmatchworkloadshostselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index].selectors[index].matchWorkloads.podSelector
<sup><sup>[↩ 上一级](#tracingpolicyspeclsmhooksindexselectorsindexmatchworkloads)</sup></sup>


PodSelector 选出适用此策略的 Pod。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspeclsmhooksindexselectorsindexmatchworkloadspodselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.lsmhooks[index].selectors[index].matchWorkloads.podSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspeclsmhooksindexselectorsindexmatchworkloadspodselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.nodeSelector
<sup><sup>[↩ 上一级](#tracingpolicyspec)</sup></sup>


NodeSelector 根据标签选出加载此策略的节点。这些节点上的 Tetragon 代理负责加载策略。如果留空或未设置，所有节点都会加载该策略。`nodeSelector` 决定在哪些节点上加载策略，`hostSelector` 决定已加载的策略适用于哪些工作负载（主机或 Pod），且不影响节点是否加载策略。可用 `nodeSelector` 选择 GPU 节点、特定架构或操作系统的节点，或者金丝雀发布使用的节点池。可用 `hostSelector` 将已加载的策略限制在主机工作负载内。`nodeSelector` 支持任意 `matchLabels` 和 `matchExpressions`，`hostSelector` 则不支持。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspecnodeselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.nodeSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecnodeselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.options[index]
<sup><sup>[↩ 上一级](#tracingpolicyspec)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          选项名称。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          选项的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.podSelector
<sup><sup>[↩ 上一级](#tracingpolicyspec)</sup></sup>


PodSelector 选出适用此策略的 Pod。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspecpodselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.podSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecpodselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.selectorsMacros[key]
<sup><sup>[↩ 上一级](#tracingpolicyspec)</sup></sup>


KProbeSelector 根据 PID 和函数参数为 kprobe 选出函数调用。`MatchPIDs` 和 `MatchArgs` 的结果按逻辑与组合。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          显示在状态和指标中的可读选择器标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>macros</b></td>
        <td>[]string</td>
        <td>
          在 spec.selectorsMacros 中定义的宏名列表。宏中的过滤条件追加到选择器相应的过滤条件列表中。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecselectorsmacroskeymatchactionsindex">matchActions</a></b></td>
        <td>[]object</td>
        <td>
          此选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecselectorsmacroskeymatchargsindex">matchArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecselectorsmacroskeymatchbinariesindex">matchBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecselectorsmacroskeymatchcel">matchCEL</a></b></td>
        <td>object</td>
        <td>
          用于匹配的 CEL 表达式，可引用以下变量。
 argX（如 arg0）：X 是参数在 Args 数组中的索引。
 dataX：X 是数据在 Data 数组中的索引。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecselectorsmacroskeymatchcapabilitiesindex">matchCapabilities</a></b></td>
        <td>[]object</td>
        <td>
          能力及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecselectorsmacroskeymatchcapabilitychangesindex">matchCapabilityChanges</a></b></td>
        <td>[]object</td>
        <td>
          能力变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecselectorsmacroskeymatchcmdargsindex">matchCmdArgs</a></b></td>
        <td>[]object</td>
        <td>
          命令行参数过滤条件列表。MatchCmdArgs 中各条件按逻辑与组合。索引从零开始，不计入 argv[0]。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecselectorsmacroskeymatchdataindex">matchData</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchData 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecselectorsmacroskeymatchnamespacechangesindex">matchNamespaceChanges</a></b></td>
        <td>[]object</td>
        <td>
          命名空间变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecselectorsmacroskeymatchnamespacesindex">matchNamespaces</a></b></td>
        <td>[]object</td>
        <td>
          命名空间及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecselectorsmacroskeymatchpidsindex">matchPIDs</a></b></td>
        <td>[]object</td>
        <td>
          进程 ID 过滤条件列表。MatchPIDs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecselectorsmacroskeymatchparentbinariesindex">matchParentBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按父进程执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecselectorsmacroskeymatchreturnactionsindex">matchReturnActions</a></b></td>
        <td>[]object</td>
        <td>
          MatchReturnArgs 选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecselectorsmacroskeymatchreturnargsindex">matchReturnArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchReturnArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecselectorsmacroskeymatchstatesindex">matchStates</a></b></td>
        <td>[]object</td>
        <td>
          待匹配的状态谓词。MatchStates 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecselectorsmacroskeymatchusercallersindex">matchUserCallers</a></b></td>
        <td>[]object</td>
        <td>
          调用者过滤条件列表。MatchUserCallers 中各条件按逻辑与组合。仅 uprobe 支持。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecselectorsmacroskeymatchworkloads">matchWorkloads</a></b></td>
        <td>object</td>
        <td>
          待匹配的工作负载。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.selectorsMacros[key].matchActions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecselectorsmacroskeymatchactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.selectorsMacros[key].matchActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicyspecselectorsmacroskeymatchactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.selectorsMacros[key].matchArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.selectorsMacros[key].matchBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.selectorsMacros[key].matchCEL
<sup><sup>[↩ 上一级](#tracingpolicyspecselectorsmacroskey)</sup></sup>


用于匹配的 CEL 表达式，可引用以下变量。
 `argX`（如 `arg0`）：`X` 是参数在 `Args` 数组中的索引。
 `dataX`：`X` 是数据在 `Data` 数组中的索引。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>expr</b></td>
        <td>string</td>
        <td>
          <br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.selectorsMacros[key].matchCapabilities[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.selectorsMacros[key].matchCapabilityChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.selectorsMacros[key].matchCmdArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的命令行参数位置。索引从零开始，不计入表示二进制文件的 argv[0]。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
            <i>最大值</i>: 31<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与命令行参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.selectorsMacros[key].matchData[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.selectorsMacros[key].matchNamespaceChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间类型，例如 Mnt、Pid。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.selectorsMacros[key].matchNamespaces[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>namespace</b></td>
        <td>enum</td>
        <td>
          命名空间选择器名称。<br/>
          <br/>
            <i>枚举</i>: Uts, Ipc, Mnt, Pid, PidForChildren, Net, Time, TimeForChildren, Cgroup, User<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间 ID。可用 host_ns 表示主机命名空间。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.selectorsMacros[key].matchPIDs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          PID 选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]integer</td>
        <td>
          要匹配的进程 ID。内核仅匹配前 4 项。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followForks</b></td>
        <td>boolean</td>
        <td>
          匹配指定 PID 的所有后代进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>isNamespacePID</b></td>
        <td>boolean</td>
        <td>
          所给 PID 是否为命名空间内的 PID。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.selectorsMacros[key].matchParentBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.selectorsMacros[key].matchReturnActions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecselectorsmacroskeymatchreturnactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.selectorsMacros[key].matchReturnActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicyspecselectorsmacroskeymatchreturnactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.selectorsMacros[key].matchReturnArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.selectorsMacros[key].matchStates[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要匹配的状态对象名称。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          <br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          与状态值比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.selectorsMacros[key].matchUserCallers[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>depth</b></td>
        <td>string</td>
        <td>
          Depth 表示被探测函数到调用者的距离。深度为 1 时匹配直接调用者，为 2 时匹配上一层调用者，以此类推。设为 "any" 时，匹配调用栈上最近的 15 个调用者中的任意一个。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>endRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>path</b></td>
        <td>string</td>
        <td>
          调用函数所在二进制文件的路径。未指定时，在探针路径所指的二进制文件中查找符号。调用函数与被探测函数分别位于不同的二进制文件时可使用该字段，例如探测共享库中的函数时。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>startRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可从二进制文件的符号表获取这两个值。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>symbol</b></td>
        <td>string</td>
        <td>
          调用函数在 Path 指定的二进制文件中的符号。未指定 Path 时，在探针路径所指的二进制文件中查找该符号。可指定本字段，也可指定 StartRange 和 EndRange 来匹配调用函数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.selectorsMacros[key].matchWorkloads
<sup><sup>[↩ 上一级](#tracingpolicyspecselectorsmacroskey)</sup></sup>


待匹配的工作负载。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspecselectorsmacroskeymatchworkloadscontainerselector">containerSelector</a></b></td>
        <td>object</td>
        <td>
          ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 name 字段。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecselectorsmacroskeymatchworkloadshostselector">hostSelector</a></b></td>
        <td>object</td>
        <td>
          HostSelector 选出适用此策略的主机。目前只支持 ~（不选中任何主机）和 {}（选中所有主机）。<br/>
          <br/>
            <i>校验规则</i>:<li>!has(self.matchLabels) && !has(self.matchExpressions): hostSelector 必须为 null 或 {}。</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecselectorsmacroskeymatchworkloadspodselector">podSelector</a></b></td>
        <td>object</td>
        <td>
          PodSelector 选出适用此策略的 Pod。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.selectorsMacros[key].matchWorkloads.containerSelector
<sup><sup>[↩ 上一级](#tracingpolicyspecselectorsmacroskeymatchworkloads)</sup></sup>


ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 `name` 字段。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspecselectorsmacroskeymatchworkloadscontainerselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.selectorsMacros[key].matchWorkloads.containerSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecselectorsmacroskeymatchworkloadscontainerselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.selectorsMacros[key].matchWorkloads.hostSelector
<sup><sup>[↩ 上一级](#tracingpolicyspecselectorsmacroskeymatchworkloads)</sup></sup>


HostSelector 选出适用此策略的主机。目前只支持 `~`（不选中任何主机）和 `{}`（选中所有主机）。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspecselectorsmacroskeymatchworkloadshostselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.selectorsMacros[key].matchWorkloads.hostSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecselectorsmacroskeymatchworkloadshostselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.selectorsMacros[key].matchWorkloads.podSelector
<sup><sup>[↩ 上一级](#tracingpolicyspecselectorsmacroskeymatchworkloads)</sup></sup>


PodSelector 选出适用此策略的 Pod。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspecselectorsmacroskeymatchworkloadspodselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.selectorsMacros[key].matchWorkloads.podSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecselectorsmacroskeymatchworkloadspodselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.state[index]
<sup><sup>[↩ 上一级](#tracingpolicyspec)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          状态对象的名称。在策略的其他位置可用此名称引用状态。状态值可以存储 u64 类型的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index]
<sup><sup>[↩ 上一级](#tracingpolicyspec)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>event</b></td>
        <td>string</td>
        <td>
          追踪点事件。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>subsystem</b></td>
        <td>string</td>
        <td>
          追踪点子系统。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspectracepointsindexargsindex">args</a></b></td>
        <td>[]object</td>
        <td>
          纳入追踪输出的函数参数列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>message</b></td>
        <td>string</td>
        <td>
          事件输出中用于说明事件的简短消息，最多 256 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>raw</b></td>
        <td>boolean</td>
        <td>
          启用原始追踪点参数。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspectracepointsindexselectorsindex">selectors</a></b></td>
        <td>[]object</td>
        <td>
          生成追踪输出前应用的选择器。各选择器按逻辑或组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>tags</b></td>
        <td>[]string</td>
        <td>
          对事件进行分类的标签，随事件一同输出。最多支持 16 个标签。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index].args[index]
<sup><sup>[↩ 上一级](#tracingpolicyspectracepointsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          参数的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          参数类型。<br/>
          <br/>
            <i>枚举</i>: auto, int, sint8, int8, uint8, sint16, int16, uint16, uint32, sint32, int32, ulong, uint64, size_t, long, sint64, int64, char_buf, char_iovec, skb, sock, sockaddr, socket, sockaddr_un, string, fd, file, filename, path, nop, bpf_attr, perf_event, bpf_map, user_namespace, capability, kiocb, iov_iter, cred, const_buf, load_info, module, syscall64, kernel_cap_t, cap_inheritable, cap_permitted, cap_effective, linux_binprm, data_loc, net_device, bpf_cmd, dentry, bpf_prog<br/>
            <i>默认值</i>: auto<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>btfType</b></td>
        <td>string</td>
        <td>
          解析时使用的初始类型。对于 kprobe 参数，Tetragon 在内核 BTF 中查找指定名称的结构体，将参数转换为该类型，再沿解析路径查找。对于 UprobeSpecs 和 UsdtSpecs，Tetragon 从 BTFPath 指定的 BTF 文件中查找类型。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfTypeModule</b></td>
        <td>string</td>
        <td>
          包含 BTFType 的内核模块。仅用于 kprobe 参数。该模块必须已经加载，并通过 /sys/kernel/btf 公开 BTF。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          在 JSON 中输出的标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>maxData</b></td>
        <td>boolean</td>
        <td>
          读取数据量上限（目前为 327360 字节）。此字段仅用于 char_buff 数据。设为 false（默认值）时，BPF 程序最多读取 4096 字节。在 5.4 及以上版本的内核中启用此标志后，Tetragon 最多可读取 327360 字节。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>resolve</b></td>
        <td>string</td>
        <td>
          解析指向指定属性的路径。<br/>
          <br/>
            <i>默认值</i>: <br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnCopy</b></td>
        <td>boolean</td>
        <td>
          此字段仅用于 char_buf 和 char_iovec 类型。所设参数在函数入口触发 kprobe 时可能尚未填充，因此要等到该符号的 kretprobe 触发时再读取。例如，传给 read(2) 的缓冲区要到 kretprobe 触发时才有内容。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeArgIndex</b></td>
        <td>integer</td>
        <td>
          已弃用，请改用 sizeFromArgIndex。指定与此参数对应的长度参数的位置，偏移量为 1。例如，索引为 2 时，sizeArgIndex 应设为 3。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeFromArgIndex</b></td>
        <td>integer</td>
        <td>
          与此参数对应的长度参数的位置。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>source</b></td>
        <td>string</td>
        <td>
          数据的来源。未指定时默认为函数参数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index].selectors[index]
<sup><sup>[↩ 上一级](#tracingpolicyspectracepointsindex)</sup></sup>


KProbeSelector 根据 PID 和函数参数为 kprobe 选出函数调用。`MatchPIDs` 和 `MatchArgs` 的结果按逻辑与组合。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          显示在状态和指标中的可读选择器标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>macros</b></td>
        <td>[]string</td>
        <td>
          在 spec.selectorsMacros 中定义的宏名列表。宏中的过滤条件追加到选择器相应的过滤条件列表中。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspectracepointsindexselectorsindexmatchactionsindex">matchActions</a></b></td>
        <td>[]object</td>
        <td>
          此选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspectracepointsindexselectorsindexmatchargsindex">matchArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspectracepointsindexselectorsindexmatchbinariesindex">matchBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspectracepointsindexselectorsindexmatchcel">matchCEL</a></b></td>
        <td>object</td>
        <td>
          用于匹配的 CEL 表达式，可引用以下变量。
 argX（如 arg0）：X 是参数在 Args 数组中的索引。
 dataX：X 是数据在 Data 数组中的索引。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspectracepointsindexselectorsindexmatchcapabilitiesindex">matchCapabilities</a></b></td>
        <td>[]object</td>
        <td>
          能力及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspectracepointsindexselectorsindexmatchcapabilitychangesindex">matchCapabilityChanges</a></b></td>
        <td>[]object</td>
        <td>
          能力变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspectracepointsindexselectorsindexmatchcmdargsindex">matchCmdArgs</a></b></td>
        <td>[]object</td>
        <td>
          命令行参数过滤条件列表。MatchCmdArgs 中各条件按逻辑与组合。索引从零开始，不计入 argv[0]。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspectracepointsindexselectorsindexmatchdataindex">matchData</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchData 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspectracepointsindexselectorsindexmatchnamespacechangesindex">matchNamespaceChanges</a></b></td>
        <td>[]object</td>
        <td>
          命名空间变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspectracepointsindexselectorsindexmatchnamespacesindex">matchNamespaces</a></b></td>
        <td>[]object</td>
        <td>
          命名空间及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspectracepointsindexselectorsindexmatchpidsindex">matchPIDs</a></b></td>
        <td>[]object</td>
        <td>
          进程 ID 过滤条件列表。MatchPIDs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspectracepointsindexselectorsindexmatchparentbinariesindex">matchParentBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按父进程执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspectracepointsindexselectorsindexmatchreturnactionsindex">matchReturnActions</a></b></td>
        <td>[]object</td>
        <td>
          MatchReturnArgs 选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspectracepointsindexselectorsindexmatchreturnargsindex">matchReturnArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchReturnArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspectracepointsindexselectorsindexmatchstatesindex">matchStates</a></b></td>
        <td>[]object</td>
        <td>
          待匹配的状态谓词。MatchStates 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspectracepointsindexselectorsindexmatchusercallersindex">matchUserCallers</a></b></td>
        <td>[]object</td>
        <td>
          调用者过滤条件列表。MatchUserCallers 中各条件按逻辑与组合。仅 uprobe 支持。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspectracepointsindexselectorsindexmatchworkloads">matchWorkloads</a></b></td>
        <td>object</td>
        <td>
          待匹配的工作负载。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index].selectors[index].matchActions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspectracepointsindexselectorsindexmatchactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index].selectors[index].matchActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicyspectracepointsindexselectorsindexmatchactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index].selectors[index].matchArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index].selectors[index].matchBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicyspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index].selectors[index].matchCEL
<sup><sup>[↩ 上一级](#tracingpolicyspectracepointsindexselectorsindex)</sup></sup>


用于匹配的 CEL 表达式，可引用以下变量。
 `argX`（如 `arg0`）：`X` 是参数在 `Args` 数组中的索引。
 `dataX`：`X` 是数据在 `Data` 数组中的索引。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>expr</b></td>
        <td>string</td>
        <td>
          <br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index].selectors[index].matchCapabilities[index]
<sup><sup>[↩ 上一级](#tracingpolicyspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index].selectors[index].matchCapabilityChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicyspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index].selectors[index].matchCmdArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的命令行参数位置。索引从零开始，不计入表示二进制文件的 argv[0]。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
            <i>最大值</i>: 31<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与命令行参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index].selectors[index].matchData[index]
<sup><sup>[↩ 上一级](#tracingpolicyspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index].selectors[index].matchNamespaceChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicyspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间类型，例如 Mnt、Pid。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index].selectors[index].matchNamespaces[index]
<sup><sup>[↩ 上一级](#tracingpolicyspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>namespace</b></td>
        <td>enum</td>
        <td>
          命名空间选择器名称。<br/>
          <br/>
            <i>枚举</i>: Uts, Ipc, Mnt, Pid, PidForChildren, Net, Time, TimeForChildren, Cgroup, User<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间 ID。可用 host_ns 表示主机命名空间。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index].selectors[index].matchPIDs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          PID 选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]integer</td>
        <td>
          要匹配的进程 ID。内核仅匹配前 4 项。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followForks</b></td>
        <td>boolean</td>
        <td>
          匹配指定 PID 的所有后代进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>isNamespacePID</b></td>
        <td>boolean</td>
        <td>
          所给 PID 是否为命名空间内的 PID。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index].selectors[index].matchParentBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicyspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index].selectors[index].matchReturnActions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspectracepointsindexselectorsindexmatchreturnactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index].selectors[index].matchReturnActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicyspectracepointsindexselectorsindexmatchreturnactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index].selectors[index].matchReturnArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index].selectors[index].matchStates[index]
<sup><sup>[↩ 上一级](#tracingpolicyspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要匹配的状态对象名称。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          <br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          与状态值比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index].selectors[index].matchUserCallers[index]
<sup><sup>[↩ 上一级](#tracingpolicyspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>depth</b></td>
        <td>string</td>
        <td>
          Depth 表示被探测函数到调用者的距离。深度为 1 时匹配直接调用者，为 2 时匹配上一层调用者，以此类推。设为 "any" 时，匹配调用栈上最近的 15 个调用者中的任意一个。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>endRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>path</b></td>
        <td>string</td>
        <td>
          调用函数所在二进制文件的路径。未指定时，在探针路径所指的二进制文件中查找符号。调用函数与被探测函数分别位于不同的二进制文件时可使用该字段，例如探测共享库中的函数时。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>startRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可从二进制文件的符号表获取这两个值。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>symbol</b></td>
        <td>string</td>
        <td>
          调用函数在 Path 指定的二进制文件中的符号。未指定 Path 时，在探针路径所指的二进制文件中查找该符号。可指定本字段，也可指定 StartRange 和 EndRange 来匹配调用函数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index].selectors[index].matchWorkloads
<sup><sup>[↩ 上一级](#tracingpolicyspectracepointsindexselectorsindex)</sup></sup>


待匹配的工作负载。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspectracepointsindexselectorsindexmatchworkloadscontainerselector">containerSelector</a></b></td>
        <td>object</td>
        <td>
          ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 name 字段。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspectracepointsindexselectorsindexmatchworkloadshostselector">hostSelector</a></b></td>
        <td>object</td>
        <td>
          HostSelector 选出适用此策略的主机。目前只支持 ~（不选中任何主机）和 {}（选中所有主机）。<br/>
          <br/>
            <i>校验规则</i>:<li>!has(self.matchLabels) && !has(self.matchExpressions): hostSelector 必须为 null 或 {}。</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspectracepointsindexselectorsindexmatchworkloadspodselector">podSelector</a></b></td>
        <td>object</td>
        <td>
          PodSelector 选出适用此策略的 Pod。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index].selectors[index].matchWorkloads.containerSelector
<sup><sup>[↩ 上一级](#tracingpolicyspectracepointsindexselectorsindexmatchworkloads)</sup></sup>


ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 `name` 字段。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspectracepointsindexselectorsindexmatchworkloadscontainerselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index].selectors[index].matchWorkloads.containerSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspectracepointsindexselectorsindexmatchworkloadscontainerselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index].selectors[index].matchWorkloads.hostSelector
<sup><sup>[↩ 上一级](#tracingpolicyspectracepointsindexselectorsindexmatchworkloads)</sup></sup>


HostSelector 选出适用此策略的主机。目前只支持 `~`（不选中任何主机）和 `{}`（选中所有主机）。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspectracepointsindexselectorsindexmatchworkloadshostselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index].selectors[index].matchWorkloads.hostSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspectracepointsindexselectorsindexmatchworkloadshostselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index].selectors[index].matchWorkloads.podSelector
<sup><sup>[↩ 上一级](#tracingpolicyspectracepointsindexselectorsindexmatchworkloads)</sup></sup>


PodSelector 选出适用此策略的 Pod。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspectracepointsindexselectorsindexmatchworkloadspodselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.tracepoints[index].selectors[index].matchWorkloads.podSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspectracepointsindexselectorsindexmatchworkloadspodselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index]
<sup><sup>[↩ 上一级](#tracingpolicyspec)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>path</b></td>
        <td>string</td>
        <td>
          被追踪的二进制文件名称。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>addrs</b></td>
        <td>[]integer</td>
        <td>
          要追踪的地址列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexargsindex">args</a></b></td>
        <td>[]object</td>
        <td>
          纳入追踪输出的函数参数列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>binaryDigests</b></td>
        <td>[]string</td>
        <td>
          BinaryDigests 指定被追踪二进制文件的一组摘要。仅在文件摘要与其中一项匹配时，才安装 uprobe 或挂钩。可在 Tetragon 的追踪策略状态 API 中查看各挂钩的状态，确认是否已挂载。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfPath</b></td>
        <td>string</td>
        <td>
          被追踪二进制文件的 BTF 文件路径。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexdataindex">data</a></b></td>
        <td>[]object</td>
        <td>
          纳入追踪输出的数据列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexignore">ignore</a></b></td>
        <td>object</td>
        <td>
          忽略此 uprobe 的条件。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>message</b></td>
        <td>string</td>
        <td>
          事件输出中用于说明事件的简短消息，最多 256 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>offsets</b></td>
        <td>[]integer</td>
        <td>
          要追踪的偏移量列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>refCtrOffsets</b></td>
        <td>[]integer</td>
        <td>
          要追踪的 ref_ctr_offsets 列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>return</b></td>
        <td>boolean</td>
        <td>
          是否采集被追踪函数的返回值。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexreturnarg">returnArg</a></b></td>
        <td>object</td>
        <td>
          纳入追踪输出的返回值参数。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexselectorsindex">selectors</a></b></td>
        <td>[]object</td>
        <td>
          生成追踪输出前应用的选择器。各选择器按逻辑或组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>symbols</b></td>
        <td>[]string</td>
        <td>
          要追踪的符号列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>tags</b></td>
        <td>[]string</td>
        <td>
          对事件进行分类的标签，随事件一同输出。最多支持 16 个标签。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].args[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          参数的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          参数类型。<br/>
          <br/>
            <i>枚举</i>: auto, int, sint8, int8, uint8, sint16, int16, uint16, uint32, sint32, int32, ulong, uint64, size_t, long, sint64, int64, char_buf, char_iovec, skb, sock, sockaddr, socket, sockaddr_un, string, fd, file, filename, path, nop, bpf_attr, perf_event, bpf_map, user_namespace, capability, kiocb, iov_iter, cred, const_buf, load_info, module, syscall64, kernel_cap_t, cap_inheritable, cap_permitted, cap_effective, linux_binprm, data_loc, net_device, bpf_cmd, dentry, bpf_prog<br/>
            <i>默认值</i>: auto<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>btfType</b></td>
        <td>string</td>
        <td>
          解析时使用的初始类型。对于 kprobe 参数，Tetragon 在内核 BTF 中查找指定名称的结构体，将参数转换为该类型，再沿解析路径查找。对于 UprobeSpecs 和 UsdtSpecs，Tetragon 从 BTFPath 指定的 BTF 文件中查找类型。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfTypeModule</b></td>
        <td>string</td>
        <td>
          包含 BTFType 的内核模块。仅用于 kprobe 参数。该模块必须已经加载，并通过 /sys/kernel/btf 公开 BTF。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          在 JSON 中输出的标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>maxData</b></td>
        <td>boolean</td>
        <td>
          读取数据量上限（目前为 327360 字节）。此字段仅用于 char_buff 数据。设为 false（默认值）时，BPF 程序最多读取 4096 字节。在 5.4 及以上版本的内核中启用此标志后，Tetragon 最多可读取 327360 字节。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>resolve</b></td>
        <td>string</td>
        <td>
          解析指向指定属性的路径。<br/>
          <br/>
            <i>默认值</i>: <br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnCopy</b></td>
        <td>boolean</td>
        <td>
          此字段仅用于 char_buf 和 char_iovec 类型。所设参数在函数入口触发 kprobe 时可能尚未填充，因此要等到该符号的 kretprobe 触发时再读取。例如，传给 read(2) 的缓冲区要到 kretprobe 触发时才有内容。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeArgIndex</b></td>
        <td>integer</td>
        <td>
          已弃用，请改用 sizeFromArgIndex。指定与此参数对应的长度参数的位置，偏移量为 1。例如，索引为 2 时，sizeArgIndex 应设为 3。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeFromArgIndex</b></td>
        <td>integer</td>
        <td>
          与此参数对应的长度参数的位置。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>source</b></td>
        <td>string</td>
        <td>
          数据的来源。未指定时默认为函数参数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].data[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          参数的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          参数类型。<br/>
          <br/>
            <i>枚举</i>: auto, int, sint8, int8, uint8, sint16, int16, uint16, uint32, sint32, int32, ulong, uint64, size_t, long, sint64, int64, char_buf, char_iovec, skb, sock, sockaddr, socket, sockaddr_un, string, fd, file, filename, path, nop, bpf_attr, perf_event, bpf_map, user_namespace, capability, kiocb, iov_iter, cred, const_buf, load_info, module, syscall64, kernel_cap_t, cap_inheritable, cap_permitted, cap_effective, linux_binprm, data_loc, net_device, bpf_cmd, dentry, bpf_prog<br/>
            <i>默认值</i>: auto<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>btfType</b></td>
        <td>string</td>
        <td>
          解析时使用的初始类型。对于 kprobe 参数，Tetragon 在内核 BTF 中查找指定名称的结构体，将参数转换为该类型，再沿解析路径查找。对于 UprobeSpecs 和 UsdtSpecs，Tetragon 从 BTFPath 指定的 BTF 文件中查找类型。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfTypeModule</b></td>
        <td>string</td>
        <td>
          包含 BTFType 的内核模块。仅用于 kprobe 参数。该模块必须已经加载，并通过 /sys/kernel/btf 公开 BTF。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          在 JSON 中输出的标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>maxData</b></td>
        <td>boolean</td>
        <td>
          读取数据量上限（目前为 327360 字节）。此字段仅用于 char_buff 数据。设为 false（默认值）时，BPF 程序最多读取 4096 字节。在 5.4 及以上版本的内核中启用此标志后，Tetragon 最多可读取 327360 字节。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>resolve</b></td>
        <td>string</td>
        <td>
          解析指向指定属性的路径。<br/>
          <br/>
            <i>默认值</i>: <br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnCopy</b></td>
        <td>boolean</td>
        <td>
          此字段仅用于 char_buf 和 char_iovec 类型。所设参数在函数入口触发 kprobe 时可能尚未填充，因此要等到该符号的 kretprobe 触发时再读取。例如，传给 read(2) 的缓冲区要到 kretprobe 触发时才有内容。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeArgIndex</b></td>
        <td>integer</td>
        <td>
          已弃用，请改用 sizeFromArgIndex。指定与此参数对应的长度参数的位置，偏移量为 1。例如，索引为 2 时，sizeArgIndex 应设为 3。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeFromArgIndex</b></td>
        <td>integer</td>
        <td>
          与此参数对应的长度参数的位置。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>source</b></td>
        <td>string</td>
        <td>
          数据的来源。未指定时默认为函数参数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].ignore
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindex)</sup></sup>


忽略此 uprobe 的条件。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>digestVerificationFailure</b></td>
        <td>boolean</td>
        <td>
          被追踪的二进制文件摘要校验失败时，忽略该 uprobe。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].returnArg
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindex)</sup></sup>


纳入追踪输出的返回值参数。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          参数的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          参数类型。<br/>
          <br/>
            <i>枚举</i>: auto, int, sint8, int8, uint8, sint16, int16, uint16, uint32, sint32, int32, ulong, uint64, size_t, long, sint64, int64, char_buf, char_iovec, skb, sock, sockaddr, socket, sockaddr_un, string, fd, file, filename, path, nop, bpf_attr, perf_event, bpf_map, user_namespace, capability, kiocb, iov_iter, cred, const_buf, load_info, module, syscall64, kernel_cap_t, cap_inheritable, cap_permitted, cap_effective, linux_binprm, data_loc, net_device, bpf_cmd, dentry, bpf_prog<br/>
            <i>默认值</i>: auto<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>btfType</b></td>
        <td>string</td>
        <td>
          解析时使用的初始类型。对于 kprobe 参数，Tetragon 在内核 BTF 中查找指定名称的结构体，将参数转换为该类型，再沿解析路径查找。对于 UprobeSpecs 和 UsdtSpecs，Tetragon 从 BTFPath 指定的 BTF 文件中查找类型。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfTypeModule</b></td>
        <td>string</td>
        <td>
          包含 BTFType 的内核模块。仅用于 kprobe 参数。该模块必须已经加载，并通过 /sys/kernel/btf 公开 BTF。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          在 JSON 中输出的标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>maxData</b></td>
        <td>boolean</td>
        <td>
          读取数据量上限（目前为 327360 字节）。此字段仅用于 char_buff 数据。设为 false（默认值）时，BPF 程序最多读取 4096 字节。在 5.4 及以上版本的内核中启用此标志后，Tetragon 最多可读取 327360 字节。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>resolve</b></td>
        <td>string</td>
        <td>
          解析指向指定属性的路径。<br/>
          <br/>
            <i>默认值</i>: <br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnCopy</b></td>
        <td>boolean</td>
        <td>
          此字段仅用于 char_buf 和 char_iovec 类型。所设参数在函数入口触发 kprobe 时可能尚未填充，因此要等到该符号的 kretprobe 触发时再读取。例如，传给 read(2) 的缓冲区要到 kretprobe 触发时才有内容。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeArgIndex</b></td>
        <td>integer</td>
        <td>
          已弃用，请改用 sizeFromArgIndex。指定与此参数对应的长度参数的位置，偏移量为 1。例如，索引为 2 时，sizeArgIndex 应设为 3。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeFromArgIndex</b></td>
        <td>integer</td>
        <td>
          与此参数对应的长度参数的位置。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>source</b></td>
        <td>string</td>
        <td>
          数据的来源。未指定时默认为函数参数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].selectors[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindex)</sup></sup>


KProbeSelector 根据 PID 和函数参数为 kprobe 选出函数调用。`MatchPIDs` 和 `MatchArgs` 的结果按逻辑与组合。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          显示在状态和指标中的可读选择器标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>macros</b></td>
        <td>[]string</td>
        <td>
          在 spec.selectorsMacros 中定义的宏名列表。宏中的过滤条件追加到选择器相应的过滤条件列表中。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexselectorsindexmatchactionsindex">matchActions</a></b></td>
        <td>[]object</td>
        <td>
          此选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexselectorsindexmatchargsindex">matchArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexselectorsindexmatchbinariesindex">matchBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexselectorsindexmatchcel">matchCEL</a></b></td>
        <td>object</td>
        <td>
          用于匹配的 CEL 表达式，可引用以下变量。
 argX（如 arg0）：X 是参数在 Args 数组中的索引。
 dataX：X 是数据在 Data 数组中的索引。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexselectorsindexmatchcapabilitiesindex">matchCapabilities</a></b></td>
        <td>[]object</td>
        <td>
          能力及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexselectorsindexmatchcapabilitychangesindex">matchCapabilityChanges</a></b></td>
        <td>[]object</td>
        <td>
          能力变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexselectorsindexmatchcmdargsindex">matchCmdArgs</a></b></td>
        <td>[]object</td>
        <td>
          命令行参数过滤条件列表。MatchCmdArgs 中各条件按逻辑与组合。索引从零开始，不计入 argv[0]。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexselectorsindexmatchdataindex">matchData</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchData 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexselectorsindexmatchnamespacechangesindex">matchNamespaceChanges</a></b></td>
        <td>[]object</td>
        <td>
          命名空间变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexselectorsindexmatchnamespacesindex">matchNamespaces</a></b></td>
        <td>[]object</td>
        <td>
          命名空间及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexselectorsindexmatchpidsindex">matchPIDs</a></b></td>
        <td>[]object</td>
        <td>
          进程 ID 过滤条件列表。MatchPIDs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexselectorsindexmatchparentbinariesindex">matchParentBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按父进程执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexselectorsindexmatchreturnactionsindex">matchReturnActions</a></b></td>
        <td>[]object</td>
        <td>
          MatchReturnArgs 选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexselectorsindexmatchreturnargsindex">matchReturnArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchReturnArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexselectorsindexmatchstatesindex">matchStates</a></b></td>
        <td>[]object</td>
        <td>
          待匹配的状态谓词。MatchStates 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexselectorsindexmatchusercallersindex">matchUserCallers</a></b></td>
        <td>[]object</td>
        <td>
          调用者过滤条件列表。MatchUserCallers 中各条件按逻辑与组合。仅 uprobe 支持。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexselectorsindexmatchworkloads">matchWorkloads</a></b></td>
        <td>object</td>
        <td>
          待匹配的工作负载。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].selectors[index].matchActions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexselectorsindexmatchactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].selectors[index].matchActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindexselectorsindexmatchactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].selectors[index].matchArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].selectors[index].matchBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].selectors[index].matchCEL
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindexselectorsindex)</sup></sup>


用于匹配的 CEL 表达式，可引用以下变量。
 `argX`（如 `arg0`）：`X` 是参数在 `Args` 数组中的索引。
 `dataX`：`X` 是数据在 `Data` 数组中的索引。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>expr</b></td>
        <td>string</td>
        <td>
          <br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].selectors[index].matchCapabilities[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].selectors[index].matchCapabilityChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].selectors[index].matchCmdArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的命令行参数位置。索引从零开始，不计入表示二进制文件的 argv[0]。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
            <i>最大值</i>: 31<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与命令行参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].selectors[index].matchData[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].selectors[index].matchNamespaceChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间类型，例如 Mnt、Pid。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].selectors[index].matchNamespaces[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>namespace</b></td>
        <td>enum</td>
        <td>
          命名空间选择器名称。<br/>
          <br/>
            <i>枚举</i>: Uts, Ipc, Mnt, Pid, PidForChildren, Net, Time, TimeForChildren, Cgroup, User<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间 ID。可用 host_ns 表示主机命名空间。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].selectors[index].matchPIDs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          PID 选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]integer</td>
        <td>
          要匹配的进程 ID。内核仅匹配前 4 项。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followForks</b></td>
        <td>boolean</td>
        <td>
          匹配指定 PID 的所有后代进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>isNamespacePID</b></td>
        <td>boolean</td>
        <td>
          所给 PID 是否为命名空间内的 PID。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].selectors[index].matchParentBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].selectors[index].matchReturnActions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexselectorsindexmatchreturnactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].selectors[index].matchReturnActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindexselectorsindexmatchreturnactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].selectors[index].matchReturnArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].selectors[index].matchStates[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要匹配的状态对象名称。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          <br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          与状态值比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].selectors[index].matchUserCallers[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>depth</b></td>
        <td>string</td>
        <td>
          Depth 表示被探测函数到调用者的距离。深度为 1 时匹配直接调用者，为 2 时匹配上一层调用者，以此类推。设为 "any" 时，匹配调用栈上最近的 15 个调用者中的任意一个。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>endRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>path</b></td>
        <td>string</td>
        <td>
          调用函数所在二进制文件的路径。未指定时，在探针路径所指的二进制文件中查找符号。调用函数与被探测函数分别位于不同的二进制文件时可使用该字段，例如探测共享库中的函数时。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>startRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可从二进制文件的符号表获取这两个值。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>symbol</b></td>
        <td>string</td>
        <td>
          调用函数在 Path 指定的二进制文件中的符号。未指定 Path 时，在探针路径所指的二进制文件中查找该符号。可指定本字段，也可指定 StartRange 和 EndRange 来匹配调用函数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].selectors[index].matchWorkloads
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindexselectorsindex)</sup></sup>


待匹配的工作负载。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexselectorsindexmatchworkloadscontainerselector">containerSelector</a></b></td>
        <td>object</td>
        <td>
          ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 name 字段。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexselectorsindexmatchworkloadshostselector">hostSelector</a></b></td>
        <td>object</td>
        <td>
          HostSelector 选出适用此策略的主机。目前只支持 ~（不选中任何主机）和 {}（选中所有主机）。<br/>
          <br/>
            <i>校验规则</i>:<li>!has(self.matchLabels) && !has(self.matchExpressions): hostSelector 必须为 null 或 {}。</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexselectorsindexmatchworkloadspodselector">podSelector</a></b></td>
        <td>object</td>
        <td>
          PodSelector 选出适用此策略的 Pod。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].selectors[index].matchWorkloads.containerSelector
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindexselectorsindexmatchworkloads)</sup></sup>


ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 `name` 字段。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexselectorsindexmatchworkloadscontainerselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].selectors[index].matchWorkloads.containerSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindexselectorsindexmatchworkloadscontainerselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].selectors[index].matchWorkloads.hostSelector
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindexselectorsindexmatchworkloads)</sup></sup>


HostSelector 选出适用此策略的主机。目前只支持 `~`（不选中任何主机）和 `{}`（选中所有主机）。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexselectorsindexmatchworkloadshostselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].selectors[index].matchWorkloads.hostSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindexselectorsindexmatchworkloadshostselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].selectors[index].matchWorkloads.podSelector
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindexselectorsindexmatchworkloads)</sup></sup>


PodSelector 选出适用此策略的 Pod。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspecuprobesindexselectorsindexmatchworkloadspodselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.uprobes[index].selectors[index].matchWorkloads.podSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecuprobesindexselectorsindexmatchworkloadspodselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index]
<sup><sup>[↩ 上一级](#tracingpolicyspec)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          USDT 名称。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>path</b></td>
        <td>string</td>
        <td>
          被追踪的二进制文件名称。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>provider</b></td>
        <td>string</td>
        <td>
          USDT 提供程序名称。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecusdtsindexargsindex">args</a></b></td>
        <td>[]object</td>
        <td>
          纳入追踪输出的函数参数列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfPath</b></td>
        <td>string</td>
        <td>
          被追踪二进制文件的 BTF 文件路径。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>message</b></td>
        <td>string</td>
        <td>
          事件输出中用于说明事件的简短消息，最多 256 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecusdtsindexselectorsindex">selectors</a></b></td>
        <td>[]object</td>
        <td>
          生成追踪输出前应用的选择器。各选择器按逻辑或组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>tags</b></td>
        <td>[]string</td>
        <td>
          对事件进行分类的标签，随事件一同输出。最多支持 16 个标签。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index].args[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecusdtsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          参数的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          参数类型。<br/>
          <br/>
            <i>枚举</i>: auto, int, sint8, int8, uint8, sint16, int16, uint16, uint32, sint32, int32, ulong, uint64, size_t, long, sint64, int64, char_buf, char_iovec, skb, sock, sockaddr, socket, sockaddr_un, string, fd, file, filename, path, nop, bpf_attr, perf_event, bpf_map, user_namespace, capability, kiocb, iov_iter, cred, const_buf, load_info, module, syscall64, kernel_cap_t, cap_inheritable, cap_permitted, cap_effective, linux_binprm, data_loc, net_device, bpf_cmd, dentry, bpf_prog<br/>
            <i>默认值</i>: auto<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>btfType</b></td>
        <td>string</td>
        <td>
          解析时使用的初始类型。对于 kprobe 参数，Tetragon 在内核 BTF 中查找指定名称的结构体，将参数转换为该类型，再沿解析路径查找。对于 UprobeSpecs 和 UsdtSpecs，Tetragon 从 BTFPath 指定的 BTF 文件中查找类型。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfTypeModule</b></td>
        <td>string</td>
        <td>
          包含 BTFType 的内核模块。仅用于 kprobe 参数。该模块必须已经加载，并通过 /sys/kernel/btf 公开 BTF。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          在 JSON 中输出的标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>maxData</b></td>
        <td>boolean</td>
        <td>
          读取数据量上限（目前为 327360 字节）。此字段仅用于 char_buff 数据。设为 false（默认值）时，BPF 程序最多读取 4096 字节。在 5.4 及以上版本的内核中启用此标志后，Tetragon 最多可读取 327360 字节。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>resolve</b></td>
        <td>string</td>
        <td>
          解析指向指定属性的路径。<br/>
          <br/>
            <i>默认值</i>: <br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnCopy</b></td>
        <td>boolean</td>
        <td>
          此字段仅用于 char_buf 和 char_iovec 类型。所设参数在函数入口触发 kprobe 时可能尚未填充，因此要等到该符号的 kretprobe 触发时再读取。例如，传给 read(2) 的缓冲区要到 kretprobe 触发时才有内容。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeArgIndex</b></td>
        <td>integer</td>
        <td>
          已弃用，请改用 sizeFromArgIndex。指定与此参数对应的长度参数的位置，偏移量为 1。例如，索引为 2 时，sizeArgIndex 应设为 3。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeFromArgIndex</b></td>
        <td>integer</td>
        <td>
          与此参数对应的长度参数的位置。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>source</b></td>
        <td>string</td>
        <td>
          数据的来源。未指定时默认为函数参数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index].selectors[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecusdtsindex)</sup></sup>


KProbeSelector 根据 PID 和函数参数为 kprobe 选出函数调用。`MatchPIDs` 和 `MatchArgs` 的结果按逻辑与组合。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          显示在状态和指标中的可读选择器标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>macros</b></td>
        <td>[]string</td>
        <td>
          在 spec.selectorsMacros 中定义的宏名列表。宏中的过滤条件追加到选择器相应的过滤条件列表中。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecusdtsindexselectorsindexmatchactionsindex">matchActions</a></b></td>
        <td>[]object</td>
        <td>
          此选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecusdtsindexselectorsindexmatchargsindex">matchArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecusdtsindexselectorsindexmatchbinariesindex">matchBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecusdtsindexselectorsindexmatchcel">matchCEL</a></b></td>
        <td>object</td>
        <td>
          用于匹配的 CEL 表达式，可引用以下变量。
 argX（如 arg0）：X 是参数在 Args 数组中的索引。
 dataX：X 是数据在 Data 数组中的索引。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecusdtsindexselectorsindexmatchcapabilitiesindex">matchCapabilities</a></b></td>
        <td>[]object</td>
        <td>
          能力及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecusdtsindexselectorsindexmatchcapabilitychangesindex">matchCapabilityChanges</a></b></td>
        <td>[]object</td>
        <td>
          能力变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecusdtsindexselectorsindexmatchcmdargsindex">matchCmdArgs</a></b></td>
        <td>[]object</td>
        <td>
          命令行参数过滤条件列表。MatchCmdArgs 中各条件按逻辑与组合。索引从零开始，不计入 argv[0]。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecusdtsindexselectorsindexmatchdataindex">matchData</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchData 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecusdtsindexselectorsindexmatchnamespacechangesindex">matchNamespaceChanges</a></b></td>
        <td>[]object</td>
        <td>
          命名空间变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecusdtsindexselectorsindexmatchnamespacesindex">matchNamespaces</a></b></td>
        <td>[]object</td>
        <td>
          命名空间及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecusdtsindexselectorsindexmatchpidsindex">matchPIDs</a></b></td>
        <td>[]object</td>
        <td>
          进程 ID 过滤条件列表。MatchPIDs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecusdtsindexselectorsindexmatchparentbinariesindex">matchParentBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按父进程执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecusdtsindexselectorsindexmatchreturnactionsindex">matchReturnActions</a></b></td>
        <td>[]object</td>
        <td>
          MatchReturnArgs 选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecusdtsindexselectorsindexmatchreturnargsindex">matchReturnArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchReturnArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecusdtsindexselectorsindexmatchstatesindex">matchStates</a></b></td>
        <td>[]object</td>
        <td>
          待匹配的状态谓词。MatchStates 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecusdtsindexselectorsindexmatchusercallersindex">matchUserCallers</a></b></td>
        <td>[]object</td>
        <td>
          调用者过滤条件列表。MatchUserCallers 中各条件按逻辑与组合。仅 uprobe 支持。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecusdtsindexselectorsindexmatchworkloads">matchWorkloads</a></b></td>
        <td>object</td>
        <td>
          待匹配的工作负载。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index].selectors[index].matchActions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecusdtsindexselectorsindexmatchactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index].selectors[index].matchActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicyspecusdtsindexselectorsindexmatchactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index].selectors[index].matchArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index].selectors[index].matchBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index].selectors[index].matchCEL
<sup><sup>[↩ 上一级](#tracingpolicyspecusdtsindexselectorsindex)</sup></sup>


用于匹配的 CEL 表达式，可引用以下变量。
 `argX`（如 `arg0`）：`X` 是参数在 `Args` 数组中的索引。
 `dataX`：`X` 是数据在 `Data` 数组中的索引。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>expr</b></td>
        <td>string</td>
        <td>
          <br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index].selectors[index].matchCapabilities[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index].selectors[index].matchCapabilityChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index].selectors[index].matchCmdArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的命令行参数位置。索引从零开始，不计入表示二进制文件的 argv[0]。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
            <i>最大值</i>: 31<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与命令行参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index].selectors[index].matchData[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index].selectors[index].matchNamespaceChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间类型，例如 Mnt、Pid。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index].selectors[index].matchNamespaces[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>namespace</b></td>
        <td>enum</td>
        <td>
          命名空间选择器名称。<br/>
          <br/>
            <i>枚举</i>: Uts, Ipc, Mnt, Pid, PidForChildren, Net, Time, TimeForChildren, Cgroup, User<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间 ID。可用 host_ns 表示主机命名空间。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index].selectors[index].matchPIDs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          PID 选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]integer</td>
        <td>
          要匹配的进程 ID。内核仅匹配前 4 项。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followForks</b></td>
        <td>boolean</td>
        <td>
          匹配指定 PID 的所有后代进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>isNamespacePID</b></td>
        <td>boolean</td>
        <td>
          所给 PID 是否为命名空间内的 PID。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index].selectors[index].matchParentBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index].selectors[index].matchReturnActions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecusdtsindexselectorsindexmatchreturnactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index].selectors[index].matchReturnActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicyspecusdtsindexselectorsindexmatchreturnactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index].selectors[index].matchReturnArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index].selectors[index].matchStates[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要匹配的状态对象名称。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          <br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          与状态值比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index].selectors[index].matchUserCallers[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>depth</b></td>
        <td>string</td>
        <td>
          Depth 表示被探测函数到调用者的距离。深度为 1 时匹配直接调用者，为 2 时匹配上一层调用者，以此类推。设为 "any" 时，匹配调用栈上最近的 15 个调用者中的任意一个。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>endRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>path</b></td>
        <td>string</td>
        <td>
          调用函数所在二进制文件的路径。未指定时，在探针路径所指的二进制文件中查找符号。调用函数与被探测函数分别位于不同的二进制文件时可使用该字段，例如探测共享库中的函数时。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>startRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可从二进制文件的符号表获取这两个值。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>symbol</b></td>
        <td>string</td>
        <td>
          调用函数在 Path 指定的二进制文件中的符号。未指定 Path 时，在探针路径所指的二进制文件中查找该符号。可指定本字段，也可指定 StartRange 和 EndRange 来匹配调用函数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index].selectors[index].matchWorkloads
<sup><sup>[↩ 上一级](#tracingpolicyspecusdtsindexselectorsindex)</sup></sup>


待匹配的工作负载。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspecusdtsindexselectorsindexmatchworkloadscontainerselector">containerSelector</a></b></td>
        <td>object</td>
        <td>
          ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 name 字段。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecusdtsindexselectorsindexmatchworkloadshostselector">hostSelector</a></b></td>
        <td>object</td>
        <td>
          HostSelector 选出适用此策略的主机。目前只支持 ~（不选中任何主机）和 {}（选中所有主机）。<br/>
          <br/>
            <i>校验规则</i>:<li>!has(self.matchLabels) && !has(self.matchExpressions): hostSelector 必须为 null 或 {}。</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicyspecusdtsindexselectorsindexmatchworkloadspodselector">podSelector</a></b></td>
        <td>object</td>
        <td>
          PodSelector 选出适用此策略的 Pod。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index].selectors[index].matchWorkloads.containerSelector
<sup><sup>[↩ 上一级](#tracingpolicyspecusdtsindexselectorsindexmatchworkloads)</sup></sup>


ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 `name` 字段。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspecusdtsindexselectorsindexmatchworkloadscontainerselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index].selectors[index].matchWorkloads.containerSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecusdtsindexselectorsindexmatchworkloadscontainerselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index].selectors[index].matchWorkloads.hostSelector
<sup><sup>[↩ 上一级](#tracingpolicyspecusdtsindexselectorsindexmatchworkloads)</sup></sup>


HostSelector 选出适用此策略的主机。目前只支持 `~`（不选中任何主机）和 `{}`（选中所有主机）。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspecusdtsindexselectorsindexmatchworkloadshostselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index].selectors[index].matchWorkloads.hostSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecusdtsindexselectorsindexmatchworkloadshostselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index].selectors[index].matchWorkloads.podSelector
<sup><sup>[↩ 上一级](#tracingpolicyspecusdtsindexselectorsindexmatchworkloads)</sup></sup>


PodSelector 选出适用此策略的 Pod。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicyspecusdtsindexselectorsindexmatchworkloadspodselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicy.spec.usdts[index].selectors[index].matchWorkloads.podSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicyspecusdtsindexselectorsindexmatchworkloadspodselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>    

## TracingPolicyNamespaced
<sup><sup>[↩ 上一级](#ciliumiov1alpha1 )</sup></sup>







<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
      <td><b>apiVersion</b></td>
      <td>string</td>
      <td>cilium.io/v1alpha1</td>
      <td>true</td>
      </tr>
      <tr>
      <td><b>kind</b></td>
      <td>string</td>
      <td>TracingPolicyNamespaced</td>
      <td>true</td>
      </tr>
      <tr>
      <td><b><a href="https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.27/#objectmeta-v1-meta">metadata</a></b></td>
      <td>object</td>
      <td>`metadata` 的子字段见 Kubernetes API 文档。</td>
      <td>true</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspec">spec</a></b></td>
        <td>object</td>
        <td>
          追踪策略规范。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec
<sup><sup>[↩ 上一级](#tracingpolicynamespaced)</sup></sup>


追踪策略规范。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspeccontainerselector">containerSelector</a></b></td>
        <td>object</td>
        <td>
          ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 name 字段。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecenforcersindex">enforcers</a></b></td>
        <td>[]object</td>
        <td>
          一项强制执行器（enforcer）规范。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindex">fentries</a></b></td>
        <td>[]object</td>
        <td>
          fentry 规范列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspechostselector">hostSelector</a></b></td>
        <td>object</td>
        <td>
          HostSelector 选出适用此策略的主机。目前只支持 ~（不选中任何主机）和 {}（选中所有主机）。<br/>
          <br/>
            <i>校验规则</i>:<li>!has(self.matchLabels) && !has(self.matchExpressions): hostSelector 必须为 null 或 {}。</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindex">kprobes</a></b></td>
        <td>[]object</td>
        <td>
          kprobe 规范列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeclistsindex">lists</a></b></td>
        <td>[]object</td>
        <td>
          列表规范的集合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>loader</b></td>
        <td>boolean</td>
        <td>
          启用加载器事件。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindex">lsmhooks</a></b></td>
        <td>[]object</td>
        <td>
          uprobe 规范列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecnodeselector">nodeSelector</a></b></td>
        <td>object</td>
        <td>
          NodeSelector 根据标签选出加载此策略的节点。这些节点上的 Tetragon 代理负责加载策略。如果留空或未设置，所有节点都会加载该策略。nodeSelector 决定在哪些节点上加载策略，hostSelector 决定已加载的策略适用于哪些工作负载（主机或 Pod），且不影响节点是否加载策略。可用 nodeSelector 选择 GPU 节点、特定架构或操作系统的节点，或者金丝雀发布使用的节点池。可用 hostSelector 将已加载的策略限制在主机工作负载内。nodeSelector 支持任意 matchLabels 和 matchExpressions，hostSelector 则不支持。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecoptionsindex">options</a></b></td>
        <td>[]object</td>
        <td>
          用于覆盖默认设置的选项列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecpodselector">podSelector</a></b></td>
        <td>object</td>
        <td>
          PodSelector 选出适用此策略的 Pod。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecselectorsmacroskey">selectorsMacros</a></b></td>
        <td>map[string]object</td>
        <td>
          SelectorsMacros 定义选择器宏，探针和挂钩的选择器可按名称引用这些宏。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecstateindex">state</a></b></td>
        <td>[]object</td>
        <td>
          策略内所有探针共享的状态对象列表。各条目必须唯一，最多可定义 10 项。<br/>
          <br/>
            <i>校验规则</i>:<li>self.all(x, self.exists_one(y, x.name == y.name)): 状态名称必须唯一</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindex">tracepoints</a></b></td>
        <td>[]object</td>
        <td>
          追踪点规范列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindex">uprobes</a></b></td>
        <td>[]object</td>
        <td>
          uprobe 规范列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindex">usdts</a></b></td>
        <td>[]object</td>
        <td>
          USDT 规范列表。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.containerSelector
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspec)</sup></sup>


ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 `name` 字段。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspeccontainerselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.containerSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeccontainerselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.enforcers[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspec)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>calls</b></td>
        <td>[]string</td>
        <td>
          执行强制执行器的调用位置。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspec)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>call</b></td>
        <td>string</td>
        <td>
          应用此 kprobe 规范的函数名。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexargsindex">args</a></b></td>
        <td>[]object</td>
        <td>
          纳入追踪输出的函数参数列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexdataindex">data</a></b></td>
        <td>[]object</td>
        <td>
          纳入追踪输出的数据列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexignore">ignore</a></b></td>
        <td>object</td>
        <td>
          忽略此 kprobe 的条件。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>message</b></td>
        <td>string</td>
        <td>
          事件输出中用于说明事件的简短消息，最多 256 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>return</b></td>
        <td>boolean</td>
        <td>
          是否采集被追踪函数的返回值。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexreturnarg">returnArg</a></b></td>
        <td>object</td>
        <td>
          纳入追踪输出的返回值参数。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnArgAction</b></td>
        <td>enum</td>
        <td>
          对返回值执行的操作。使用 returnArg 将返回值纳入事件输出。支持 TrackSock 和 UntrackSock。<br/>
          <br/>
            <i>枚举</i>: TrackSock, UntrackSock<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexselectorsindex">selectors</a></b></td>
        <td>[]object</td>
        <td>
          生成追踪输出前应用的选择器。各选择器按逻辑或组合，首次匹配后即停止判断。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>syscall</b></td>
        <td>boolean</td>
        <td>
          被追踪的函数是否为系统调用。<br/>
          <br/>
            <i>默认值</i>: true<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>tags</b></td>
        <td>[]string</td>
        <td>
          对事件进行分类的标签，随事件一同输出。最多支持 16 个标签。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].args[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          参数的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          参数类型。<br/>
          <br/>
            <i>枚举</i>: auto, int, sint8, int8, uint8, sint16, int16, uint16, uint32, sint32, int32, ulong, uint64, size_t, long, sint64, int64, char_buf, char_iovec, skb, sock, sockaddr, socket, sockaddr_un, string, fd, file, filename, path, nop, bpf_attr, perf_event, bpf_map, user_namespace, capability, kiocb, iov_iter, cred, const_buf, load_info, module, syscall64, kernel_cap_t, cap_inheritable, cap_permitted, cap_effective, linux_binprm, data_loc, net_device, bpf_cmd, dentry, bpf_prog<br/>
            <i>默认值</i>: auto<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>btfType</b></td>
        <td>string</td>
        <td>
          解析时使用的初始类型。对于 kprobe 参数，Tetragon 在内核 BTF 中查找指定名称的结构体，将参数转换为该类型，再沿解析路径查找。对于 UprobeSpecs 和 UsdtSpecs，Tetragon 从 BTFPath 指定的 BTF 文件中查找类型。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfTypeModule</b></td>
        <td>string</td>
        <td>
          包含 BTFType 的内核模块。仅用于 kprobe 参数。该模块必须已经加载，并通过 /sys/kernel/btf 公开 BTF。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          在 JSON 中输出的标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>maxData</b></td>
        <td>boolean</td>
        <td>
          读取数据量上限（目前为 327360 字节）。此字段仅用于 char_buff 数据。设为 false（默认值）时，BPF 程序最多读取 4096 字节。在 5.4 及以上版本的内核中启用此标志后，Tetragon 最多可读取 327360 字节。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>resolve</b></td>
        <td>string</td>
        <td>
          解析指向指定属性的路径。<br/>
          <br/>
            <i>默认值</i>: <br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnCopy</b></td>
        <td>boolean</td>
        <td>
          此字段仅用于 char_buf 和 char_iovec 类型。所设参数在函数入口触发 kprobe 时可能尚未填充，因此要等到该符号的 kretprobe 触发时再读取。例如，传给 read(2) 的缓冲区要到 kretprobe 触发时才有内容。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeArgIndex</b></td>
        <td>integer</td>
        <td>
          已弃用，请改用 sizeFromArgIndex。指定与此参数对应的长度参数的位置，偏移量为 1。例如，索引为 2 时，sizeArgIndex 应设为 3。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeFromArgIndex</b></td>
        <td>integer</td>
        <td>
          与此参数对应的长度参数的位置。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>source</b></td>
        <td>string</td>
        <td>
          数据的来源。未指定时默认为函数参数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].data[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          参数的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          参数类型。<br/>
          <br/>
            <i>枚举</i>: auto, int, sint8, int8, uint8, sint16, int16, uint16, uint32, sint32, int32, ulong, uint64, size_t, long, sint64, int64, char_buf, char_iovec, skb, sock, sockaddr, socket, sockaddr_un, string, fd, file, filename, path, nop, bpf_attr, perf_event, bpf_map, user_namespace, capability, kiocb, iov_iter, cred, const_buf, load_info, module, syscall64, kernel_cap_t, cap_inheritable, cap_permitted, cap_effective, linux_binprm, data_loc, net_device, bpf_cmd, dentry, bpf_prog<br/>
            <i>默认值</i>: auto<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>btfType</b></td>
        <td>string</td>
        <td>
          解析时使用的初始类型。对于 kprobe 参数，Tetragon 在内核 BTF 中查找指定名称的结构体，将参数转换为该类型，再沿解析路径查找。对于 UprobeSpecs 和 UsdtSpecs，Tetragon 从 BTFPath 指定的 BTF 文件中查找类型。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfTypeModule</b></td>
        <td>string</td>
        <td>
          包含 BTFType 的内核模块。仅用于 kprobe 参数。该模块必须已经加载，并通过 /sys/kernel/btf 公开 BTF。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          在 JSON 中输出的标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>maxData</b></td>
        <td>boolean</td>
        <td>
          读取数据量上限（目前为 327360 字节）。此字段仅用于 char_buff 数据。设为 false（默认值）时，BPF 程序最多读取 4096 字节。在 5.4 及以上版本的内核中启用此标志后，Tetragon 最多可读取 327360 字节。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>resolve</b></td>
        <td>string</td>
        <td>
          解析指向指定属性的路径。<br/>
          <br/>
            <i>默认值</i>: <br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnCopy</b></td>
        <td>boolean</td>
        <td>
          此字段仅用于 char_buf 和 char_iovec 类型。所设参数在函数入口触发 kprobe 时可能尚未填充，因此要等到该符号的 kretprobe 触发时再读取。例如，传给 read(2) 的缓冲区要到 kretprobe 触发时才有内容。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeArgIndex</b></td>
        <td>integer</td>
        <td>
          已弃用，请改用 sizeFromArgIndex。指定与此参数对应的长度参数的位置，偏移量为 1。例如，索引为 2 时，sizeArgIndex 应设为 3。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeFromArgIndex</b></td>
        <td>integer</td>
        <td>
          与此参数对应的长度参数的位置。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>source</b></td>
        <td>string</td>
        <td>
          数据的来源。未指定时默认为函数参数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].ignore
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindex)</sup></sup>


忽略此 kprobe 的条件。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>callNotFound</b></td>
        <td>boolean</td>
        <td>
          忽略系统中不存在的调用。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].returnArg
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindex)</sup></sup>


纳入追踪输出的返回值参数。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          参数的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          参数类型。<br/>
          <br/>
            <i>枚举</i>: auto, int, sint8, int8, uint8, sint16, int16, uint16, uint32, sint32, int32, ulong, uint64, size_t, long, sint64, int64, char_buf, char_iovec, skb, sock, sockaddr, socket, sockaddr_un, string, fd, file, filename, path, nop, bpf_attr, perf_event, bpf_map, user_namespace, capability, kiocb, iov_iter, cred, const_buf, load_info, module, syscall64, kernel_cap_t, cap_inheritable, cap_permitted, cap_effective, linux_binprm, data_loc, net_device, bpf_cmd, dentry, bpf_prog<br/>
            <i>默认值</i>: auto<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>btfType</b></td>
        <td>string</td>
        <td>
          解析时使用的初始类型。对于 kprobe 参数，Tetragon 在内核 BTF 中查找指定名称的结构体，将参数转换为该类型，再沿解析路径查找。对于 UprobeSpecs 和 UsdtSpecs，Tetragon 从 BTFPath 指定的 BTF 文件中查找类型。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfTypeModule</b></td>
        <td>string</td>
        <td>
          包含 BTFType 的内核模块。仅用于 kprobe 参数。该模块必须已经加载，并通过 /sys/kernel/btf 公开 BTF。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          在 JSON 中输出的标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>maxData</b></td>
        <td>boolean</td>
        <td>
          读取数据量上限（目前为 327360 字节）。此字段仅用于 char_buff 数据。设为 false（默认值）时，BPF 程序最多读取 4096 字节。在 5.4 及以上版本的内核中启用此标志后，Tetragon 最多可读取 327360 字节。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>resolve</b></td>
        <td>string</td>
        <td>
          解析指向指定属性的路径。<br/>
          <br/>
            <i>默认值</i>: <br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnCopy</b></td>
        <td>boolean</td>
        <td>
          此字段仅用于 char_buf 和 char_iovec 类型。所设参数在函数入口触发 kprobe 时可能尚未填充，因此要等到该符号的 kretprobe 触发时再读取。例如，传给 read(2) 的缓冲区要到 kretprobe 触发时才有内容。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeArgIndex</b></td>
        <td>integer</td>
        <td>
          已弃用，请改用 sizeFromArgIndex。指定与此参数对应的长度参数的位置，偏移量为 1。例如，索引为 2 时，sizeArgIndex 应设为 3。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeFromArgIndex</b></td>
        <td>integer</td>
        <td>
          与此参数对应的长度参数的位置。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>source</b></td>
        <td>string</td>
        <td>
          数据的来源。未指定时默认为函数参数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].selectors[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindex)</sup></sup>


KProbeSelector 根据 PID 和函数参数为 kprobe 选出函数调用。`MatchPIDs` 和 `MatchArgs` 的结果按逻辑与组合。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          显示在状态和指标中的可读选择器标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>macros</b></td>
        <td>[]string</td>
        <td>
          在 spec.selectorsMacros 中定义的宏名列表。宏中的过滤条件追加到选择器相应的过滤条件列表中。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexselectorsindexmatchactionsindex">matchActions</a></b></td>
        <td>[]object</td>
        <td>
          此选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexselectorsindexmatchargsindex">matchArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexselectorsindexmatchbinariesindex">matchBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexselectorsindexmatchcel">matchCEL</a></b></td>
        <td>object</td>
        <td>
          用于匹配的 CEL 表达式，可引用以下变量。
 argX（如 arg0）：X 是参数在 Args 数组中的索引。
 dataX：X 是数据在 Data 数组中的索引。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexselectorsindexmatchcapabilitiesindex">matchCapabilities</a></b></td>
        <td>[]object</td>
        <td>
          能力及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexselectorsindexmatchcapabilitychangesindex">matchCapabilityChanges</a></b></td>
        <td>[]object</td>
        <td>
          能力变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexselectorsindexmatchcmdargsindex">matchCmdArgs</a></b></td>
        <td>[]object</td>
        <td>
          命令行参数过滤条件列表。MatchCmdArgs 中各条件按逻辑与组合。索引从零开始，不计入 argv[0]。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexselectorsindexmatchdataindex">matchData</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchData 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexselectorsindexmatchnamespacechangesindex">matchNamespaceChanges</a></b></td>
        <td>[]object</td>
        <td>
          命名空间变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexselectorsindexmatchnamespacesindex">matchNamespaces</a></b></td>
        <td>[]object</td>
        <td>
          命名空间及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexselectorsindexmatchpidsindex">matchPIDs</a></b></td>
        <td>[]object</td>
        <td>
          进程 ID 过滤条件列表。MatchPIDs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexselectorsindexmatchparentbinariesindex">matchParentBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按父进程执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexselectorsindexmatchreturnactionsindex">matchReturnActions</a></b></td>
        <td>[]object</td>
        <td>
          MatchReturnArgs 选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexselectorsindexmatchreturnargsindex">matchReturnArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchReturnArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexselectorsindexmatchstatesindex">matchStates</a></b></td>
        <td>[]object</td>
        <td>
          待匹配的状态谓词。MatchStates 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexselectorsindexmatchusercallersindex">matchUserCallers</a></b></td>
        <td>[]object</td>
        <td>
          调用者过滤条件列表。MatchUserCallers 中各条件按逻辑与组合。仅 uprobe 支持。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexselectorsindexmatchworkloads">matchWorkloads</a></b></td>
        <td>object</td>
        <td>
          待匹配的工作负载。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].selectors[index].matchActions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexselectorsindexmatchactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].selectors[index].matchActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindexselectorsindexmatchactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].selectors[index].matchArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].selectors[index].matchBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].selectors[index].matchCEL
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindexselectorsindex)</sup></sup>


用于匹配的 CEL 表达式，可引用以下变量。
 `argX`（如 `arg0`）：`X` 是参数在 `Args` 数组中的索引。
 `dataX`：`X` 是数据在 `Data` 数组中的索引。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>expr</b></td>
        <td>string</td>
        <td>
          <br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].selectors[index].matchCapabilities[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].selectors[index].matchCapabilityChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].selectors[index].matchCmdArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的命令行参数位置。索引从零开始，不计入表示二进制文件的 argv[0]。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
            <i>最大值</i>: 31<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与命令行参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].selectors[index].matchData[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].selectors[index].matchNamespaceChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间类型，例如 Mnt、Pid。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].selectors[index].matchNamespaces[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>namespace</b></td>
        <td>enum</td>
        <td>
          命名空间选择器名称。<br/>
          <br/>
            <i>枚举</i>: Uts, Ipc, Mnt, Pid, PidForChildren, Net, Time, TimeForChildren, Cgroup, User<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间 ID。可用 host_ns 表示主机命名空间。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].selectors[index].matchPIDs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          PID 选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]integer</td>
        <td>
          要匹配的进程 ID。内核仅匹配前 4 项。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followForks</b></td>
        <td>boolean</td>
        <td>
          匹配指定 PID 的所有后代进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>isNamespacePID</b></td>
        <td>boolean</td>
        <td>
          所给 PID 是否为命名空间内的 PID。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].selectors[index].matchParentBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].selectors[index].matchReturnActions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexselectorsindexmatchreturnactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].selectors[index].matchReturnActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindexselectorsindexmatchreturnactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].selectors[index].matchReturnArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].selectors[index].matchStates[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要匹配的状态对象名称。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          <br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          与状态值比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].selectors[index].matchUserCallers[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>depth</b></td>
        <td>string</td>
        <td>
          Depth 表示被探测函数到调用者的距离。深度为 1 时匹配直接调用者，为 2 时匹配上一层调用者，以此类推。设为 "any" 时，匹配调用栈上最近的 15 个调用者中的任意一个。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>endRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>path</b></td>
        <td>string</td>
        <td>
          调用函数所在二进制文件的路径。未指定时，在探针路径所指的二进制文件中查找符号。调用函数与被探测函数分别位于不同的二进制文件时可使用该字段，例如探测共享库中的函数时。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>startRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可从二进制文件的符号表获取这两个值。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>symbol</b></td>
        <td>string</td>
        <td>
          调用函数在 Path 指定的二进制文件中的符号。未指定 Path 时，在探针路径所指的二进制文件中查找该符号。可指定本字段，也可指定 StartRange 和 EndRange 来匹配调用函数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].selectors[index].matchWorkloads
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindexselectorsindex)</sup></sup>


待匹配的工作负载。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexselectorsindexmatchworkloadscontainerselector">containerSelector</a></b></td>
        <td>object</td>
        <td>
          ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 name 字段。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexselectorsindexmatchworkloadshostselector">hostSelector</a></b></td>
        <td>object</td>
        <td>
          HostSelector 选出适用此策略的主机。目前只支持 ~（不选中任何主机）和 {}（选中所有主机）。<br/>
          <br/>
            <i>校验规则</i>:<li>!has(self.matchLabels) && !has(self.matchExpressions): hostSelector 必须为 null 或 {}。</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexselectorsindexmatchworkloadspodselector">podSelector</a></b></td>
        <td>object</td>
        <td>
          PodSelector 选出适用此策略的 Pod。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].selectors[index].matchWorkloads.containerSelector
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindexselectorsindexmatchworkloads)</sup></sup>


ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 `name` 字段。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexselectorsindexmatchworkloadscontainerselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].selectors[index].matchWorkloads.containerSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindexselectorsindexmatchworkloadscontainerselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].selectors[index].matchWorkloads.hostSelector
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindexselectorsindexmatchworkloads)</sup></sup>


HostSelector 选出适用此策略的主机。目前只支持 `~`（不选中任何主机）和 `{}`（选中所有主机）。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexselectorsindexmatchworkloadshostselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].selectors[index].matchWorkloads.hostSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindexselectorsindexmatchworkloadshostselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].selectors[index].matchWorkloads.podSelector
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindexselectorsindexmatchworkloads)</sup></sup>


PodSelector 选出适用此策略的 Pod。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspecfentriesindexselectorsindexmatchworkloadspodselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.fentries[index].selectors[index].matchWorkloads.podSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecfentriesindexselectorsindexmatchworkloadspodselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.hostSelector
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspec)</sup></sup>


HostSelector 选出适用此策略的主机。目前只支持 `~`（不选中任何主机）和 `{}`（选中所有主机）。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspechostselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.hostSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspechostselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspec)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>call</b></td>
        <td>string</td>
        <td>
          应用此 kprobe 规范的函数名。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexargsindex">args</a></b></td>
        <td>[]object</td>
        <td>
          纳入追踪输出的函数参数列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexdataindex">data</a></b></td>
        <td>[]object</td>
        <td>
          纳入追踪输出的数据列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexignore">ignore</a></b></td>
        <td>object</td>
        <td>
          忽略此 kprobe 的条件。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>message</b></td>
        <td>string</td>
        <td>
          事件输出中用于说明事件的简短消息，最多 256 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>return</b></td>
        <td>boolean</td>
        <td>
          是否采集被追踪函数的返回值。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexreturnarg">returnArg</a></b></td>
        <td>object</td>
        <td>
          纳入追踪输出的返回值参数。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnArgAction</b></td>
        <td>enum</td>
        <td>
          对返回值执行的操作。使用 returnArg 将返回值纳入事件输出。支持 TrackSock 和 UntrackSock。<br/>
          <br/>
            <i>枚举</i>: TrackSock, UntrackSock<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexselectorsindex">selectors</a></b></td>
        <td>[]object</td>
        <td>
          生成追踪输出前应用的选择器。各选择器按逻辑或组合，首次匹配后即停止判断。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>syscall</b></td>
        <td>boolean</td>
        <td>
          被追踪的函数是否为系统调用。<br/>
          <br/>
            <i>默认值</i>: true<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>tags</b></td>
        <td>[]string</td>
        <td>
          对事件进行分类的标签，随事件一同输出。最多支持 16 个标签。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].args[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          参数的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          参数类型。<br/>
          <br/>
            <i>枚举</i>: auto, int, sint8, int8, uint8, sint16, int16, uint16, uint32, sint32, int32, ulong, uint64, size_t, long, sint64, int64, char_buf, char_iovec, skb, sock, sockaddr, socket, sockaddr_un, string, fd, file, filename, path, nop, bpf_attr, perf_event, bpf_map, user_namespace, capability, kiocb, iov_iter, cred, const_buf, load_info, module, syscall64, kernel_cap_t, cap_inheritable, cap_permitted, cap_effective, linux_binprm, data_loc, net_device, bpf_cmd, dentry, bpf_prog<br/>
            <i>默认值</i>: auto<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>btfType</b></td>
        <td>string</td>
        <td>
          解析时使用的初始类型。对于 kprobe 参数，Tetragon 在内核 BTF 中查找指定名称的结构体，将参数转换为该类型，再沿解析路径查找。对于 UprobeSpecs 和 UsdtSpecs，Tetragon 从 BTFPath 指定的 BTF 文件中查找类型。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfTypeModule</b></td>
        <td>string</td>
        <td>
          包含 BTFType 的内核模块。仅用于 kprobe 参数。该模块必须已经加载，并通过 /sys/kernel/btf 公开 BTF。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          在 JSON 中输出的标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>maxData</b></td>
        <td>boolean</td>
        <td>
          读取数据量上限（目前为 327360 字节）。此字段仅用于 char_buff 数据。设为 false（默认值）时，BPF 程序最多读取 4096 字节。在 5.4 及以上版本的内核中启用此标志后，Tetragon 最多可读取 327360 字节。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>resolve</b></td>
        <td>string</td>
        <td>
          解析指向指定属性的路径。<br/>
          <br/>
            <i>默认值</i>: <br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnCopy</b></td>
        <td>boolean</td>
        <td>
          此字段仅用于 char_buf 和 char_iovec 类型。所设参数在函数入口触发 kprobe 时可能尚未填充，因此要等到该符号的 kretprobe 触发时再读取。例如，传给 read(2) 的缓冲区要到 kretprobe 触发时才有内容。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeArgIndex</b></td>
        <td>integer</td>
        <td>
          已弃用，请改用 sizeFromArgIndex。指定与此参数对应的长度参数的位置，偏移量为 1。例如，索引为 2 时，sizeArgIndex 应设为 3。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeFromArgIndex</b></td>
        <td>integer</td>
        <td>
          与此参数对应的长度参数的位置。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>source</b></td>
        <td>string</td>
        <td>
          数据的来源。未指定时默认为函数参数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].data[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          参数的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          参数类型。<br/>
          <br/>
            <i>枚举</i>: auto, int, sint8, int8, uint8, sint16, int16, uint16, uint32, sint32, int32, ulong, uint64, size_t, long, sint64, int64, char_buf, char_iovec, skb, sock, sockaddr, socket, sockaddr_un, string, fd, file, filename, path, nop, bpf_attr, perf_event, bpf_map, user_namespace, capability, kiocb, iov_iter, cred, const_buf, load_info, module, syscall64, kernel_cap_t, cap_inheritable, cap_permitted, cap_effective, linux_binprm, data_loc, net_device, bpf_cmd, dentry, bpf_prog<br/>
            <i>默认值</i>: auto<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>btfType</b></td>
        <td>string</td>
        <td>
          解析时使用的初始类型。对于 kprobe 参数，Tetragon 在内核 BTF 中查找指定名称的结构体，将参数转换为该类型，再沿解析路径查找。对于 UprobeSpecs 和 UsdtSpecs，Tetragon 从 BTFPath 指定的 BTF 文件中查找类型。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfTypeModule</b></td>
        <td>string</td>
        <td>
          包含 BTFType 的内核模块。仅用于 kprobe 参数。该模块必须已经加载，并通过 /sys/kernel/btf 公开 BTF。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          在 JSON 中输出的标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>maxData</b></td>
        <td>boolean</td>
        <td>
          读取数据量上限（目前为 327360 字节）。此字段仅用于 char_buff 数据。设为 false（默认值）时，BPF 程序最多读取 4096 字节。在 5.4 及以上版本的内核中启用此标志后，Tetragon 最多可读取 327360 字节。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>resolve</b></td>
        <td>string</td>
        <td>
          解析指向指定属性的路径。<br/>
          <br/>
            <i>默认值</i>: <br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnCopy</b></td>
        <td>boolean</td>
        <td>
          此字段仅用于 char_buf 和 char_iovec 类型。所设参数在函数入口触发 kprobe 时可能尚未填充，因此要等到该符号的 kretprobe 触发时再读取。例如，传给 read(2) 的缓冲区要到 kretprobe 触发时才有内容。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeArgIndex</b></td>
        <td>integer</td>
        <td>
          已弃用，请改用 sizeFromArgIndex。指定与此参数对应的长度参数的位置，偏移量为 1。例如，索引为 2 时，sizeArgIndex 应设为 3。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeFromArgIndex</b></td>
        <td>integer</td>
        <td>
          与此参数对应的长度参数的位置。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>source</b></td>
        <td>string</td>
        <td>
          数据的来源。未指定时默认为函数参数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].ignore
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindex)</sup></sup>


忽略此 kprobe 的条件。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>callNotFound</b></td>
        <td>boolean</td>
        <td>
          忽略系统中不存在的调用。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].returnArg
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindex)</sup></sup>


纳入追踪输出的返回值参数。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          参数的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          参数类型。<br/>
          <br/>
            <i>枚举</i>: auto, int, sint8, int8, uint8, sint16, int16, uint16, uint32, sint32, int32, ulong, uint64, size_t, long, sint64, int64, char_buf, char_iovec, skb, sock, sockaddr, socket, sockaddr_un, string, fd, file, filename, path, nop, bpf_attr, perf_event, bpf_map, user_namespace, capability, kiocb, iov_iter, cred, const_buf, load_info, module, syscall64, kernel_cap_t, cap_inheritable, cap_permitted, cap_effective, linux_binprm, data_loc, net_device, bpf_cmd, dentry, bpf_prog<br/>
            <i>默认值</i>: auto<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>btfType</b></td>
        <td>string</td>
        <td>
          解析时使用的初始类型。对于 kprobe 参数，Tetragon 在内核 BTF 中查找指定名称的结构体，将参数转换为该类型，再沿解析路径查找。对于 UprobeSpecs 和 UsdtSpecs，Tetragon 从 BTFPath 指定的 BTF 文件中查找类型。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfTypeModule</b></td>
        <td>string</td>
        <td>
          包含 BTFType 的内核模块。仅用于 kprobe 参数。该模块必须已经加载，并通过 /sys/kernel/btf 公开 BTF。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          在 JSON 中输出的标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>maxData</b></td>
        <td>boolean</td>
        <td>
          读取数据量上限（目前为 327360 字节）。此字段仅用于 char_buff 数据。设为 false（默认值）时，BPF 程序最多读取 4096 字节。在 5.4 及以上版本的内核中启用此标志后，Tetragon 最多可读取 327360 字节。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>resolve</b></td>
        <td>string</td>
        <td>
          解析指向指定属性的路径。<br/>
          <br/>
            <i>默认值</i>: <br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnCopy</b></td>
        <td>boolean</td>
        <td>
          此字段仅用于 char_buf 和 char_iovec 类型。所设参数在函数入口触发 kprobe 时可能尚未填充，因此要等到该符号的 kretprobe 触发时再读取。例如，传给 read(2) 的缓冲区要到 kretprobe 触发时才有内容。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeArgIndex</b></td>
        <td>integer</td>
        <td>
          已弃用，请改用 sizeFromArgIndex。指定与此参数对应的长度参数的位置，偏移量为 1。例如，索引为 2 时，sizeArgIndex 应设为 3。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeFromArgIndex</b></td>
        <td>integer</td>
        <td>
          与此参数对应的长度参数的位置。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>source</b></td>
        <td>string</td>
        <td>
          数据的来源。未指定时默认为函数参数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].selectors[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindex)</sup></sup>


KProbeSelector 根据 PID 和函数参数为 kprobe 选出函数调用。`MatchPIDs` 和 `MatchArgs` 的结果按逻辑与组合。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          显示在状态和指标中的可读选择器标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>macros</b></td>
        <td>[]string</td>
        <td>
          在 spec.selectorsMacros 中定义的宏名列表。宏中的过滤条件追加到选择器相应的过滤条件列表中。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexselectorsindexmatchactionsindex">matchActions</a></b></td>
        <td>[]object</td>
        <td>
          此选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexselectorsindexmatchargsindex">matchArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexselectorsindexmatchbinariesindex">matchBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexselectorsindexmatchcel">matchCEL</a></b></td>
        <td>object</td>
        <td>
          用于匹配的 CEL 表达式，可引用以下变量。
 argX（如 arg0）：X 是参数在 Args 数组中的索引。
 dataX：X 是数据在 Data 数组中的索引。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexselectorsindexmatchcapabilitiesindex">matchCapabilities</a></b></td>
        <td>[]object</td>
        <td>
          能力及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexselectorsindexmatchcapabilitychangesindex">matchCapabilityChanges</a></b></td>
        <td>[]object</td>
        <td>
          能力变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexselectorsindexmatchcmdargsindex">matchCmdArgs</a></b></td>
        <td>[]object</td>
        <td>
          命令行参数过滤条件列表。MatchCmdArgs 中各条件按逻辑与组合。索引从零开始，不计入 argv[0]。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexselectorsindexmatchdataindex">matchData</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchData 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexselectorsindexmatchnamespacechangesindex">matchNamespaceChanges</a></b></td>
        <td>[]object</td>
        <td>
          命名空间变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexselectorsindexmatchnamespacesindex">matchNamespaces</a></b></td>
        <td>[]object</td>
        <td>
          命名空间及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexselectorsindexmatchpidsindex">matchPIDs</a></b></td>
        <td>[]object</td>
        <td>
          进程 ID 过滤条件列表。MatchPIDs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexselectorsindexmatchparentbinariesindex">matchParentBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按父进程执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexselectorsindexmatchreturnactionsindex">matchReturnActions</a></b></td>
        <td>[]object</td>
        <td>
          MatchReturnArgs 选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexselectorsindexmatchreturnargsindex">matchReturnArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchReturnArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexselectorsindexmatchstatesindex">matchStates</a></b></td>
        <td>[]object</td>
        <td>
          待匹配的状态谓词。MatchStates 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexselectorsindexmatchusercallersindex">matchUserCallers</a></b></td>
        <td>[]object</td>
        <td>
          调用者过滤条件列表。MatchUserCallers 中各条件按逻辑与组合。仅 uprobe 支持。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexselectorsindexmatchworkloads">matchWorkloads</a></b></td>
        <td>object</td>
        <td>
          待匹配的工作负载。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].selectors[index].matchActions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexselectorsindexmatchactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].selectors[index].matchActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindexselectorsindexmatchactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].selectors[index].matchArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].selectors[index].matchBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].selectors[index].matchCEL
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindexselectorsindex)</sup></sup>


用于匹配的 CEL 表达式，可引用以下变量。
 `argX`（如 `arg0`）：`X` 是参数在 `Args` 数组中的索引。
 `dataX`：`X` 是数据在 `Data` 数组中的索引。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>expr</b></td>
        <td>string</td>
        <td>
          <br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].selectors[index].matchCapabilities[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].selectors[index].matchCapabilityChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].selectors[index].matchCmdArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的命令行参数位置。索引从零开始，不计入表示二进制文件的 argv[0]。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
            <i>最大值</i>: 31<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与命令行参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].selectors[index].matchData[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].selectors[index].matchNamespaceChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间类型，例如 Mnt、Pid。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].selectors[index].matchNamespaces[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>namespace</b></td>
        <td>enum</td>
        <td>
          命名空间选择器名称。<br/>
          <br/>
            <i>枚举</i>: Uts, Ipc, Mnt, Pid, PidForChildren, Net, Time, TimeForChildren, Cgroup, User<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间 ID。可用 host_ns 表示主机命名空间。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].selectors[index].matchPIDs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          PID 选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]integer</td>
        <td>
          要匹配的进程 ID。内核仅匹配前 4 项。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followForks</b></td>
        <td>boolean</td>
        <td>
          匹配指定 PID 的所有后代进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>isNamespacePID</b></td>
        <td>boolean</td>
        <td>
          所给 PID 是否为命名空间内的 PID。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].selectors[index].matchParentBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].selectors[index].matchReturnActions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexselectorsindexmatchreturnactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].selectors[index].matchReturnActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindexselectorsindexmatchreturnactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].selectors[index].matchReturnArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].selectors[index].matchStates[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要匹配的状态对象名称。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          <br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          与状态值比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].selectors[index].matchUserCallers[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>depth</b></td>
        <td>string</td>
        <td>
          Depth 表示被探测函数到调用者的距离。深度为 1 时匹配直接调用者，为 2 时匹配上一层调用者，以此类推。设为 "any" 时，匹配调用栈上最近的 15 个调用者中的任意一个。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>endRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>path</b></td>
        <td>string</td>
        <td>
          调用函数所在二进制文件的路径。未指定时，在探针路径所指的二进制文件中查找符号。调用函数与被探测函数分别位于不同的二进制文件时可使用该字段，例如探测共享库中的函数时。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>startRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可从二进制文件的符号表获取这两个值。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>symbol</b></td>
        <td>string</td>
        <td>
          调用函数在 Path 指定的二进制文件中的符号。未指定 Path 时，在探针路径所指的二进制文件中查找该符号。可指定本字段，也可指定 StartRange 和 EndRange 来匹配调用函数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].selectors[index].matchWorkloads
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindexselectorsindex)</sup></sup>


待匹配的工作负载。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexselectorsindexmatchworkloadscontainerselector">containerSelector</a></b></td>
        <td>object</td>
        <td>
          ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 name 字段。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexselectorsindexmatchworkloadshostselector">hostSelector</a></b></td>
        <td>object</td>
        <td>
          HostSelector 选出适用此策略的主机。目前只支持 ~（不选中任何主机）和 {}（选中所有主机）。<br/>
          <br/>
            <i>校验规则</i>:<li>!has(self.matchLabels) && !has(self.matchExpressions): hostSelector 必须为 null 或 {}。</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexselectorsindexmatchworkloadspodselector">podSelector</a></b></td>
        <td>object</td>
        <td>
          PodSelector 选出适用此策略的 Pod。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].selectors[index].matchWorkloads.containerSelector
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindexselectorsindexmatchworkloads)</sup></sup>


ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 `name` 字段。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexselectorsindexmatchworkloadscontainerselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].selectors[index].matchWorkloads.containerSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindexselectorsindexmatchworkloadscontainerselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].selectors[index].matchWorkloads.hostSelector
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindexselectorsindexmatchworkloads)</sup></sup>


HostSelector 选出适用此策略的主机。目前只支持 `~`（不选中任何主机）和 `{}`（选中所有主机）。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexselectorsindexmatchworkloadshostselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].selectors[index].matchWorkloads.hostSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindexselectorsindexmatchworkloadshostselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].selectors[index].matchWorkloads.podSelector
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindexselectorsindexmatchworkloads)</sup></sup>


PodSelector 选出适用此策略的 Pod。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspeckprobesindexselectorsindexmatchworkloadspodselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.kprobes[index].selectors[index].matchWorkloads.podSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeckprobesindexselectorsindexmatchworkloadspodselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lists[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspec)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          列表名称。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>pattern</b></td>
        <td>string</td>
        <td>
          generated 列表使用的模式。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          列表中各值的类型。<br/>
          <br/>
            <i>枚举</i>: syscalls, generated_syscalls, generated_ftrace<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>validated</b></td>
        <td>boolean</td>
        <td>
          列表是否通过校验。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          列表中的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspec)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>hook</b></td>
        <td>string</td>
        <td>
          应用此 kprobe 规范的函数名。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindexargsindex">args</a></b></td>
        <td>[]object</td>
        <td>
          纳入追踪输出的函数参数列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>message</b></td>
        <td>string</td>
        <td>
          事件输出中用于说明事件的简短消息，最多 256 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindexselectorsindex">selectors</a></b></td>
        <td>[]object</td>
        <td>
          生成追踪输出前应用的选择器。各选择器按逻辑或组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>tags</b></td>
        <td>[]string</td>
        <td>
          对事件进行分类的标签，随事件一同输出。最多支持 16 个标签。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index].args[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeclsmhooksindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          参数的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          参数类型。<br/>
          <br/>
            <i>枚举</i>: auto, int, sint8, int8, uint8, sint16, int16, uint16, uint32, sint32, int32, ulong, uint64, size_t, long, sint64, int64, char_buf, char_iovec, skb, sock, sockaddr, socket, sockaddr_un, string, fd, file, filename, path, nop, bpf_attr, perf_event, bpf_map, user_namespace, capability, kiocb, iov_iter, cred, const_buf, load_info, module, syscall64, kernel_cap_t, cap_inheritable, cap_permitted, cap_effective, linux_binprm, data_loc, net_device, bpf_cmd, dentry, bpf_prog<br/>
            <i>默认值</i>: auto<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>btfType</b></td>
        <td>string</td>
        <td>
          解析时使用的初始类型。对于 kprobe 参数，Tetragon 在内核 BTF 中查找指定名称的结构体，将参数转换为该类型，再沿解析路径查找。对于 UprobeSpecs 和 UsdtSpecs，Tetragon 从 BTFPath 指定的 BTF 文件中查找类型。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfTypeModule</b></td>
        <td>string</td>
        <td>
          包含 BTFType 的内核模块。仅用于 kprobe 参数。该模块必须已经加载，并通过 /sys/kernel/btf 公开 BTF。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          在 JSON 中输出的标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>maxData</b></td>
        <td>boolean</td>
        <td>
          读取数据量上限（目前为 327360 字节）。此字段仅用于 char_buff 数据。设为 false（默认值）时，BPF 程序最多读取 4096 字节。在 5.4 及以上版本的内核中启用此标志后，Tetragon 最多可读取 327360 字节。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>resolve</b></td>
        <td>string</td>
        <td>
          解析指向指定属性的路径。<br/>
          <br/>
            <i>默认值</i>: <br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnCopy</b></td>
        <td>boolean</td>
        <td>
          此字段仅用于 char_buf 和 char_iovec 类型。所设参数在函数入口触发 kprobe 时可能尚未填充，因此要等到该符号的 kretprobe 触发时再读取。例如，传给 read(2) 的缓冲区要到 kretprobe 触发时才有内容。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeArgIndex</b></td>
        <td>integer</td>
        <td>
          已弃用，请改用 sizeFromArgIndex。指定与此参数对应的长度参数的位置，偏移量为 1。例如，索引为 2 时，sizeArgIndex 应设为 3。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeFromArgIndex</b></td>
        <td>integer</td>
        <td>
          与此参数对应的长度参数的位置。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>source</b></td>
        <td>string</td>
        <td>
          数据的来源。未指定时默认为函数参数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index].selectors[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeclsmhooksindex)</sup></sup>


KProbeSelector 根据 PID 和函数参数为 kprobe 选出函数调用。`MatchPIDs` 和 `MatchArgs` 的结果按逻辑与组合。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          显示在状态和指标中的可读选择器标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>macros</b></td>
        <td>[]string</td>
        <td>
          在 spec.selectorsMacros 中定义的宏名列表。宏中的过滤条件追加到选择器相应的过滤条件列表中。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchactionsindex">matchActions</a></b></td>
        <td>[]object</td>
        <td>
          此选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchargsindex">matchArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchbinariesindex">matchBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchcel">matchCEL</a></b></td>
        <td>object</td>
        <td>
          用于匹配的 CEL 表达式，可引用以下变量。
 argX（如 arg0）：X 是参数在 Args 数组中的索引。
 dataX：X 是数据在 Data 数组中的索引。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchcapabilitiesindex">matchCapabilities</a></b></td>
        <td>[]object</td>
        <td>
          能力及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchcapabilitychangesindex">matchCapabilityChanges</a></b></td>
        <td>[]object</td>
        <td>
          能力变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchcmdargsindex">matchCmdArgs</a></b></td>
        <td>[]object</td>
        <td>
          命令行参数过滤条件列表。MatchCmdArgs 中各条件按逻辑与组合。索引从零开始，不计入 argv[0]。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchdataindex">matchData</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchData 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchnamespacechangesindex">matchNamespaceChanges</a></b></td>
        <td>[]object</td>
        <td>
          命名空间变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchnamespacesindex">matchNamespaces</a></b></td>
        <td>[]object</td>
        <td>
          命名空间及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchpidsindex">matchPIDs</a></b></td>
        <td>[]object</td>
        <td>
          进程 ID 过滤条件列表。MatchPIDs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchparentbinariesindex">matchParentBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按父进程执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchreturnactionsindex">matchReturnActions</a></b></td>
        <td>[]object</td>
        <td>
          MatchReturnArgs 选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchreturnargsindex">matchReturnArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchReturnArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchstatesindex">matchStates</a></b></td>
        <td>[]object</td>
        <td>
          待匹配的状态谓词。MatchStates 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchusercallersindex">matchUserCallers</a></b></td>
        <td>[]object</td>
        <td>
          调用者过滤条件列表。MatchUserCallers 中各条件按逻辑与组合。仅 uprobe 支持。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchworkloads">matchWorkloads</a></b></td>
        <td>object</td>
        <td>
          待匹配的工作负载。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index].selectors[index].matchActions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index].selectors[index].matchActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index].selectors[index].matchArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index].selectors[index].matchBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index].selectors[index].matchCEL
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeclsmhooksindexselectorsindex)</sup></sup>


用于匹配的 CEL 表达式，可引用以下变量。
 `argX`（如 `arg0`）：`X` 是参数在 `Args` 数组中的索引。
 `dataX`：`X` 是数据在 `Data` 数组中的索引。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>expr</b></td>
        <td>string</td>
        <td>
          <br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index].selectors[index].matchCapabilities[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index].selectors[index].matchCapabilityChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index].selectors[index].matchCmdArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的命令行参数位置。索引从零开始，不计入表示二进制文件的 argv[0]。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
            <i>最大值</i>: 31<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与命令行参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index].selectors[index].matchData[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index].selectors[index].matchNamespaceChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间类型，例如 Mnt、Pid。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index].selectors[index].matchNamespaces[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>namespace</b></td>
        <td>enum</td>
        <td>
          命名空间选择器名称。<br/>
          <br/>
            <i>枚举</i>: Uts, Ipc, Mnt, Pid, PidForChildren, Net, Time, TimeForChildren, Cgroup, User<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间 ID。可用 host_ns 表示主机命名空间。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index].selectors[index].matchPIDs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          PID 选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]integer</td>
        <td>
          要匹配的进程 ID。内核仅匹配前 4 项。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followForks</b></td>
        <td>boolean</td>
        <td>
          匹配指定 PID 的所有后代进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>isNamespacePID</b></td>
        <td>boolean</td>
        <td>
          所给 PID 是否为命名空间内的 PID。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index].selectors[index].matchParentBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index].selectors[index].matchReturnActions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchreturnactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index].selectors[index].matchReturnActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchreturnactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index].selectors[index].matchReturnArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index].selectors[index].matchStates[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要匹配的状态对象名称。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          <br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          与状态值比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index].selectors[index].matchUserCallers[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeclsmhooksindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>depth</b></td>
        <td>string</td>
        <td>
          Depth 表示被探测函数到调用者的距离。深度为 1 时匹配直接调用者，为 2 时匹配上一层调用者，以此类推。设为 "any" 时，匹配调用栈上最近的 15 个调用者中的任意一个。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>endRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>path</b></td>
        <td>string</td>
        <td>
          调用函数所在二进制文件的路径。未指定时，在探针路径所指的二进制文件中查找符号。调用函数与被探测函数分别位于不同的二进制文件时可使用该字段，例如探测共享库中的函数时。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>startRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可从二进制文件的符号表获取这两个值。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>symbol</b></td>
        <td>string</td>
        <td>
          调用函数在 Path 指定的二进制文件中的符号。未指定 Path 时，在探针路径所指的二进制文件中查找该符号。可指定本字段，也可指定 StartRange 和 EndRange 来匹配调用函数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index].selectors[index].matchWorkloads
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeclsmhooksindexselectorsindex)</sup></sup>


待匹配的工作负载。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchworkloadscontainerselector">containerSelector</a></b></td>
        <td>object</td>
        <td>
          ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 name 字段。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchworkloadshostselector">hostSelector</a></b></td>
        <td>object</td>
        <td>
          HostSelector 选出适用此策略的主机。目前只支持 ~（不选中任何主机）和 {}（选中所有主机）。<br/>
          <br/>
            <i>校验规则</i>:<li>!has(self.matchLabels) && !has(self.matchExpressions): hostSelector 必须为 null 或 {}。</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchworkloadspodselector">podSelector</a></b></td>
        <td>object</td>
        <td>
          PodSelector 选出适用此策略的 Pod。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index].selectors[index].matchWorkloads.containerSelector
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchworkloads)</sup></sup>


ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 `name` 字段。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchworkloadscontainerselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index].selectors[index].matchWorkloads.containerSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchworkloadscontainerselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index].selectors[index].matchWorkloads.hostSelector
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchworkloads)</sup></sup>


HostSelector 选出适用此策略的主机。目前只支持 `~`（不选中任何主机）和 `{}`（选中所有主机）。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchworkloadshostselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index].selectors[index].matchWorkloads.hostSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchworkloadshostselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index].selectors[index].matchWorkloads.podSelector
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchworkloads)</sup></sup>


PodSelector 选出适用此策略的 Pod。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchworkloadspodselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.lsmhooks[index].selectors[index].matchWorkloads.podSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspeclsmhooksindexselectorsindexmatchworkloadspodselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.nodeSelector
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspec)</sup></sup>


NodeSelector 根据标签选出加载此策略的节点。这些节点上的 Tetragon 代理负责加载策略。如果留空或未设置，所有节点都会加载该策略。`nodeSelector` 决定在哪些节点上加载策略，`hostSelector` 决定已加载的策略适用于哪些工作负载（主机或 Pod），且不影响节点是否加载策略。可用 `nodeSelector` 选择 GPU 节点、特定架构或操作系统的节点，或者金丝雀发布使用的节点池。可用 `hostSelector` 将已加载的策略限制在主机工作负载内。`nodeSelector` 支持任意 `matchLabels` 和 `matchExpressions`，`hostSelector` 则不支持。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspecnodeselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.nodeSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecnodeselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.options[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspec)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          选项名称。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          选项的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.podSelector
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspec)</sup></sup>


PodSelector 选出适用此策略的 Pod。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspecpodselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.podSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecpodselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.selectorsMacros[key]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspec)</sup></sup>


KProbeSelector 根据 PID 和函数参数为 kprobe 选出函数调用。`MatchPIDs` 和 `MatchArgs` 的结果按逻辑与组合。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          显示在状态和指标中的可读选择器标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>macros</b></td>
        <td>[]string</td>
        <td>
          在 spec.selectorsMacros 中定义的宏名列表。宏中的过滤条件追加到选择器相应的过滤条件列表中。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecselectorsmacroskeymatchactionsindex">matchActions</a></b></td>
        <td>[]object</td>
        <td>
          此选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecselectorsmacroskeymatchargsindex">matchArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecselectorsmacroskeymatchbinariesindex">matchBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecselectorsmacroskeymatchcel">matchCEL</a></b></td>
        <td>object</td>
        <td>
          用于匹配的 CEL 表达式，可引用以下变量。
 argX（如 arg0）：X 是参数在 Args 数组中的索引。
 dataX：X 是数据在 Data 数组中的索引。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecselectorsmacroskeymatchcapabilitiesindex">matchCapabilities</a></b></td>
        <td>[]object</td>
        <td>
          能力及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecselectorsmacroskeymatchcapabilitychangesindex">matchCapabilityChanges</a></b></td>
        <td>[]object</td>
        <td>
          能力变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecselectorsmacroskeymatchcmdargsindex">matchCmdArgs</a></b></td>
        <td>[]object</td>
        <td>
          命令行参数过滤条件列表。MatchCmdArgs 中各条件按逻辑与组合。索引从零开始，不计入 argv[0]。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecselectorsmacroskeymatchdataindex">matchData</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchData 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecselectorsmacroskeymatchnamespacechangesindex">matchNamespaceChanges</a></b></td>
        <td>[]object</td>
        <td>
          命名空间变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecselectorsmacroskeymatchnamespacesindex">matchNamespaces</a></b></td>
        <td>[]object</td>
        <td>
          命名空间及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecselectorsmacroskeymatchpidsindex">matchPIDs</a></b></td>
        <td>[]object</td>
        <td>
          进程 ID 过滤条件列表。MatchPIDs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecselectorsmacroskeymatchparentbinariesindex">matchParentBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按父进程执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecselectorsmacroskeymatchreturnactionsindex">matchReturnActions</a></b></td>
        <td>[]object</td>
        <td>
          MatchReturnArgs 选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecselectorsmacroskeymatchreturnargsindex">matchReturnArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchReturnArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecselectorsmacroskeymatchstatesindex">matchStates</a></b></td>
        <td>[]object</td>
        <td>
          待匹配的状态谓词。MatchStates 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecselectorsmacroskeymatchusercallersindex">matchUserCallers</a></b></td>
        <td>[]object</td>
        <td>
          调用者过滤条件列表。MatchUserCallers 中各条件按逻辑与组合。仅 uprobe 支持。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecselectorsmacroskeymatchworkloads">matchWorkloads</a></b></td>
        <td>object</td>
        <td>
          待匹配的工作负载。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.selectorsMacros[key].matchActions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecselectorsmacroskeymatchactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.selectorsMacros[key].matchActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecselectorsmacroskeymatchactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.selectorsMacros[key].matchArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.selectorsMacros[key].matchBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.selectorsMacros[key].matchCEL
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecselectorsmacroskey)</sup></sup>


用于匹配的 CEL 表达式，可引用以下变量。
 `argX`（如 `arg0`）：`X` 是参数在 `Args` 数组中的索引。
 `dataX`：`X` 是数据在 `Data` 数组中的索引。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>expr</b></td>
        <td>string</td>
        <td>
          <br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.selectorsMacros[key].matchCapabilities[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.selectorsMacros[key].matchCapabilityChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.selectorsMacros[key].matchCmdArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的命令行参数位置。索引从零开始，不计入表示二进制文件的 argv[0]。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
            <i>最大值</i>: 31<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与命令行参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.selectorsMacros[key].matchData[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.selectorsMacros[key].matchNamespaceChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间类型，例如 Mnt、Pid。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.selectorsMacros[key].matchNamespaces[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>namespace</b></td>
        <td>enum</td>
        <td>
          命名空间选择器名称。<br/>
          <br/>
            <i>枚举</i>: Uts, Ipc, Mnt, Pid, PidForChildren, Net, Time, TimeForChildren, Cgroup, User<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间 ID。可用 host_ns 表示主机命名空间。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.selectorsMacros[key].matchPIDs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          PID 选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]integer</td>
        <td>
          要匹配的进程 ID。内核仅匹配前 4 项。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followForks</b></td>
        <td>boolean</td>
        <td>
          匹配指定 PID 的所有后代进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>isNamespacePID</b></td>
        <td>boolean</td>
        <td>
          所给 PID 是否为命名空间内的 PID。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.selectorsMacros[key].matchParentBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.selectorsMacros[key].matchReturnActions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecselectorsmacroskeymatchreturnactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.selectorsMacros[key].matchReturnActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecselectorsmacroskeymatchreturnactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.selectorsMacros[key].matchReturnArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.selectorsMacros[key].matchStates[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要匹配的状态对象名称。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          <br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          与状态值比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.selectorsMacros[key].matchUserCallers[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecselectorsmacroskey)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>depth</b></td>
        <td>string</td>
        <td>
          Depth 表示被探测函数到调用者的距离。深度为 1 时匹配直接调用者，为 2 时匹配上一层调用者，以此类推。设为 "any" 时，匹配调用栈上最近的 15 个调用者中的任意一个。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>endRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>path</b></td>
        <td>string</td>
        <td>
          调用函数所在二进制文件的路径。未指定时，在探针路径所指的二进制文件中查找符号。调用函数与被探测函数分别位于不同的二进制文件时可使用该字段，例如探测共享库中的函数时。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>startRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可从二进制文件的符号表获取这两个值。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>symbol</b></td>
        <td>string</td>
        <td>
          调用函数在 Path 指定的二进制文件中的符号。未指定 Path 时，在探针路径所指的二进制文件中查找该符号。可指定本字段，也可指定 StartRange 和 EndRange 来匹配调用函数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.selectorsMacros[key].matchWorkloads
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecselectorsmacroskey)</sup></sup>


待匹配的工作负载。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspecselectorsmacroskeymatchworkloadscontainerselector">containerSelector</a></b></td>
        <td>object</td>
        <td>
          ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 name 字段。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecselectorsmacroskeymatchworkloadshostselector">hostSelector</a></b></td>
        <td>object</td>
        <td>
          HostSelector 选出适用此策略的主机。目前只支持 ~（不选中任何主机）和 {}（选中所有主机）。<br/>
          <br/>
            <i>校验规则</i>:<li>!has(self.matchLabels) && !has(self.matchExpressions): hostSelector 必须为 null 或 {}。</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecselectorsmacroskeymatchworkloadspodselector">podSelector</a></b></td>
        <td>object</td>
        <td>
          PodSelector 选出适用此策略的 Pod。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.selectorsMacros[key].matchWorkloads.containerSelector
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecselectorsmacroskeymatchworkloads)</sup></sup>


ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 `name` 字段。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspecselectorsmacroskeymatchworkloadscontainerselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.selectorsMacros[key].matchWorkloads.containerSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecselectorsmacroskeymatchworkloadscontainerselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.selectorsMacros[key].matchWorkloads.hostSelector
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecselectorsmacroskeymatchworkloads)</sup></sup>


HostSelector 选出适用此策略的主机。目前只支持 `~`（不选中任何主机）和 `{}`（选中所有主机）。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspecselectorsmacroskeymatchworkloadshostselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.selectorsMacros[key].matchWorkloads.hostSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecselectorsmacroskeymatchworkloadshostselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.selectorsMacros[key].matchWorkloads.podSelector
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecselectorsmacroskeymatchworkloads)</sup></sup>


PodSelector 选出适用此策略的 Pod。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspecselectorsmacroskeymatchworkloadspodselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.selectorsMacros[key].matchWorkloads.podSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecselectorsmacroskeymatchworkloadspodselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.state[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspec)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          状态对象的名称。在策略的其他位置可用此名称引用状态。状态值可以存储 u64 类型的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspec)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>event</b></td>
        <td>string</td>
        <td>
          追踪点事件。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>subsystem</b></td>
        <td>string</td>
        <td>
          追踪点子系统。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindexargsindex">args</a></b></td>
        <td>[]object</td>
        <td>
          纳入追踪输出的函数参数列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>message</b></td>
        <td>string</td>
        <td>
          事件输出中用于说明事件的简短消息，最多 256 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>raw</b></td>
        <td>boolean</td>
        <td>
          启用原始追踪点参数。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindexselectorsindex">selectors</a></b></td>
        <td>[]object</td>
        <td>
          生成追踪输出前应用的选择器。各选择器按逻辑或组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>tags</b></td>
        <td>[]string</td>
        <td>
          对事件进行分类的标签，随事件一同输出。最多支持 16 个标签。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index].args[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspectracepointsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          参数的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          参数类型。<br/>
          <br/>
            <i>枚举</i>: auto, int, sint8, int8, uint8, sint16, int16, uint16, uint32, sint32, int32, ulong, uint64, size_t, long, sint64, int64, char_buf, char_iovec, skb, sock, sockaddr, socket, sockaddr_un, string, fd, file, filename, path, nop, bpf_attr, perf_event, bpf_map, user_namespace, capability, kiocb, iov_iter, cred, const_buf, load_info, module, syscall64, kernel_cap_t, cap_inheritable, cap_permitted, cap_effective, linux_binprm, data_loc, net_device, bpf_cmd, dentry, bpf_prog<br/>
            <i>默认值</i>: auto<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>btfType</b></td>
        <td>string</td>
        <td>
          解析时使用的初始类型。对于 kprobe 参数，Tetragon 在内核 BTF 中查找指定名称的结构体，将参数转换为该类型，再沿解析路径查找。对于 UprobeSpecs 和 UsdtSpecs，Tetragon 从 BTFPath 指定的 BTF 文件中查找类型。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfTypeModule</b></td>
        <td>string</td>
        <td>
          包含 BTFType 的内核模块。仅用于 kprobe 参数。该模块必须已经加载，并通过 /sys/kernel/btf 公开 BTF。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          在 JSON 中输出的标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>maxData</b></td>
        <td>boolean</td>
        <td>
          读取数据量上限（目前为 327360 字节）。此字段仅用于 char_buff 数据。设为 false（默认值）时，BPF 程序最多读取 4096 字节。在 5.4 及以上版本的内核中启用此标志后，Tetragon 最多可读取 327360 字节。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>resolve</b></td>
        <td>string</td>
        <td>
          解析指向指定属性的路径。<br/>
          <br/>
            <i>默认值</i>: <br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnCopy</b></td>
        <td>boolean</td>
        <td>
          此字段仅用于 char_buf 和 char_iovec 类型。所设参数在函数入口触发 kprobe 时可能尚未填充，因此要等到该符号的 kretprobe 触发时再读取。例如，传给 read(2) 的缓冲区要到 kretprobe 触发时才有内容。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeArgIndex</b></td>
        <td>integer</td>
        <td>
          已弃用，请改用 sizeFromArgIndex。指定与此参数对应的长度参数的位置，偏移量为 1。例如，索引为 2 时，sizeArgIndex 应设为 3。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeFromArgIndex</b></td>
        <td>integer</td>
        <td>
          与此参数对应的长度参数的位置。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>source</b></td>
        <td>string</td>
        <td>
          数据的来源。未指定时默认为函数参数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index].selectors[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspectracepointsindex)</sup></sup>


KProbeSelector 根据 PID 和函数参数为 kprobe 选出函数调用。`MatchPIDs` 和 `MatchArgs` 的结果按逻辑与组合。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          显示在状态和指标中的可读选择器标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>macros</b></td>
        <td>[]string</td>
        <td>
          在 spec.selectorsMacros 中定义的宏名列表。宏中的过滤条件追加到选择器相应的过滤条件列表中。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindexselectorsindexmatchactionsindex">matchActions</a></b></td>
        <td>[]object</td>
        <td>
          此选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindexselectorsindexmatchargsindex">matchArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindexselectorsindexmatchbinariesindex">matchBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindexselectorsindexmatchcel">matchCEL</a></b></td>
        <td>object</td>
        <td>
          用于匹配的 CEL 表达式，可引用以下变量。
 argX（如 arg0）：X 是参数在 Args 数组中的索引。
 dataX：X 是数据在 Data 数组中的索引。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindexselectorsindexmatchcapabilitiesindex">matchCapabilities</a></b></td>
        <td>[]object</td>
        <td>
          能力及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindexselectorsindexmatchcapabilitychangesindex">matchCapabilityChanges</a></b></td>
        <td>[]object</td>
        <td>
          能力变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindexselectorsindexmatchcmdargsindex">matchCmdArgs</a></b></td>
        <td>[]object</td>
        <td>
          命令行参数过滤条件列表。MatchCmdArgs 中各条件按逻辑与组合。索引从零开始，不计入 argv[0]。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindexselectorsindexmatchdataindex">matchData</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchData 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindexselectorsindexmatchnamespacechangesindex">matchNamespaceChanges</a></b></td>
        <td>[]object</td>
        <td>
          命名空间变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindexselectorsindexmatchnamespacesindex">matchNamespaces</a></b></td>
        <td>[]object</td>
        <td>
          命名空间及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindexselectorsindexmatchpidsindex">matchPIDs</a></b></td>
        <td>[]object</td>
        <td>
          进程 ID 过滤条件列表。MatchPIDs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindexselectorsindexmatchparentbinariesindex">matchParentBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按父进程执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindexselectorsindexmatchreturnactionsindex">matchReturnActions</a></b></td>
        <td>[]object</td>
        <td>
          MatchReturnArgs 选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindexselectorsindexmatchreturnargsindex">matchReturnArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchReturnArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindexselectorsindexmatchstatesindex">matchStates</a></b></td>
        <td>[]object</td>
        <td>
          待匹配的状态谓词。MatchStates 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindexselectorsindexmatchusercallersindex">matchUserCallers</a></b></td>
        <td>[]object</td>
        <td>
          调用者过滤条件列表。MatchUserCallers 中各条件按逻辑与组合。仅 uprobe 支持。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindexselectorsindexmatchworkloads">matchWorkloads</a></b></td>
        <td>object</td>
        <td>
          待匹配的工作负载。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index].selectors[index].matchActions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindexselectorsindexmatchactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index].selectors[index].matchActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspectracepointsindexselectorsindexmatchactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index].selectors[index].matchArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index].selectors[index].matchBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index].selectors[index].matchCEL
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspectracepointsindexselectorsindex)</sup></sup>


用于匹配的 CEL 表达式，可引用以下变量。
 `argX`（如 `arg0`）：`X` 是参数在 `Args` 数组中的索引。
 `dataX`：`X` 是数据在 `Data` 数组中的索引。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>expr</b></td>
        <td>string</td>
        <td>
          <br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index].selectors[index].matchCapabilities[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index].selectors[index].matchCapabilityChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index].selectors[index].matchCmdArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的命令行参数位置。索引从零开始，不计入表示二进制文件的 argv[0]。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
            <i>最大值</i>: 31<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与命令行参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index].selectors[index].matchData[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index].selectors[index].matchNamespaceChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间类型，例如 Mnt、Pid。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index].selectors[index].matchNamespaces[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>namespace</b></td>
        <td>enum</td>
        <td>
          命名空间选择器名称。<br/>
          <br/>
            <i>枚举</i>: Uts, Ipc, Mnt, Pid, PidForChildren, Net, Time, TimeForChildren, Cgroup, User<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间 ID。可用 host_ns 表示主机命名空间。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index].selectors[index].matchPIDs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          PID 选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]integer</td>
        <td>
          要匹配的进程 ID。内核仅匹配前 4 项。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followForks</b></td>
        <td>boolean</td>
        <td>
          匹配指定 PID 的所有后代进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>isNamespacePID</b></td>
        <td>boolean</td>
        <td>
          所给 PID 是否为命名空间内的 PID。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index].selectors[index].matchParentBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index].selectors[index].matchReturnActions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindexselectorsindexmatchreturnactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index].selectors[index].matchReturnActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspectracepointsindexselectorsindexmatchreturnactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index].selectors[index].matchReturnArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index].selectors[index].matchStates[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要匹配的状态对象名称。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          <br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          与状态值比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index].selectors[index].matchUserCallers[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspectracepointsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>depth</b></td>
        <td>string</td>
        <td>
          Depth 表示被探测函数到调用者的距离。深度为 1 时匹配直接调用者，为 2 时匹配上一层调用者，以此类推。设为 "any" 时，匹配调用栈上最近的 15 个调用者中的任意一个。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>endRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>path</b></td>
        <td>string</td>
        <td>
          调用函数所在二进制文件的路径。未指定时，在探针路径所指的二进制文件中查找符号。调用函数与被探测函数分别位于不同的二进制文件时可使用该字段，例如探测共享库中的函数时。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>startRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可从二进制文件的符号表获取这两个值。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>symbol</b></td>
        <td>string</td>
        <td>
          调用函数在 Path 指定的二进制文件中的符号。未指定 Path 时，在探针路径所指的二进制文件中查找该符号。可指定本字段，也可指定 StartRange 和 EndRange 来匹配调用函数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index].selectors[index].matchWorkloads
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspectracepointsindexselectorsindex)</sup></sup>


待匹配的工作负载。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindexselectorsindexmatchworkloadscontainerselector">containerSelector</a></b></td>
        <td>object</td>
        <td>
          ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 name 字段。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindexselectorsindexmatchworkloadshostselector">hostSelector</a></b></td>
        <td>object</td>
        <td>
          HostSelector 选出适用此策略的主机。目前只支持 ~（不选中任何主机）和 {}（选中所有主机）。<br/>
          <br/>
            <i>校验规则</i>:<li>!has(self.matchLabels) && !has(self.matchExpressions): hostSelector 必须为 null 或 {}。</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindexselectorsindexmatchworkloadspodselector">podSelector</a></b></td>
        <td>object</td>
        <td>
          PodSelector 选出适用此策略的 Pod。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index].selectors[index].matchWorkloads.containerSelector
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspectracepointsindexselectorsindexmatchworkloads)</sup></sup>


ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 `name` 字段。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindexselectorsindexmatchworkloadscontainerselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index].selectors[index].matchWorkloads.containerSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspectracepointsindexselectorsindexmatchworkloadscontainerselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index].selectors[index].matchWorkloads.hostSelector
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspectracepointsindexselectorsindexmatchworkloads)</sup></sup>


HostSelector 选出适用此策略的主机。目前只支持 `~`（不选中任何主机）和 `{}`（选中所有主机）。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindexselectorsindexmatchworkloadshostselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index].selectors[index].matchWorkloads.hostSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspectracepointsindexselectorsindexmatchworkloadshostselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index].selectors[index].matchWorkloads.podSelector
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspectracepointsindexselectorsindexmatchworkloads)</sup></sup>


PodSelector 选出适用此策略的 Pod。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspectracepointsindexselectorsindexmatchworkloadspodselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.tracepoints[index].selectors[index].matchWorkloads.podSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspectracepointsindexselectorsindexmatchworkloadspodselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspec)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>path</b></td>
        <td>string</td>
        <td>
          被追踪的二进制文件名称。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>addrs</b></td>
        <td>[]integer</td>
        <td>
          要追踪的地址列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexargsindex">args</a></b></td>
        <td>[]object</td>
        <td>
          纳入追踪输出的函数参数列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>binaryDigests</b></td>
        <td>[]string</td>
        <td>
          BinaryDigests 指定被追踪二进制文件的一组摘要。仅在文件摘要与其中一项匹配时，才安装 uprobe 或挂钩。可在 Tetragon 的追踪策略状态 API 中查看各挂钩的状态，确认是否已挂载。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfPath</b></td>
        <td>string</td>
        <td>
          被追踪二进制文件的 BTF 文件路径。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexdataindex">data</a></b></td>
        <td>[]object</td>
        <td>
          纳入追踪输出的数据列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexignore">ignore</a></b></td>
        <td>object</td>
        <td>
          忽略此 uprobe 的条件。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>message</b></td>
        <td>string</td>
        <td>
          事件输出中用于说明事件的简短消息，最多 256 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>offsets</b></td>
        <td>[]integer</td>
        <td>
          要追踪的偏移量列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>refCtrOffsets</b></td>
        <td>[]integer</td>
        <td>
          要追踪的 ref_ctr_offsets 列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>return</b></td>
        <td>boolean</td>
        <td>
          是否采集被追踪函数的返回值。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexreturnarg">returnArg</a></b></td>
        <td>object</td>
        <td>
          纳入追踪输出的返回值参数。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexselectorsindex">selectors</a></b></td>
        <td>[]object</td>
        <td>
          生成追踪输出前应用的选择器。各选择器按逻辑或组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>symbols</b></td>
        <td>[]string</td>
        <td>
          要追踪的符号列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>tags</b></td>
        <td>[]string</td>
        <td>
          对事件进行分类的标签，随事件一同输出。最多支持 16 个标签。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].args[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          参数的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          参数类型。<br/>
          <br/>
            <i>枚举</i>: auto, int, sint8, int8, uint8, sint16, int16, uint16, uint32, sint32, int32, ulong, uint64, size_t, long, sint64, int64, char_buf, char_iovec, skb, sock, sockaddr, socket, sockaddr_un, string, fd, file, filename, path, nop, bpf_attr, perf_event, bpf_map, user_namespace, capability, kiocb, iov_iter, cred, const_buf, load_info, module, syscall64, kernel_cap_t, cap_inheritable, cap_permitted, cap_effective, linux_binprm, data_loc, net_device, bpf_cmd, dentry, bpf_prog<br/>
            <i>默认值</i>: auto<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>btfType</b></td>
        <td>string</td>
        <td>
          解析时使用的初始类型。对于 kprobe 参数，Tetragon 在内核 BTF 中查找指定名称的结构体，将参数转换为该类型，再沿解析路径查找。对于 UprobeSpecs 和 UsdtSpecs，Tetragon 从 BTFPath 指定的 BTF 文件中查找类型。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfTypeModule</b></td>
        <td>string</td>
        <td>
          包含 BTFType 的内核模块。仅用于 kprobe 参数。该模块必须已经加载，并通过 /sys/kernel/btf 公开 BTF。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          在 JSON 中输出的标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>maxData</b></td>
        <td>boolean</td>
        <td>
          读取数据量上限（目前为 327360 字节）。此字段仅用于 char_buff 数据。设为 false（默认值）时，BPF 程序最多读取 4096 字节。在 5.4 及以上版本的内核中启用此标志后，Tetragon 最多可读取 327360 字节。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>resolve</b></td>
        <td>string</td>
        <td>
          解析指向指定属性的路径。<br/>
          <br/>
            <i>默认值</i>: <br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnCopy</b></td>
        <td>boolean</td>
        <td>
          此字段仅用于 char_buf 和 char_iovec 类型。所设参数在函数入口触发 kprobe 时可能尚未填充，因此要等到该符号的 kretprobe 触发时再读取。例如，传给 read(2) 的缓冲区要到 kretprobe 触发时才有内容。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeArgIndex</b></td>
        <td>integer</td>
        <td>
          已弃用，请改用 sizeFromArgIndex。指定与此参数对应的长度参数的位置，偏移量为 1。例如，索引为 2 时，sizeArgIndex 应设为 3。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeFromArgIndex</b></td>
        <td>integer</td>
        <td>
          与此参数对应的长度参数的位置。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>source</b></td>
        <td>string</td>
        <td>
          数据的来源。未指定时默认为函数参数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].data[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          参数的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          参数类型。<br/>
          <br/>
            <i>枚举</i>: auto, int, sint8, int8, uint8, sint16, int16, uint16, uint32, sint32, int32, ulong, uint64, size_t, long, sint64, int64, char_buf, char_iovec, skb, sock, sockaddr, socket, sockaddr_un, string, fd, file, filename, path, nop, bpf_attr, perf_event, bpf_map, user_namespace, capability, kiocb, iov_iter, cred, const_buf, load_info, module, syscall64, kernel_cap_t, cap_inheritable, cap_permitted, cap_effective, linux_binprm, data_loc, net_device, bpf_cmd, dentry, bpf_prog<br/>
            <i>默认值</i>: auto<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>btfType</b></td>
        <td>string</td>
        <td>
          解析时使用的初始类型。对于 kprobe 参数，Tetragon 在内核 BTF 中查找指定名称的结构体，将参数转换为该类型，再沿解析路径查找。对于 UprobeSpecs 和 UsdtSpecs，Tetragon 从 BTFPath 指定的 BTF 文件中查找类型。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfTypeModule</b></td>
        <td>string</td>
        <td>
          包含 BTFType 的内核模块。仅用于 kprobe 参数。该模块必须已经加载，并通过 /sys/kernel/btf 公开 BTF。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          在 JSON 中输出的标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>maxData</b></td>
        <td>boolean</td>
        <td>
          读取数据量上限（目前为 327360 字节）。此字段仅用于 char_buff 数据。设为 false（默认值）时，BPF 程序最多读取 4096 字节。在 5.4 及以上版本的内核中启用此标志后，Tetragon 最多可读取 327360 字节。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>resolve</b></td>
        <td>string</td>
        <td>
          解析指向指定属性的路径。<br/>
          <br/>
            <i>默认值</i>: <br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnCopy</b></td>
        <td>boolean</td>
        <td>
          此字段仅用于 char_buf 和 char_iovec 类型。所设参数在函数入口触发 kprobe 时可能尚未填充，因此要等到该符号的 kretprobe 触发时再读取。例如，传给 read(2) 的缓冲区要到 kretprobe 触发时才有内容。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeArgIndex</b></td>
        <td>integer</td>
        <td>
          已弃用，请改用 sizeFromArgIndex。指定与此参数对应的长度参数的位置，偏移量为 1。例如，索引为 2 时，sizeArgIndex 应设为 3。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeFromArgIndex</b></td>
        <td>integer</td>
        <td>
          与此参数对应的长度参数的位置。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>source</b></td>
        <td>string</td>
        <td>
          数据的来源。未指定时默认为函数参数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].ignore
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindex)</sup></sup>


忽略此 uprobe 的条件。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>digestVerificationFailure</b></td>
        <td>boolean</td>
        <td>
          被追踪的二进制文件摘要校验失败时，忽略该 uprobe。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].returnArg
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindex)</sup></sup>


纳入追踪输出的返回值参数。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          参数的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          参数类型。<br/>
          <br/>
            <i>枚举</i>: auto, int, sint8, int8, uint8, sint16, int16, uint16, uint32, sint32, int32, ulong, uint64, size_t, long, sint64, int64, char_buf, char_iovec, skb, sock, sockaddr, socket, sockaddr_un, string, fd, file, filename, path, nop, bpf_attr, perf_event, bpf_map, user_namespace, capability, kiocb, iov_iter, cred, const_buf, load_info, module, syscall64, kernel_cap_t, cap_inheritable, cap_permitted, cap_effective, linux_binprm, data_loc, net_device, bpf_cmd, dentry, bpf_prog<br/>
            <i>默认值</i>: auto<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>btfType</b></td>
        <td>string</td>
        <td>
          解析时使用的初始类型。对于 kprobe 参数，Tetragon 在内核 BTF 中查找指定名称的结构体，将参数转换为该类型，再沿解析路径查找。对于 UprobeSpecs 和 UsdtSpecs，Tetragon 从 BTFPath 指定的 BTF 文件中查找类型。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfTypeModule</b></td>
        <td>string</td>
        <td>
          包含 BTFType 的内核模块。仅用于 kprobe 参数。该模块必须已经加载，并通过 /sys/kernel/btf 公开 BTF。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          在 JSON 中输出的标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>maxData</b></td>
        <td>boolean</td>
        <td>
          读取数据量上限（目前为 327360 字节）。此字段仅用于 char_buff 数据。设为 false（默认值）时，BPF 程序最多读取 4096 字节。在 5.4 及以上版本的内核中启用此标志后，Tetragon 最多可读取 327360 字节。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>resolve</b></td>
        <td>string</td>
        <td>
          解析指向指定属性的路径。<br/>
          <br/>
            <i>默认值</i>: <br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnCopy</b></td>
        <td>boolean</td>
        <td>
          此字段仅用于 char_buf 和 char_iovec 类型。所设参数在函数入口触发 kprobe 时可能尚未填充，因此要等到该符号的 kretprobe 触发时再读取。例如，传给 read(2) 的缓冲区要到 kretprobe 触发时才有内容。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeArgIndex</b></td>
        <td>integer</td>
        <td>
          已弃用，请改用 sizeFromArgIndex。指定与此参数对应的长度参数的位置，偏移量为 1。例如，索引为 2 时，sizeArgIndex 应设为 3。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeFromArgIndex</b></td>
        <td>integer</td>
        <td>
          与此参数对应的长度参数的位置。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>source</b></td>
        <td>string</td>
        <td>
          数据的来源。未指定时默认为函数参数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].selectors[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindex)</sup></sup>


KProbeSelector 根据 PID 和函数参数为 kprobe 选出函数调用。`MatchPIDs` 和 `MatchArgs` 的结果按逻辑与组合。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          显示在状态和指标中的可读选择器标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>macros</b></td>
        <td>[]string</td>
        <td>
          在 spec.selectorsMacros 中定义的宏名列表。宏中的过滤条件追加到选择器相应的过滤条件列表中。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexselectorsindexmatchactionsindex">matchActions</a></b></td>
        <td>[]object</td>
        <td>
          此选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexselectorsindexmatchargsindex">matchArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexselectorsindexmatchbinariesindex">matchBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexselectorsindexmatchcel">matchCEL</a></b></td>
        <td>object</td>
        <td>
          用于匹配的 CEL 表达式，可引用以下变量。
 argX（如 arg0）：X 是参数在 Args 数组中的索引。
 dataX：X 是数据在 Data 数组中的索引。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexselectorsindexmatchcapabilitiesindex">matchCapabilities</a></b></td>
        <td>[]object</td>
        <td>
          能力及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexselectorsindexmatchcapabilitychangesindex">matchCapabilityChanges</a></b></td>
        <td>[]object</td>
        <td>
          能力变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexselectorsindexmatchcmdargsindex">matchCmdArgs</a></b></td>
        <td>[]object</td>
        <td>
          命令行参数过滤条件列表。MatchCmdArgs 中各条件按逻辑与组合。索引从零开始，不计入 argv[0]。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexselectorsindexmatchdataindex">matchData</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchData 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexselectorsindexmatchnamespacechangesindex">matchNamespaceChanges</a></b></td>
        <td>[]object</td>
        <td>
          命名空间变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexselectorsindexmatchnamespacesindex">matchNamespaces</a></b></td>
        <td>[]object</td>
        <td>
          命名空间及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexselectorsindexmatchpidsindex">matchPIDs</a></b></td>
        <td>[]object</td>
        <td>
          进程 ID 过滤条件列表。MatchPIDs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexselectorsindexmatchparentbinariesindex">matchParentBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按父进程执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexselectorsindexmatchreturnactionsindex">matchReturnActions</a></b></td>
        <td>[]object</td>
        <td>
          MatchReturnArgs 选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexselectorsindexmatchreturnargsindex">matchReturnArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchReturnArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexselectorsindexmatchstatesindex">matchStates</a></b></td>
        <td>[]object</td>
        <td>
          待匹配的状态谓词。MatchStates 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexselectorsindexmatchusercallersindex">matchUserCallers</a></b></td>
        <td>[]object</td>
        <td>
          调用者过滤条件列表。MatchUserCallers 中各条件按逻辑与组合。仅 uprobe 支持。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexselectorsindexmatchworkloads">matchWorkloads</a></b></td>
        <td>object</td>
        <td>
          待匹配的工作负载。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].selectors[index].matchActions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexselectorsindexmatchactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].selectors[index].matchActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindexselectorsindexmatchactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].selectors[index].matchArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].selectors[index].matchBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].selectors[index].matchCEL
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindexselectorsindex)</sup></sup>


用于匹配的 CEL 表达式，可引用以下变量。
 `argX`（如 `arg0`）：`X` 是参数在 `Args` 数组中的索引。
 `dataX`：`X` 是数据在 `Data` 数组中的索引。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>expr</b></td>
        <td>string</td>
        <td>
          <br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].selectors[index].matchCapabilities[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].selectors[index].matchCapabilityChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].selectors[index].matchCmdArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的命令行参数位置。索引从零开始，不计入表示二进制文件的 argv[0]。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
            <i>最大值</i>: 31<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与命令行参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].selectors[index].matchData[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].selectors[index].matchNamespaceChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间类型，例如 Mnt、Pid。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].selectors[index].matchNamespaces[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>namespace</b></td>
        <td>enum</td>
        <td>
          命名空间选择器名称。<br/>
          <br/>
            <i>枚举</i>: Uts, Ipc, Mnt, Pid, PidForChildren, Net, Time, TimeForChildren, Cgroup, User<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间 ID。可用 host_ns 表示主机命名空间。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].selectors[index].matchPIDs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          PID 选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]integer</td>
        <td>
          要匹配的进程 ID。内核仅匹配前 4 项。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followForks</b></td>
        <td>boolean</td>
        <td>
          匹配指定 PID 的所有后代进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>isNamespacePID</b></td>
        <td>boolean</td>
        <td>
          所给 PID 是否为命名空间内的 PID。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].selectors[index].matchParentBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].selectors[index].matchReturnActions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexselectorsindexmatchreturnactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].selectors[index].matchReturnActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindexselectorsindexmatchreturnactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].selectors[index].matchReturnArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].selectors[index].matchStates[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要匹配的状态对象名称。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          <br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          与状态值比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].selectors[index].matchUserCallers[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>depth</b></td>
        <td>string</td>
        <td>
          Depth 表示被探测函数到调用者的距离。深度为 1 时匹配直接调用者，为 2 时匹配上一层调用者，以此类推。设为 "any" 时，匹配调用栈上最近的 15 个调用者中的任意一个。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>endRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>path</b></td>
        <td>string</td>
        <td>
          调用函数所在二进制文件的路径。未指定时，在探针路径所指的二进制文件中查找符号。调用函数与被探测函数分别位于不同的二进制文件时可使用该字段，例如探测共享库中的函数时。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>startRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可从二进制文件的符号表获取这两个值。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>symbol</b></td>
        <td>string</td>
        <td>
          调用函数在 Path 指定的二进制文件中的符号。未指定 Path 时，在探针路径所指的二进制文件中查找该符号。可指定本字段，也可指定 StartRange 和 EndRange 来匹配调用函数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].selectors[index].matchWorkloads
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindexselectorsindex)</sup></sup>


待匹配的工作负载。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexselectorsindexmatchworkloadscontainerselector">containerSelector</a></b></td>
        <td>object</td>
        <td>
          ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 name 字段。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexselectorsindexmatchworkloadshostselector">hostSelector</a></b></td>
        <td>object</td>
        <td>
          HostSelector 选出适用此策略的主机。目前只支持 ~（不选中任何主机）和 {}（选中所有主机）。<br/>
          <br/>
            <i>校验规则</i>:<li>!has(self.matchLabels) && !has(self.matchExpressions): hostSelector 必须为 null 或 {}。</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexselectorsindexmatchworkloadspodselector">podSelector</a></b></td>
        <td>object</td>
        <td>
          PodSelector 选出适用此策略的 Pod。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].selectors[index].matchWorkloads.containerSelector
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindexselectorsindexmatchworkloads)</sup></sup>


ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 `name` 字段。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexselectorsindexmatchworkloadscontainerselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].selectors[index].matchWorkloads.containerSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindexselectorsindexmatchworkloadscontainerselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].selectors[index].matchWorkloads.hostSelector
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindexselectorsindexmatchworkloads)</sup></sup>


HostSelector 选出适用此策略的主机。目前只支持 `~`（不选中任何主机）和 `{}`（选中所有主机）。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexselectorsindexmatchworkloadshostselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].selectors[index].matchWorkloads.hostSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindexselectorsindexmatchworkloadshostselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].selectors[index].matchWorkloads.podSelector
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindexselectorsindexmatchworkloads)</sup></sup>


PodSelector 选出适用此策略的 Pod。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspecuprobesindexselectorsindexmatchworkloadspodselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.uprobes[index].selectors[index].matchWorkloads.podSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecuprobesindexselectorsindexmatchworkloadspodselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspec)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          USDT 名称。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>path</b></td>
        <td>string</td>
        <td>
          被追踪的二进制文件名称。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>provider</b></td>
        <td>string</td>
        <td>
          USDT 提供程序名称。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindexargsindex">args</a></b></td>
        <td>[]object</td>
        <td>
          纳入追踪输出的函数参数列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfPath</b></td>
        <td>string</td>
        <td>
          被追踪二进制文件的 BTF 文件路径。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>message</b></td>
        <td>string</td>
        <td>
          事件输出中用于说明事件的简短消息，最多 256 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindexselectorsindex">selectors</a></b></td>
        <td>[]object</td>
        <td>
          生成追踪输出前应用的选择器。各选择器按逻辑或组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>tags</b></td>
        <td>[]string</td>
        <td>
          对事件进行分类的标签，随事件一同输出。最多支持 16 个标签。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index].args[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecusdtsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          参数的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          参数类型。<br/>
          <br/>
            <i>枚举</i>: auto, int, sint8, int8, uint8, sint16, int16, uint16, uint32, sint32, int32, ulong, uint64, size_t, long, sint64, int64, char_buf, char_iovec, skb, sock, sockaddr, socket, sockaddr_un, string, fd, file, filename, path, nop, bpf_attr, perf_event, bpf_map, user_namespace, capability, kiocb, iov_iter, cred, const_buf, load_info, module, syscall64, kernel_cap_t, cap_inheritable, cap_permitted, cap_effective, linux_binprm, data_loc, net_device, bpf_cmd, dentry, bpf_prog<br/>
            <i>默认值</i>: auto<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>btfType</b></td>
        <td>string</td>
        <td>
          解析时使用的初始类型。对于 kprobe 参数，Tetragon 在内核 BTF 中查找指定名称的结构体，将参数转换为该类型，再沿解析路径查找。对于 UprobeSpecs 和 UsdtSpecs，Tetragon 从 BTFPath 指定的 BTF 文件中查找类型。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>btfTypeModule</b></td>
        <td>string</td>
        <td>
          包含 BTFType 的内核模块。仅用于 kprobe 参数。该模块必须已经加载，并通过 /sys/kernel/btf 公开 BTF。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          在 JSON 中输出的标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>maxData</b></td>
        <td>boolean</td>
        <td>
          读取数据量上限（目前为 327360 字节）。此字段仅用于 char_buff 数据。设为 false（默认值）时，BPF 程序最多读取 4096 字节。在 5.4 及以上版本的内核中启用此标志后，Tetragon 最多可读取 327360 字节。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>resolve</b></td>
        <td>string</td>
        <td>
          解析指向指定属性的路径。<br/>
          <br/>
            <i>默认值</i>: <br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>returnCopy</b></td>
        <td>boolean</td>
        <td>
          此字段仅用于 char_buf 和 char_iovec 类型。所设参数在函数入口触发 kprobe 时可能尚未填充，因此要等到该符号的 kretprobe 触发时再读取。例如，传给 read(2) 的缓冲区要到 kretprobe 触发时才有内容。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeArgIndex</b></td>
        <td>integer</td>
        <td>
          已弃用，请改用 sizeFromArgIndex。指定与此参数对应的长度参数的位置，偏移量为 1。例如，索引为 2 时，sizeArgIndex 应设为 3。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sizeFromArgIndex</b></td>
        <td>integer</td>
        <td>
          与此参数对应的长度参数的位置。此字段仅用于 char_buf 和 char_iovec 类型。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>source</b></td>
        <td>string</td>
        <td>
          数据的来源。未指定时默认为函数参数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index].selectors[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecusdtsindex)</sup></sup>


KProbeSelector 根据 PID 和函数参数为 kprobe 选出函数调用。`MatchPIDs` 和 `MatchArgs` 的结果按逻辑与组合。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>label</b></td>
        <td>string</td>
        <td>
          显示在状态和指标中的可读选择器标签。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>macros</b></td>
        <td>[]string</td>
        <td>
          在 spec.selectorsMacros 中定义的宏名列表。宏中的过滤条件追加到选择器相应的过滤条件列表中。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindexselectorsindexmatchactionsindex">matchActions</a></b></td>
        <td>[]object</td>
        <td>
          此选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindexselectorsindexmatchargsindex">matchArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindexselectorsindexmatchbinariesindex">matchBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindexselectorsindexmatchcel">matchCEL</a></b></td>
        <td>object</td>
        <td>
          用于匹配的 CEL 表达式，可引用以下变量。
 argX（如 arg0）：X 是参数在 Args 数组中的索引。
 dataX：X 是数据在 Data 数组中的索引。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindexselectorsindexmatchcapabilitiesindex">matchCapabilities</a></b></td>
        <td>[]object</td>
        <td>
          能力及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindexselectorsindexmatchcapabilitychangesindex">matchCapabilityChanges</a></b></td>
        <td>[]object</td>
        <td>
          能力变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindexselectorsindexmatchcmdargsindex">matchCmdArgs</a></b></td>
        <td>[]object</td>
        <td>
          命令行参数过滤条件列表。MatchCmdArgs 中各条件按逻辑与组合。索引从零开始，不计入 argv[0]。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindexselectorsindexmatchdataindex">matchData</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchData 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindexselectorsindexmatchnamespacechangesindex">matchNamespaceChanges</a></b></td>
        <td>[]object</td>
        <td>
          命名空间变更的 ID。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindexselectorsindexmatchnamespacesindex">matchNamespaces</a></b></td>
        <td>[]object</td>
        <td>
          命名空间及其 ID 的列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindexselectorsindexmatchpidsindex">matchPIDs</a></b></td>
        <td>[]object</td>
        <td>
          进程 ID 过滤条件列表。MatchPIDs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindexselectorsindexmatchparentbinariesindex">matchParentBinaries</a></b></td>
        <td>[]object</td>
        <td>
          按父进程执行的二进制文件名筛选的条件列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindexselectorsindexmatchreturnactionsindex">matchReturnActions</a></b></td>
        <td>[]object</td>
        <td>
          MatchReturnArgs 选择器匹配时执行的操作列表。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindexselectorsindexmatchreturnargsindex">matchReturnArgs</a></b></td>
        <td>[]object</td>
        <td>
          参数过滤条件列表。MatchReturnArgs 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindexselectorsindexmatchstatesindex">matchStates</a></b></td>
        <td>[]object</td>
        <td>
          待匹配的状态谓词。MatchStates 中各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindexselectorsindexmatchusercallersindex">matchUserCallers</a></b></td>
        <td>[]object</td>
        <td>
          调用者过滤条件列表。MatchUserCallers 中各条件按逻辑与组合。仅 uprobe 支持。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindexselectorsindexmatchworkloads">matchWorkloads</a></b></td>
        <td>object</td>
        <td>
          待匹配的工作负载。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index].selectors[index].matchActions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindexselectorsindexmatchactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index].selectors[index].matchActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecusdtsindexselectorsindexmatchactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index].selectors[index].matchArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index].selectors[index].matchBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index].selectors[index].matchCEL
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecusdtsindexselectorsindex)</sup></sup>


用于匹配的 CEL 表达式，可引用以下变量。
 `argX`（如 `arg0`）：`X` 是参数在 `Args` 数组中的索引。
 `dataX`：`X` 是数据在 `Data` 数组中的索引。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>expr</b></td>
        <td>string</td>
        <td>
          <br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index].selectors[index].matchCapabilities[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index].selectors[index].matchCapabilityChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的能力。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>isNamespaceCapability</b></td>
        <td>boolean</td>
        <td>
          指定的能力是否为命名空间能力。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>enum</td>
        <td>
          能力类型。<br/>
          <br/>
            <i>枚举</i>: Effective, Inheritable, Permitted<br/>
            <i>默认值</i>: Effective<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index].selectors[index].matchCmdArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的命令行参数位置。索引从零开始，不计入表示二进制文件的 argv[0]。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
            <i>最大值</i>: 31<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与命令行参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index].selectors[index].matchData[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index].selectors[index].matchNamespaceChanges[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间类型，例如 Mnt、Pid。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index].selectors[index].matchNamespaces[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>namespace</b></td>
        <td>enum</td>
        <td>
          命名空间选择器名称。<br/>
          <br/>
            <i>枚举</i>: Uts, Ipc, Mnt, Pid, PidForChildren, Net, Time, TimeForChildren, Cgroup, User<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          命名空间选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          要匹配的命名空间 ID。可用 host_ns 表示主机命名空间。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index].selectors[index].matchPIDs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          PID 选择器运算符。<br/>
          <br/>
            <i>枚举</i>: In, NotIn<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]integer</td>
        <td>
          要匹配的进程 ID。内核仅匹配前 4 项。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followForks</b></td>
        <td>boolean</td>
        <td>
          匹配指定 PID 的所有后代进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>isNamespacePID</b></td>
        <td>boolean</td>
        <td>
          所给 PID 是否为命名空间内的 PID。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index].selectors[index].matchParentBinaries[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Prefix, NotPrefix, Postfix, NotPostfix<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>followChildren</b></td>
        <td>boolean</td>
        <td>
          同时匹配指定二进制文件启动的子进程。<br/>
          <br/>
            <i>默认值</i>: false<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index].selectors[index].matchReturnActions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>action</b></td>
        <td>enum</td>
        <td>
          要执行的操作。Override 操作根据指定的参数分为三种。
  1. 覆盖函数返回值
       支持的挂钩：kprobe、uprobe、LSM
       参数：ArgError（返回值）
  2. 覆盖寄存器的值
       支持的挂钩：uprobe
       参数：ArgRegs
  3. 改写函数调用
       支持的挂钩：uprobe
       参数三选一：
       - ArgNewSymbol：改为调用二进制文件中的新符号
       - ArgNewAddr：改为调用二进制文件中的新地址
       - ArgNewOffset：改为调用二进制文件中指定偏移量处的符号<br/>
          <br/>
            <i>枚举</i>: Post, Sigkill, Override, GetUrl, DnsLookup, NoPost, Signal, TrackSock, UntrackSock, NotifyEnforcer, CleanupEnforcerNotification, Set, UpdateState<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>argError</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的错误值。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argFqdn</b></td>
        <td>string</td>
        <td>
          dnsLookup 操作要查询的完全限定域名（FQDN）。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argIndex</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewAddr</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号地址，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewOffset</b></td>
        <td>integer</td>
        <td>
          Override 操作使用的新符号偏移量，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argNewSymbol</b></td>
        <td>string</td>
        <td>
          Override 操作使用的新符号名，仅用于 uprobe。新符号必须与该 uprobe 追踪的符号二进制兼容。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argRegs</b></td>
        <td>[]string</td>
        <td>
          Override 操作使用的参数值，仅用于 uprobe。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSig</b></td>
        <td>integer</td>
        <td>
          Signal 操作使用的信号编号。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argSock</b></td>
        <td>integer</td>
        <td>
          trackSock 和 untrackSock 操作所使用的套接字参数索引。<br/>
          <br/>
            <i>格式</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argUrl</b></td>
        <td>string</td>
        <td>
          getUrl 操作请求的 URL。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>argValue</b></td>
        <td>integer</td>
        <td>
          Set 操作使用的参数值。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>imaHash</b></td>
        <td>boolean</td>
        <td>
          启用从完整性子系统采集文件哈希。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>kernelStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用内核栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimit</b></td>
        <td>string</td>
        <td>
          在指定时段内，不重复发布相同的消息。可按秒（默认，或使用后缀 s）、分钟（后缀 m）或小时（后缀 h）指定时长。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>rateLimitScope</b></td>
        <td>string</td>
        <td>
          限速参数的作用范围。"thread"（默认）按线程限速，"process" 按进程限速，同一进程的所有线程共享限额。"global" 在全局限速，触发操作的进程或线程共享限额。仅在 Post 操作中设置了 rateLimit 时有效。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>sopath</b></td>
        <td>string</td>
        <td>
          使用 ArgNewSymbol、ArgNewAddr 或 ArgNewOffset 时，此参数指示从 `sopath` 对应的共享对象加载新符号。`sopath` 完整路径最长 127 个字符，路径的最后一部分（即库名）最长 31 个字符。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindexselectorsindexmatchreturnactionsindexstate">state</a></b></td>
        <td>object</td>
        <td>
          要执行的状态操作。仅适用于 UpdateState 操作。<br/>
          <br/>
            <i>校验规则</i>:<li>has(self.operator) && (self.operator == 'Set' ? has(self.value) : !has(self.value)): Set 必须指定值，Delete 禁止指定值</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>userStackTrace</b></td>
        <td>boolean</td>
        <td>
          启用用户态栈追踪导出。仅适用于 Post 操作。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index].selectors[index].matchReturnActions[index].state
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecusdtsindexselectorsindexmatchreturnactionsindex)</sup></sup>


要执行的状态操作。仅适用于 `UpdateState` 操作。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要更新的状态对象。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          要对该状态执行的操作。<br/>
          <br/>
            <i>枚举</i>: Set, Delete<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          要赋予状态的无符号 64 位整数。仅适用于 Set 运算符。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index].selectors[index].matchReturnArgs[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          过滤操作。

注意，CelExpr 运算符已弃用，将在 Tetragon OSS v1.9.0 中移除，请改用 MatchCEL 选择器。<br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual, Prefix, NotPrefix, Postfix, NotPostfix, GreaterThan, LessThan, GT, LT, Mask, SPort, NotSPort, SPortPriv, NotSportPriv, DPort, NotDPort, DPortPriv, NotDPortPriv, SAddr, NotSAddr, DAddr, NotDAddr, Protocol, Family, State, InMap, NotInMap, CapabilitiesGained, InRange, NotInRange, SubString, SubStringIgnCase, CelExpr, FileType, NotFileType<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>args</b></td>
        <td>[]integer</td>
        <td>
          要应用过滤条件的操作数在规范文件中的位置。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>index</b></td>
        <td>integer</td>
        <td>
          要应用过滤条件的参数在函数原型中的位置。<br/>
          <br/>
            <i>格式</i>: int32<br/>
            <i>最小值</i>: 0<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          与参数比较的值。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index].selectors[index].matchStates[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          要匹配的状态对象名称。必须引用已定义的状态对象。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          <br/>
          <br/>
            <i>枚举</i>: Equal, NotEqual<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>value</b></td>
        <td>string</td>
        <td>
          与状态值比较的值。<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index].selectors[index].matchUserCallers[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecusdtsindexselectorsindex)</sup></sup>




<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>depth</b></td>
        <td>string</td>
        <td>
          Depth 表示被探测函数到调用者的距离。深度为 1 时匹配直接调用者，为 2 时匹配上一层调用者，以此类推。设为 "any" 时，匹配调用栈上最近的 15 个调用者中的任意一个。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>endRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>path</b></td>
        <td>string</td>
        <td>
          调用函数所在二进制文件的路径。未指定时，在探针路径所指的二进制文件中查找符号。调用函数与被探测函数分别位于不同的二进制文件时可使用该字段，例如探测共享库中的函数时。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>startRange</b></td>
        <td>integer</td>
        <td>
          StartRange 和 EndRange 一起指定要匹配的调用者地址范围，设置其中一项时也必须设置另一项。可从二进制文件的符号表获取这两个值。可指定 Symbol，也可指定这两个边界来匹配调用函数。<br/>
          <br/>
            <i>格式</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>symbol</b></td>
        <td>string</td>
        <td>
          调用函数在 Path 指定的二进制文件中的符号。未指定 Path 时，在探针路径所指的二进制文件中查找该符号。可指定本字段，也可指定 StartRange 和 EndRange 来匹配调用函数。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index].selectors[index].matchWorkloads
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecusdtsindexselectorsindex)</sup></sup>


待匹配的工作负载。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindexselectorsindexmatchworkloadscontainerselector">containerSelector</a></b></td>
        <td>object</td>
        <td>
          ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 name 字段。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindexselectorsindexmatchworkloadshostselector">hostSelector</a></b></td>
        <td>object</td>
        <td>
          HostSelector 选出适用此策略的主机。目前只支持 ~（不选中任何主机）和 {}（选中所有主机）。<br/>
          <br/>
            <i>校验规则</i>:<li>!has(self.matchLabels) && !has(self.matchExpressions): hostSelector 必须为 null 或 {}。</li>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindexselectorsindexmatchworkloadspodselector">podSelector</a></b></td>
        <td>object</td>
        <td>
          PodSelector 选出适用此策略的 Pod。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index].selectors[index].matchWorkloads.containerSelector
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecusdtsindexselectorsindexmatchworkloads)</sup></sup>


ContainerSelector 选出适用此策略的容器。容器字段与标签采用相同的映射结构，字段名对应标签的“键”，字段值对应标签的“值”。目前只支持 `name` 字段。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindexselectorsindexmatchworkloadscontainerselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index].selectors[index].matchWorkloads.containerSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecusdtsindexselectorsindexmatchworkloadscontainerselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index].selectors[index].matchWorkloads.hostSelector
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecusdtsindexselectorsindexmatchworkloads)</sup></sup>


HostSelector 选出适用此策略的主机。目前只支持 `~`（不选中任何主机）和 `{}`（选中所有主机）。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindexselectorsindexmatchworkloadshostselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index].selectors[index].matchWorkloads.hostSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecusdtsindexselectorsindexmatchworkloadshostselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index].selectors[index].matchWorkloads.podSelector
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecusdtsindexselectorsindexmatchworkloads)</sup></sup>


PodSelector 选出适用此策略的 Pod。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#tracingpolicynamespacedspecusdtsindexselectorsindexmatchworkloadspodselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions 是标签选择器条件的列表，各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels 由 {key,value} 键值对组成。其中每个键值对都等价于一个 matchExpressions 条目，该条目的 key 字段为 "key"，运算符为 "In"，values 数组只包含 "value"。各条件按逻辑与组合。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TracingPolicyNamespaced.spec.usdts[index].selectors[index].matchWorkloads.podSelector.matchExpressions[index]
<sup><sup>[↩ 上一级](#tracingpolicynamespacedspecusdtsindexselectorsindexmatchworkloadspodselector)</sup></sup>


标签选择器条件包含一个键、一组值和一个定义键与值之间关系的运算符。

<table>
    <thead>
        <tr>
            <th>名称</th>
            <th>类型</th>
            <th>说明</th>
            <th>必填</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key 是选择器作用的标签键。<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>enum</td>
        <td>
          operator 定义键与一组值之间的关系。有效运算符为 In、NotIn、Exists 和 DoesNotExist。<br/>
          <br/>
            <i>枚举</i>: In, NotIn, Exists, DoesNotExist<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values 是字符串数组。运算符为 In 或 NotIn 时，该数组必须非空。运算符为 Exists 或 DoesNotExist 时，该数组必须为空。应用策略合并补丁（strategic merge patch）时，该数组会被整体替换。<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table> 
