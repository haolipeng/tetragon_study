---
title: "配置运行时挂钩"
linkTitle: "运行时挂钩"
weight: 3
description: "配置运行时挂钩"
---

概念介绍见 [Tetragon 运行时挂钩]({{< ref "/docs/concepts/runtime-hooks" >}})。


## 安装带运行时挂钩的 Tetragon {#install-tetragon-with-runtime-hooks}

本例使用 `minikube`，因为它同时支持 `cri-o` 和 `containerd`。这些步骤也适用于其他平台。

### 搭建集群 {#setup-cluster}

{{< tabpane text=true >}}

{{% tab "minikube（使用 CRI-O）" %}}

```shell
minikube start --driver=kvm2 --container-runtime=cri-o
```
{{% /tab %}}

{{% tab "minikube（使用 containerd）" %}}

```shell
minikube start --driver=kvm2 --container-runtime=containerd
```

Tetragon 运行时挂钩使用 [NRI](https://github.com/containerd/nri)。containerd 从 2.0 起[默认启用 NRI](https://github.com/containerd/containerd/blob/main/docs/NRI.md#disabling-nri-support-in-containerd)。使用 1.7 时，需要在配置中手动启用。

添加类似以下的配置节：
```toml
[plugins."io.containerd.nri.v1.nri"]
  disable = false
  disable_connections = false
  plugin_config_path = "/etc/nri/conf.d"
  plugin_path = "/opt/nri/plugins"
  plugin_registration_timeout = "5s"
  plugin_request_timeout = "2s"
  socket_path = "/var/run/nri/nri.sock"
```

该配置节应写入 containerd 的配置文件，例如 `/etc/containerd/config.toml`。

可使用 `minikube-install-hook` 脚本修改配置文件：
```shell
./contrib/tetragon-rthooks/scripts/minikube-install-hook.sh --nri
```

脚本会更新配置并重启 containerd。

{{% /tab %}}

{{% tab "kind（使用 containerd）" %}}

Kind 目前[仅支持 containerd](https://kind.sigs.k8s.io/docs/design/principles/#target-cri-functionality)。

```shell
cat <<EOF > kind-config.yaml
apiVersion: kind.x-k8s.io/v1alpha4
kind: Cluster
nodes:
  - role: control-plane
    extraMounts:
      - hostPath: /proc
        containerPath: /procHost
EOF
kind create cluster --config kind-config.yaml
EXTRA_HELM_FLAGS=(--set tetragon.hostProcPath=/procHost) # flags for helm install
```

Tetragon 运行时挂钩使用 [NRI](https://github.com/containerd/nri)。containerd 从 2.0 起[默认启用 NRI](https://github.com/containerd/containerd/blob/main/docs/NRI.md#disabling-nri-support-in-containerd)。使用 1.7 时，需要在配置中手动启用。

可以通过以下命令检查 containerd 版本：

```shell
docker exec -it kind-control-plane crictl version
```

输出应类似如下：

```shell
Version:  0.1.0
RuntimeName:  containerd
RuntimeVersion:  v1.7.18
RuntimeApiVersion:  v1
```

如果 containerd 版本低于 2.0，可通过 `kind-hook-setup.sh` 脚本修改配置文件：

```shell
./contrib/tetragon-rthooks/scripts/kind-hook-setup.sh
```

脚本会更新配置并重启 containerd。


{{% /tab %}}

{{< /tabpane >}}

### 安装 Tetragon {#install-tetragon}

```shell
helm repo add cilium https://helm.cilium.io
helm repo update
```

{{< tabpane lang=shell >}}
{{< tab "CRI-O (oci-hooks)" >}}
helm install \
   --namespace kube-system \
   --set rthooks.enabled=true \
   --set rthooks.interface=oci-hooks \
   ${EXTRA_HELM_FLAGS[@]} \
   tetragon cilium/tetragon
{{< /tab >}}
{{< tab "Containerd (nri-hook)" >}}
helm install \
   --namespace kube-system \
   --set rthooks.enabled=true \
   --set rthooks.interface=nri-hook \
   ${EXTRA_HELM_FLAGS[@]} \
   tetragon cilium/tetragon
{{< /tab >}}
{{< /tabpane >}}

```shell
kubectl -n kube-system get pods | grep tetragon
```

输出类似如下：
```
tetragon-hpjwq                       2/2     Running   0          2m42s
tetragon-operator-664ddc8957-9lmd2   1/1     Running   0          2m42s
tetragon-rthooks-m24xr               1/1     Running   0          2m42s
```

### 测试运行时挂钩 {#test-runtime-hooks}

启动一个 Pod：
```shell
kubectl run test --image=debian  --rm -it -- /bin/bash
```

查看日志：

{{< tabpane lang=shell >}}
{{< tab "minikube" >}}
minikube ssh 'tail -1 /opt/tetragon/tetragon-oci-hook.log'
{{< /tab >}}
{{< tab "kind" >}}
docker exec kind-control-plane sh -c 'tail -1 /opt/tetragon/tetragon-oci-hook.log'
{{< /tab >}}
{{< /tabpane >}}

输出：
```json
{"time":"2024-07-01T10:57:21.435689144Z","level":"INFO","msg":"hook request to agent succeeded","hook":"create-container","start-time":"2024-07-01T10:57:21.433755984Z","req-cgroups":"/kubepods/besteffort/podd4e74de2-0db8-4143-ae55-695b2489c727/crio-828977b42e3149b502b31708778d0c057efbce038af80d0882ed3e0cb0ff8796","req-rootdir":"/run/containers/storage/overlay-containers/828977b42e3149b502b31708778d0c057efbce038af80d0882ed3e0cb0ff8796/userdata","req-containerName":"test"}
```

## 配置运行时挂钩的安装方式 {#configuring-runtime-hooks-installation}

### 安装目录（`installDir`） {#installation-directory-installdir}

Tetragon 运行时挂钩需要在宿主机上安装 `tetragon-oci-hook` 二进制文件。由 `tetragon-rthooks` DaemonSet 执行安装，默认目录为 `/opt/tetragon`。

在某些系统上，`/opt` 是只读挂载，会导致类似下方的错误：

```
Warning  FailedMount  8s (x5 over 15s)  kubelet            MountVolume.SetUp failed for volume "oci-hook-install-path" : mkdir /opt/tetragon: read-only file system                                                                                                                                     (6 results) [48/6775]
```

可以使用 `rthooks.installDir` Helm 变量选择其他安装位置。例如：

```
--set rthooks.installDir=/run/tetragon
```


### 连接失败时的检查（`failAllowNamespaces` 和 `failAllowNamespacesRegex`） {#failure-check-failallownamespaces-and-failallownamespacesregex}

默认情况下，`tetragon-oci-hook` 将日志写入 `/opt/tetragon/tetragon-oci-hook.log`。查看文件可见以下消息。

```json
{"time":"2024-03-05T15:18:52.669044463Z","level":"WARN","msg":"hook request to the agent failed","hook":"create-container","start-time":"2024-03-05T15:18:42.667916779Z","req-cgroups":"/kubepods/besteffort/pod43ec7f32-3c9f-429f-a01c-fbaafff9f8e1/crio-1d18fd58f0879f6152a1c421f8f1e0987845394ee17001a16bee2df441c112f3","req-rootdir":"/run/containers/storage/overlay-containers/1d18fd58f0879f6152a1c421f8f1e0987845394ee17001a16bee2df441c112f3/userdata","err":"connecting to agent (context deadline exceeded) failed: unix:///var/run/tetragon/tetragon.sock"}
{"time":"2024-03-05T15:18:52.66912411Z","level":"INFO","msg":"failCheck determined that we should not fail this container, even if there was an error","hook":"create-container","start-time":"2024-03-05T15:18:42.667916779Z"}
{"time":"2024-03-05T15:18:53.01093915Z","level":"WARN","msg":"hook request to the agent failed","hook":"create-container","start-time":"2024-03-05T15:18:43.01005032Z","req-cgroups":"/kubepods/burstable/pod60f971e6-ac38-4aa0-b2d3-549333b2c803/crio-c0bf4e38bfa4ed5c58dd314d505f8b6a0f513d2f2de4dc4aa86a55c7c3e963ab","req-rootdir":"/run/containers/storage/overlay-containers/c0bf4e38bfa4ed5c58dd314d505f8b6a0f513d2f2de4dc4aa86a55c7c3e963ab/userdata","err":"connecting to agent (context deadline exceeded) failed: unix:///var/run/tetragon/tetragon.sock"}
{"time":"2024-03-05T15:18:53.010999098Z","level":"INFO","msg":"failCheck determined that we should not fail this container, even if there was an error","hook":"create-container","start-time":"2024-03-05T15:18:43.01005032Z"}
{"time":"2024-03-05T15:19:04.034580703Z","level":"WARN","msg":"hook request to the agent failed","hook":"create-container","start-time":"2024-03-05T15:18:54.033449685Z","req-cgroups":"/kubepods/besteffort/pod43ec7f32-3c9f-429f-a01c-fbaafff9f8e1/crio-d95e61f118557afdf3713362b9034231fee9bd7033fc8e7cc17d1efccac6f54f","req-rootdir":"/run/containers/storage/overlay-containers/d95e61f118557afdf3713362b9034231fee9bd7033fc8e7cc17d1efccac6f54f/userdata","err":"connecting to agent (context deadline exceeded) failed: unix:///var/run/tetragon/tetragon.sock"}
{"time":"2024-03-05T15:19:04.03463995Z","level":"INFO","msg":"failCheck determined that we should not fail this container, even if there was an error","hook":"create-container","start-time":"2024-03-05T15:18:54.033449685Z"}
```

要理解这些消息，可以先看 `tetragon-oci-hook` 无法联系 Tetragon Agent 时应如何处理。

你可能希望阻止某些工作负载运行，同时允许 Tetragon 自己的 Pod 等其他工作负载启动。为此，`tetragon-oci-hook` 会检查容器注解，默认允许与 Tetragon 同一命名空间的容器启动。上文是关于 Tetragon 容器（`tetragon-operator` 和 `tetragon`）的消息，表示容器获准启动。

可以指定其他命名空间，使其中的容器在联系不到 Tetragon Agent 时仍能启动。有两种互补的选项。

#### 命名空间的准确名称（`failAllowNamespaces`） {#exact-namespace-names-failallownamespaces}

使用 `rthooks.failAllowNamespaces` 提供逗号分隔的命名空间名称列表，按完整名称匹配。

```yaml
rthooks:
  enabled: true
  failAllowNamespaces: namespace1,namespace2
```

#### 命名空间的正则模式（`failAllowNamespacesRegex`） {#namespace-regex-patterns-failallownamespacesregex}

使用 `rthooks.failAllowNamespacesRegex` 提供 [RE2 正则表达式](https://github.com/google/re2/wiki/Syntax)列表。容器的命名空间匹配任一表达式即可启动。默认匹配子串，若要匹配整个字符串，请使用 `^` 和 `$` 锚点：

- `^kube-.*$`，匹配前缀（以 `kube-` 开头的任意命名空间）
- `^.*-system$`，匹配后缀（以 `-system` 结尾的任意命名空间）
- `^foo-.*-bar$`，同时匹配前后缀（以 `foo-` 开头且以 `-bar` 结尾的任意命名空间）
- `.*`，匹配任意命名空间（对所有命名空间禁用挂钩）

{{< note >}}
不使用锚点时，`acme-` 这样的模式也会匹配包含该子串的命名空间，例如 `not-acme-foo`。要精确匹配，请使用 `^` 和 `$`。
{{< /note >}}

```yaml
rthooks:
  enabled: true
  failAllowNamespacesRegex:
    - "^acme-.*$"
    - "^dev-.*$"
```

两种选项可以组合使用。命名空间只需符合某个准确名称或正则模式，容器即可启动：

```yaml
rthooks:
  enabled: true
  failAllowNamespaces: kube-system
  failAllowNamespacesRegex:
    - "^acme-.*$"
    - "^dev-.*$"
```

{{< note >}}
如果容器注解中缺少 Pod 的命名空间注解，挂钩默认始终阻止容器启动。通过 `extraHookArgs` 设置 `fail-cel-expr` 时，该表达式始终优先，两个选项都会被忽略。
{{< /note >}}
