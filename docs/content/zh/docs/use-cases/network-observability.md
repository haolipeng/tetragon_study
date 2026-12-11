---
title: "网络可观测性"
weight: 3
description: "使用 kprobe 挂钩监控 TCP 连接"
---

应用 TCP 连接示例 `TracingPolicy` 即可查看 TCP 连接事件。

```bash
kubectl apply -f https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/tcp-connect.yaml
```

运行 Tetragon CLI，开始监控 `xwing` Pod 中的事件。

```bash
kubectl logs -n kube-system -l app.kubernetes.io/name=tetragon -c export-stdout -f | tetra getevents -o compact --namespace default --pod xwing
```

在另一个终端中发起 TCP 连接。本例使用 curl。
```bash
kubectl exec -it xwing -- curl http://cilium.io
```
第一个终端的输出会显示新连接和写入操作。
```bash
🚀 process default/xwing /usr/bin/curl http://cilium.io
🔌 connect default/xwing /usr/bin/curl tcp 10.244.0.6:34965 -> 104.198.14.52:80
📤 sendmsg default/xwing /usr/bin/curl tcp 10.244.0.6:34965 -> 104.198.14.52:80 bytes 73
🧹 close   default/xwing /usr/bin/curl tcp 10.244.0.6:34965 -> 104.198.14.52:80
💥 exit    default/xwing /usr/bin/curl http://cilium.io 0
```

运行以下命令停用该 TracingPolicy。
```bash
kubectl delete -f https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/tcp-connect.yaml
```
