---
title: "特权执行"
weight: 3
description: "监控进程能力和对内核命名空间的访问"
---

Tetragon 还可检查进程能力和对内核命名空间的访问。

这些信息有助于识别启动时持有或运行中获得不应拥有的特权或宿主机命名空间访问权限的进程或 Kubernetes Pod。可以据此回答以下问题。

> 我的集群中有哪些 Kubernetes Pod 拥有 `CAP_SYS_ADMIN`？

> 我的集群中有哪些 Kubernetes Pod 可以访问宿主机网络或宿主机 PID 命名空间？

## 第 1 步：启用进程凭据和命名空间监控 {#step-1-enabling-process-credential-and-namespace-monitoring}

* 编辑 Tetragon ConfigMap。

  ```bash
  kubectl edit cm -n kube-system tetragon-config
  ```

* 将以下选项从 `"false"` 改为 `"true"`。

  ```bash
  # enable-process-cred: true
  # enable-process-ns: true
  ```

* 保存更改并退出。

* 重启 Tetragon DaemonSet。

  ```bash
  kubectl rollout restart -n kube-system ds/tetragon
  ```
## 第 2 步：部署特权 Nginx Pod {#step-2-deploying-a-privileged-nginx-pod}

* 创建 YAML 文件（例如 `privileged-nginx.yaml`），写入以下 PodSpec。

  ```yaml
  apiVersion: v1
  kind: Pod
  metadata:
    name: privileged-the-pod
  spec:
    hostPID: true
    hostNetwork: true
    containers:
    - name: privileged-the-pod
      image: nginx:latest
      ports:
      - containerPort: 80
      securityContext:
        privileged: true
  ```

* 应用配置。

  ```bash
  kubectl apply -f privileged-nginx.yaml
  ```

## 第 3 步：使用 Tetragon 监控 {#step-3-monitoring-with-tetragon}

* 开始监控特权 Nginx Pod 的事件。

  ```bash
  kubectl logs -n kube-system -l app.kubernetes.io/name=tetragon -c export-stdout -f | tetra getevents --namespace default --pod privileged-the-pod
  ```

* Tetragon 应会生成类似下方的事件，表明特权容器已启动。

  ```bash
  🚀 process default/privileged-nginx /nginx -g daemon off;  🛑 CAP_SYS_ADMIN
  ```
  