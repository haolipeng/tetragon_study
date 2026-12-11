---
title: "快速安装到 Kubernetes"
weight: 1
description: "在 Kubernetes 环境中探索和试用 Tetragon"
---

### 创建集群 {#create-a-cluster}

如果没有 Kubernetes 集群，可按下方说明在本地或通过托管 Kubernetes 服务创建集群：

{{< tabpane text=true >}}
{{% tab GKE %}}

以下命令使用 [Google Kubernetes Engine](https://cloud.google.com/kubernetes-engine) 创建单节点 Kubernetes 集群。要安装 `gcloud` 并准备账号，请参阅[安装 Google Cloud SDK](https://cloud.google.com/sdk/install)。

```shell
export NAME="$(whoami)-$RANDOM"
export ZONE="us-west2-a"
gcloud container clusters create "${NAME}" --zone ${ZONE} --num-nodes=1
gcloud container clusters get-credentials "${NAME}" --zone ${ZONE}
```
{{% /tab %}}
{{% tab AKS %}}

以下命令使用 [Azure Kubernetes Service](https://docs.microsoft.com/en-us/azure/aks/) 创建单节点 Kubernetes 集群。要安装 `az` 并准备账号，请参阅 [Azure CLI 文档](https://docs.microsoft.com/en-us/cli/azure/install-azure-cli?view=azure-cli-latest)。

```shell
export NAME="$(whoami)-$RANDOM"
export AZURE_RESOURCE_GROUP="${NAME}-group"
az group create --name "${AZURE_RESOURCE_GROUP}" -l westus2
az aks create --resource-group "${AZURE_RESOURCE_GROUP}" --name "${NAME}"
az aks get-credentials --resource-group "${AZURE_RESOURCE_GROUP}" --name "${NAME}"
```
{{% /tab %}}
{{% tab EKS %}}

以下命令通过 `eksctl` 在 [Amazon Elastic Kubernetes Service](https://aws.amazon.com/eks/) 上创建单节点 Kubernetes 集群。要安装 `eksctl` 并准备账号，请参阅 [eksctl 安装说明](https://github.com/eksctl-io/eksctl#installation)。

```shell
export NAME="$(whoami)-$RANDOM"
eksctl create cluster --name "${NAME}"
```
{{% /tab %}}

{{% tab "Kind" %}}

Tetragon 需要访问宿主机的 `/proc` 文件系统才能正常运行。以下步骤在 Linux 中通过 `kind` 创建单节点 Kubernetes 集群，并配置 kind 和 Tetragon 以允许所需的访问。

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
{{% /tab %}}

{{< /tabpane >}}

本入门指南中的命令以单节点 Kubernetes 集群为例。如果使用多节点集群，需要调整其中一些命令。相应步骤中会说明需要调整的地方。

### 部署 Tetragon {#deploy-tetragon}

运行以下命令安装并部署 Tetragon：

```shell
helm repo add cilium https://helm.cilium.io
helm repo update
helm install tetragon ${EXTRA_HELM_FLAGS[@]} cilium/tetragon -n kube-system
kubectl rollout status -n kube-system ds/tetragon -w
```

默认情况下，Tetragon 会过滤 `kube-system` 命名空间中的事件，以减少事件日志的噪声。有关如何配置这些参数，请参阅概念和高级配置文档。

### 部署演示应用 {#deploy-demo-application}

示例工作负载有助于探索 Tetragon。本例使用 Cilium [演示应用](https://docs.cilium.io/en/stable/gettingstarted/demo/)，也可以换成其他工作负载：

```shell
kubectl create -f {{< demo-app-url >}}
```

继续之前，请验证所有 Pod 都已启动并运行。部分 Pod 可能需要几秒才能满足所有依赖：

```shell
kubectl get pods
```

输出应类似如下：

```
NAME                         READY   STATUS    RESTARTS   AGE
deathstar-6c94dcc57b-7pr8c   1/1     Running   0          10s
deathstar-6c94dcc57b-px2vw   1/1     Running   0          10s
tiefighter                   1/1     Running   0          10s
xwing                        1/1     Running   0          10s
```

## 后续阅读 {#whats-next}

查看[执行事件]({{< ref "/docs/getting-started/execution" >}})。
