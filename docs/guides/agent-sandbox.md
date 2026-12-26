# Agent Sandbox

[Agent Sandbox](https://agent-sandbox.sigs.k8s.io) is a project of the Kubernetes community. It gives each task of an agent its own pod, for example in gVisor, and keeps prepared pods for a fast start. The sandbox protects the node from the code of the agent. A policy of Rhodamine limits where this code can send the data of the task.

In this guide, an agent reads customer data, and after that it cannot send data to the internet. The agent for the next task starts without this limit.

## Before you start

You need these items:

* nodes with the runtime class `gvisor`
* the value [`agent.sandboxes: true`](../installation.md#sandboxes)
* the namespace `data` with the Service `customers` from [Getting started](../getting-started.md#start-the-example)
* a CNI that applies NetworkPolicy objects

Install Agent Sandbox with its extensions. This guide is tested with version 1.0.15:

```sh
kubectl apply --filename https://github.com/kubernetes-sigs/agent-sandbox/releases/download/v1.0.15/sandbox-with-extensions.yaml
kubectl rollout status --namespace agent-sandbox-system deployment/agent-sandbox-controller
kubectl create namespace agents
```

## Step 1: Apply the policy

```yaml
apiVersion: rhodamine.isochore.github.io/v1alpha1
kind: FlowLatticePolicy
metadata:
  name: agents
  namespace: agents
spec:
  workloadSelector:
    matchLabels:
      app: agent
  sources:
    - name: customer-database
      match:
        kubernetesService:
          name: customers
          namespace: data
      applyLabel:
        secrecyTier: 192
        integrityTier: 255
  sinkGuards:
    - name: internet
      target:
        cidrBlocks: ["0.0.0.0/0", "::/0"]
        excludeCIDRs: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
      bounds:
        maxSecrecyTier: 64
        minIntegrityTier: 0
```

The source gives secrecy 192 to a pod that reads from `customers`. The guard permits a flow to the internet only up to secrecy 64.

Apply the policy before you make the pool, because a prepared pod runs before its task starts.

> [!IMPORTANT]
> Select a label from `podTemplate`, which a pod has from its start. Do not select `agents.x-k8s.io/claim-uid` or a label from `additionalPodMetadata` in a claim. Agent Sandbox adds these labels to a pod that runs already. Data that the pod read before then has no label. The task also starts without guards, because its claim is ready before the policy applies. This time was 24 to 32 milliseconds in a test with one node and no load.

## Step 2: Make the pool

```yaml
apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxTemplate
metadata:
  name: agent
  namespace: agents
spec:
  podTemplate:
    metadata:
      labels:
        app: agent
    spec:
      runtimeClassName: gvisor
      containers:
        - name: agent
          image: busybox:1.37
          command: [sleep, infinity]
  networkPolicy:
    ingress:
      - from:
          - namespaceSelector:
              matchLabels:
                kubernetes.io/metadata.name: agent-sandbox-system
            podSelector:
              matchLabels:
                app: sandbox-router
    egress:
      - to:
          - namespaceSelector:
              matchLabels:
                kubernetes.io/metadata.name: kube-system
            podSelector:
              matchExpressions:
                - {key: k8s-app, operator: In, values: [kube-dns, node-local-dns]}
        ports:
          - protocol: UDP
            port: 53
          - protocol: TCP
            port: 53
      - to:
          - namespaceSelector:
              matchLabels:
                kubernetes.io/metadata.name: data
        ports:
          - protocol: TCP
            port: 8080
      - to:
          - ipBlock:
              cidr: 0.0.0.0/0
              except: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16]
---
apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxWarmPool
metadata:
  name: agent
  namespace: agents
spec:
  replicas: 1
  sandboxTemplateRef:
    name: agent
```

[Network policy](#network-policy) explains the rules in `networkPolicy`.

The prepared pod has its guards before a task gets it:

```console
$ kubectl wait --namespace agents --for=jsonpath='{.status.readyReplicas}'=1 sandboxwarmpool/agent
sandboxwarmpool.extensions.agents.x-k8s.io/agent condition met
$ rhodaminectl flows --namespace agents --labels
NAMESPACE   POD           LABEL            POLICIES
agents      agent-hkhrt   S=0 C={} I=255   agents/agents
```

## Step 3: Start a task

```yaml
apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxClaim
metadata:
  name: task-1
  namespace: agents
spec:
  warmPoolRef:
    name: agent
```

The claim gets the prepared pod, and the pool makes a new one. The task can read the customer data. After that, it cannot send data to the internet:

```console
$ kubectl wait --namespace agents --for=condition=Ready sandboxclaim/task-1
sandboxclaim.extensions.agents.x-k8s.io/task-1 condition met
$ POD=$(kubectl get sandboxclaim task-1 --namespace agents --output jsonpath='{.status.sandbox.name}')
$ kubectl exec --namespace agents $POD -- wget -qO- http://customers.data/customers.csv
7,Ada Lovelace,ada@example.com
$ kubectl exec --namespace agents $POD -- wget -qO- http://example.com
wget: bad address 'example.com'
command terminated with exit code 1
$ rhodaminectl flows --namespace agents --labels
NAMESPACE   POD           LABEL              POLICIES
agents      agent-796gf   S=0 C={} I=255     agents/agents
agents      agent-hkhrt   S=192 C={} I=255   agents/agents
```

At the end of the task, delete the claim. Agent Sandbox then deletes the pod, and the label ends with it.

```sh
kubectl delete sandboxclaim task-1 --namespace agents
```

## Label of a task

A label belongs to one pod, and it does not go down. Use one claim for each task. If you use one claim for more than one task, each task gets the labels of all earlier ones. It can also read their data in the memory and the files of the pod.

These operations make a new pod for the same task. The new pod starts without the label, but a part of the data stays:

| Operation | Data that stays |
| :--- | :--- |
| Set `operatingMode` of the `Sandbox` to `Suspended`, and later to `Running` | The PersistentVolumeClaims |
| A pod fails, and the template has `failedPodPolicy: Recreate` | The PersistentVolumeClaims |
| Restore a snapshot of the pod | The memory and the files of the pod |

### Volumes

The data in a PersistentVolumeClaim needs [its own label](secrets-and-volumes.md). Agent Sandbox copies the annotations in `volumeClaimTemplates` to each PersistentVolumeClaim that it makes:

```yaml
  volumeClaimTemplates:
    - metadata:
        name: work
        annotations:
          rhodamine.isochore.github.io/secrecy: "192"
          rhodamine.isochore.github.io/integrity: "0"
      spec:
        accessModes: [ReadWriteOnce]
        resources:
          requests:
            storage: 1Gi
```

In a sandbox, the label of a volume applies from the start of the pod. A task with this volume thus cannot use the internet. Make a second template without the volume for the tasks that need the internet.

A task can also get data that is more sensitive than the label of the volume. A [guard for the volume](secrets-and-volumes.md#limit-the-data-in-a-volume) makes sure that this data does not go into it. Add this guard to `sinkGuards` in the policy:

```yaml
    - name: work-volume
      target:
        persistentVolumeClaims: ["work-*"]
      bounds:
        maxSecrecyTier: 192
        minIntegrityTier: 0
```

The name of each PersistentVolumeClaim starts with the name in the template and a hyphen, so the pattern selects the volumes of all tasks. Give the bounds the same values as the annotations.

gVisor keeps a file open after the application closes it. After the first write to the volume, the pod thus gets no data over the bounds until its end. Use a second template without the volume for this data, or a runtime class of Kata Containers.

### Snapshots

A pod that starts from a snapshot has the memory of a different pod, which can be from a different task. Examples are GKE Pod Snapshots and `runsc restore`. Rhodamine does not know that the new pod has this data, so the pod starts without its label. Do one of these steps:

* Make a snapshot only of a pod that has no label, for example after the application started and before it read data.
* If the snapshot must have sensitive data, add a [Secret with the label of this data](secrets-and-volumes.md#add-a-label) to the template. Each pod of the template then has the label from its start.

To keep the memory of one task from the other tasks, also group the snapshots by the label `agents.x-k8s.io/sandbox-name-hash`.

Rhodamine is not tested with GKE Pod Snapshots.

## Network policy

Agent Sandbox makes a NetworkPolicy for each template. The rules in `networkPolicy` replace its default rules. The example has these rules:

| Traffic | Rule |
| :--- | :--- |
| Requests of clients | Ingress from the pods of the [router](#router) |
| DNS | Egress to the DNS server of the cluster, port 53 with UDP and TCP. In GKE, the cache on each node (`node-local-dns`) gets the queries. |
| Connections to `customers` | Egress to the port of the container (8080), and not to the port of the Service (80) |
| Connections to the internet | Egress to all addresses that are not private |

The wire proxy needs no other rule. It uses the address of the pod, and a tunnel between two governed pods uses the port of the server.

Do not use the default rules with a guard for the internet. They permit only the internet, and Agent Sandbox then gives the servers 8.8.8.8 and 1.1.1.1 to the pods for DNS. A pod thus cannot find a Service. The first answer of these servers gives integrity 0 to the pod. The guard also applies to these servers, so a pod over its bounds cannot find any name. This includes the name of an API that a different guard permits.

## Router

The [router](https://github.com/kubernetes-sigs/agent-sandbox/tree/v1.0.15/sandbox-router) of Agent Sandbox sends the HTTP requests of clients to the sandboxes. If no policy selects it, no label goes through it:

* A prompt from the internet does not lower the integrity of the sandbox.
* A sandbox can put customer data into its answer. The router then sends this data to the client.

Give the router its own policy in the namespace `agent-sandbox-system`. Select its label `app: sandbox-router`, and use the guard `internet` from step 1. Set `granularityMode: ContextLeaseScope`, because the router keeps the [lease](context-leases.md) of a request in the headers that it sends to the sandbox. In the default scope, the router collects the labels of all sandboxes and gives them to each later request.

The requests must arrive at the router as HTTP without TLS, because the wire proxy must read them. If a gateway is between the clients and the router, the router sees only its address. Give such a gateway a policy in the same way.

Requests at the same time still share their labels. If you trust the code of the router, you can prevent this with [`strictHeapIsolation: false`](context-leases.md#isolated-memory).

## Related documents

* [Sandboxes](../installation.md#sandboxes)
* [Limits with `agent.sandboxes`](../limits.md#limits-with-agentsandboxes)
* [Secrets and volumes](secrets-and-volumes.md)
* [Context leases](context-leases.md)
* [Policies](../concepts/policies.md)
