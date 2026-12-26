# Helm values

This document has all values of the chart in `deploy/helm/rhodamine`. [Installation](../installation.md) describes which values a platform needs.

The chart has a schema. Helm rejects a value with an unknown name, with a wrong type, or outside the permitted range:

```console
$ helm template rhodamine deploy/helm/rhodamine --set wire.podMemoryMiB=100
Error: values don't meet the specifications of the schema(s) in the following chart(s):
rhodamine:
- at '/wire/podMemoryMiB': minimum: got 100, want 256
```

A time has the units `h`, `m`, and `s`, for example `1h30m`. After a change of a value, [upgrade the release](../operations/upgrade.md#do-the-upgrade).

## Images

| Value | Default | Meaning |
| :--- | :--- | :--- |
| `image.repository` | `ghcr.io/isochore/rhodamine` | Registry and path. The chart adds the name of the image: `/controller`, `/agent`, `/wire`, or `/enforcer`. |
| `image.tag` | `""` | Tag of all images. If it is empty, the chart uses its `appVersion`. |
| `image.digests.controller` | `""` | Digest of the image `controller`, in the form `sha256:` and 64 hexadecimal digits. It replaces the tag. |
| `image.digests.agent` | `""` | Digest of the image `agent` |
| `image.digests.wire` | `""` | Digest of the image `wire` |
| `image.digests.enforcer` | `""` | Digest of the image `enforcer` |
| `image.pullPolicy` | `IfNotPresent` | `Always`, `IfNotPresent`, or `Never` |
| `imagePullSecrets` | `[]` | Secrets for a private registry, for example `[{name: registry}]`. They must be in the namespace of Rhodamine. |

## Cluster

| Value | Default | Meaning |
| :--- | :--- | :--- |
| `logLevel` | `info` | Level of the log messages of the controller, the agent, and the wire proxy: `debug`, `info`, `warn`, or `error` |
| `clusterDomain` | `cluster.local` | DNS domain of the cluster |
| `internalCIDRs` | `[]` | Address blocks that do not get the [default external label](../concepts/policies.md#default-external-label). See [Internal addresses](../installation.md#internal-addresses). |
| `keys.emergencyValidity` | `24h` | Time that the nodes accept the newest key of a different node [without the controller](../concepts/architecture.md#time-limits-without-the-controller) |
| `keys.storageRetention` | `168h` | Time that the nodes accept a [storage key](../operations/security.md#keys) after its rotation. It must be longer than the time that a message can stay in a broker. |
| `spiffe.trustDomain` | `cluster.local` | Trust domain in the SPIFFE IDs of the workloads. If `spiffe.enabled` is `true`, it is also the trust domain of the components. |
| `spiffe.enabled` | `false` | The components authenticate with [X.509-SVIDs](../installation.md#spiffe) in place of ServiceAccount tokens |

## Controller

| Value | Default | Meaning |
| :--- | :--- | :--- |
| `controller.replicas` | `2` | Number of replicas, from 1 to 9 |
| `controller.nodeKernelRuntimeClasses` | `[nvidia, nvidia-cdi, nvidia-legacy]` | Runtime classes whose containers use the kernel and the network stack of the node. The condition [`PodsConfined`](../concepts/policies.md#pods-with-privileges) is false for a pod with a different class. A list replaces the default. |
| `controller.removeNodeTaint` | `false` | The controller removes the taint `startup-taint.cluster-autoscaler.kubernetes.io/rhodamine-agent-not-ready` from a node after the start of the enforcement. It then has the permission to change all `Node` objects. |
| `controller.nodeSelector` | `{}` | Labels of the nodes for the controller. The chart always adds `kubernetes.io/os: linux`. |
| `controller.tolerations` | `[]` | Tolerations of the controller |
| `controller.resources` | `{requests: {cpu: 100m, memory: 256Mi}}` | Resources of the container |

## Node

The DaemonSet `node` has the containers `agent` and `wire`. Its pods tolerate all taints.

| Value | Default | Meaning |
| :--- | :--- | :--- |
| `node.affinity` | `{}` | Affinity, to exclude nodes that Rhodamine does not support. A pod on such a node has [no label and no guard](../installation.md#nodes-without-the-agent). |
| `node.maxUnavailable` | `1` | Number of nodes that an update changes at the same time, or a percentage such as `10%` |

### Agent

| Value | Default | Meaning |
| :--- | :--- | :--- |
| `agent.unregisteredPods` | `Block` | Packets of a pod that is not [registered](../concepts/architecture.md#start-of-a-pod) yet: `Block` or `Allow` |
| `agent.geneve` | `false` | Add the labels to the [Geneve packets](../installation.md#geneve) of the CNI |
| `agent.sandboxes` | `false` | Apply the guards to pods in a [sandbox](../installation.md#sandboxes), such as gVisor or Kata Containers. The agent and the wire proxy then have more [privileges](../operations/security.md#privileges-of-the-components). |
| `agent.reuseTimeWaitPorts` | `true` | Set `net.ipv4.tcp_tw_reuse` to 1 in the network of each governed pod. Without this, a pod can have only some hundred [new connections](../limits.md#new-connections-of-a-pod) each second. The setting also applies to connections that the pod opens directly. |
| `agent.bootstrapNamespaces` | `[kube-system]` | Namespaces with pods that the controller or the pod network needs. After a restart of a node, these pods get a network before the agent has its configuration. The chart always adds the namespace of Rhodamine. |
| `agent.runtimeSocket` | `/run/containerd/containerd.sock` | CRI socket of the container runtime. The agent mounts the directory of the socket. |
| `agent.kubeletDir` | `/var/lib/kubelet` | Root directory of the kubelet |
| `agent.metricsPort` | `9464` | Port for `/metrics`, `/healthz`, and `/readyz` on each node, from 1024 |
| `agent.env` | `[]` | Environment variables of the agent, for example [`OTEL_EXPORTER_OTLP_ENDPOINT`](../operations/observability.md#events-and-receipts) |
| `agent.resources` | `{requests: {cpu: 100m, memory: 128Mi}}` | Resources of the container |

### Wire proxy

| Value | Default | Meaning |
| :--- | :--- | :--- |
| `wire.podMemoryMiB` | `512` | Memory limit for the buffers of each pod in MiB, 256 or more. See [Limits](../limits.md#wire-proxy). |
| `wire.drainSeconds` | `25` | Time in seconds that connections get to end [when the proxy stops](../operations/upgrade.md#drain-of-the-wire-proxy), from 0 to 3600. For 4/5 of it at most, the proxy accepts new connections. The pod `node` gets 10 seconds more to stop. |
| `wire.rootsConfigMap` | `""` | ConfigMap with the certificates of [private CAs](../guides/tls-interception.md#add-a-private-ca). The proxy trusts them in addition to the public CAs. |
| `wire.metricsPort` | `9465` | Port for `/metrics` on each node, from 1024 |
| `wire.healthPort` | `9468` | Port for `/healthz` and `/readyz` on `127.0.0.1` of each node, from 1024 |
| `wire.resources` | `{requests: {cpu: 100m, memory: 128Mi}}` | Resources of the container. If you set a memory limit and the proxy reaches it, the connections of all pods of the node through the proxy end. |

## Enforcer

[Enforcer](../installation.md#enforcer) describes the installation, and [Gateways](../guides/gateways.md) describes its use.

| Value | Default | Meaning |
| :--- | :--- | :--- |
| `enforcer.enabled` | `false` | Install the Envoy `ext_authz` service for gateways |
| `enforcer.replicas` | `2` | Number of replicas |
| `enforcer.tlsSecret` | `""` | Secret of the type `kubernetes.io/tls` with the certificate of the server |
| `enforcer.plainText` | `false` | Permit plain text if `enforcer.tlsSecret` is empty. This is safe only in a service mesh that has mutual TLS between Envoy and the enforcer. |
| `enforcer.bundleTokenSecret` | `""` | Secret with the bearer token of the [Envoy filter](../guides/gateways.md) in the key `token`. If it is empty, the server for the filter is off. |
| `enforcer.policyConfigMap` | `""` | ConfigMap with Cedar (`*.cedar`) and Rego (`*.rego`) policies |
| `enforcer.extraArgs` | `[]` | More [flags](cli.md#flags-of-the-enforcer), for example `["-forward-label"]` |
| `enforcer.nodeSelector` | `{}` | Labels of the nodes for the enforcer. The chart always adds `kubernetes.io/os: linux`. |
| `enforcer.tolerations` | `[]` | Tolerations of the enforcer |
| `enforcer.resources` | `{requests: {cpu: 100m, memory: 128Mi}}` | Resources of the container |

## Related documents

* [Installation](../installation.md)
* [Upgrade](../operations/upgrade.md)
* [Commands and flags](cli.md)
