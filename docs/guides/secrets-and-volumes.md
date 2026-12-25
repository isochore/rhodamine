# Secrets and volumes

An application can read sensitive data from a file or an environment variable, and not only from the network. Annotations give a label to a Secret or a PersistentVolumeClaim. A governed pod that reads the data gets this label.

## Add a label

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: payment-provider
  namespace: claims-prod
  annotations:
    rhodamine.isochore.github.io/secrecy: "192"
    rhodamine.isochore.github.io/compartments: PaymentCard,ProductionSecrets
type: Opaque
stringData:
  token: replace-this-value
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: uploads
  namespace: claims-prod
  annotations:
    rhodamine.isochore.github.io/integrity: "0"
spec:
  accessModes: [ReadWriteOnce]
  resources:
    requests:
      storage: 10Gi
```

| Annotation | Value | Default |
| :--- | :--- | :--- |
| `rhodamine.isochore.github.io/secrecy` | 0 to 255 | 0 |
| `rhodamine.isochore.github.io/integrity` | 0 to 255 | 255 |
| `rhodamine.isochore.github.io/compartments` | Names from the `CompartmentDictionary`, with commas between them | No compartment |

An object without these annotations has no label. If a value is not valid, the strictest value applies: secrecy 255, integrity 0, or all 64 compartments. The controller writes a warning with the name of the object to its log.

To add a label to an object that exists, use `kubectl`:

```sh
kubectl annotate secret payment-provider --namespace claims-prod rhodamine.isochore.github.io/secrecy=192
```

A person who can change the annotations can remove a label for new pods. Limit write access with Kubernetes RBAC.

## Objects that Rhodamine reads

| Use in the pod | Label |
| :--- | :--- |
| `env.valueFrom.secretKeyRef` and `envFrom.secretRef`, in all types of containers | The Secret |
| Volume of the type `secret` | The Secret |
| Volume of the type `projected` with a Secret | The join of the Secrets |
| Volume of the type `persistentVolumeClaim` | The PersistentVolumeClaim |
| Volume of the type `ephemeral` | The PersistentVolumeClaim `<pod>-<volume>` that Kubernetes makes. Set the annotations in `volumeClaimTemplate`. |

Rhodamine does not read these objects:

* ConfigMaps
* image pull Secrets
* Secrets that a pod reads from the Kubernetes API
* Secrets from a CSI driver, such as the Secrets Store CSI driver
* `hostPath` and `emptyDir` volumes

If an application needs the Secret only as a key for an HTTP server, the pod does not have to read it. The wire proxy can set the [credential](../concepts/policies.md#credential-of-a-destination) in the requests, and the pod then gets no label from the Secret.

For a Secret that a pod reads from an API, use a [source](../concepts/policies.md#sources) for the address of the API.

## Time of the label

A pod does not get the label of each volume at its start. A label that comes later gives the pod more time with a low label, for example to download a configuration before it reads a key.

| Data | Time of the label |
| :--- | :--- |
| Environment variable | At the registration of the pod |
| File in a volume | The first time that a process opens a file of the volume |
| File in the volume of a PersistentVolumeClaim that is not bound | At the registration of the pod |

The kernel knows the volumes of a pod before its first container starts, and the agent registers the pod before it gets its network. If `agent.unregisteredPods` is `Allow`, a new pod can use the network for a short time before that.

The kernel joins the label before the application receives the file, and the open fails if the kernel cannot do this. An open for writing also joins the label. In `TaskScope`, the label goes to the process that opens the file. In the other scopes, it goes to the pod. In `ContextLeaseScope`, it is part of the [direct label](../concepts/labels.md#direct-label), so it applies to all leases.

The label of a volume applies to the pod before the first open in these conditions:

* The node has no process hooks, or its kernel [can skip them](../limits.md#preemption-in-the-kernel). The condition `FunctionsAvailable` of the `FlowNode` then has the reason `NoHooks` or `HooksSkipped`.
* The volume is in the same file system as the directories of the kubelet. Some storage drivers give a pod a directory of the disk of the node, for example a local path provisioner. The kernel then cannot see from which volume a file comes.
* A different file system is mounted in the volume, for example a second NFS export.
* The volume is a block device (`volumeMode: Block`).
* The name of the PersistentVolume is the name of a different volume in the pod.
* The pod had a container before the agent knew its volumes. A process could thus read a file before the kernel had the rule for it. This occurs for a pod that is older than the agent. It also occurs for a new pod if the controller sends its configuration late, or if the container runtime does not answer.

In each of these conditions, the pod gets a label that is too strict and not one that is too weak.

## Pods that run already

A pod that runs already gets a new label immediately in these conditions:

* You add or change an annotation on a Secret or a PersistentVolumeClaim that the pod uses. The label goes to the pod, because a process could have read the data before.
* You add a policy that selects the pod. The labels of all its volumes go to the pod.
* You add an ephemeral container that has an annotated Secret in an environment variable.

A label does not become weaker. If you remove an annotation, a pod that has the label keeps it until you delete the pod. A new pod does not get the label.

> [!NOTE]
> Before you add annotations in production, examine the effect with a policy in the mode `Audit`. The labels of the pods increase at once, and a guard with `Enforce` can then stop their traffic.

A pod that no policy selects has no guards, so the label of its volumes has no effect. The label of its environment variables is kept, and it applies when you add a policy.

## Controller not available

If the controller does not operate, the nodes know only the pods that it reported before. If the node had no connection to the controller for more than 5 seconds, a new pod gets the default of its namespace immediately: all policies of the namespace, and the join of the labels of all annotated Secrets and PersistentVolumeClaims in the namespace. This is stricter than the usual label. When the controller operates again, the pod gets its own policies, but its label stays until you delete the pod.

A pod also gets the default if the controller operates but does not report the pod in 5 seconds.

## Static pods and mirror pods

The kubelet starts a static pod from a file on the node, and makes a mirror pod for it in the Kubernetes API. The container runtime has a UID for the static pod that is different from the UID of the mirror pod. The agent thus finds the mirror pod with the namespace and the name of the static pod. If it does not find a mirror pod in 5 seconds, the static pod gets the default of its namespace.

The kubelet also writes the UID of the static pod to the annotation `kubernetes.io/config.mirror` of the mirror pod. Rhodamine does not use this annotation, because each user who can create pods can write it.

If a different pod has the name of the static pod, the kubelet cannot make the mirror pod. The static pod then gets the policies of this pod if it is on the same node. Permit only administrators to create pods in a namespace that has static pods.

A static pod cannot use Secrets or PersistentVolumeClaims from the API, so its label at the start has no secrecy. It gets labels from the network in the same way as other pods.

## Access of the controller

The controller keeps only the metadata of Secrets in memory. It reads the data only of its own Secrets in its own namespace, and of a Secret that a guard uses as its [credential](../concepts/policies.md#credential-of-a-destination). Kubernetes RBAC cannot limit the permission `list` for Secrets to the metadata. A person who controls the controller can thus read the Secrets of the cluster. See [Security](../operations/security.md).

## Limits

* A volume has one label for all its files. Use one volume for each type of data.
* A file system that is mounted in a volume after the registration of the pod gives no label. [Limits](../limits.md#data-that-rhodamine-does-not-see) has the storage types for which this occurs.
* Data that a pod writes to a volume does not change the label of the volume. If a pod with a high label writes to a shared volume, a second pod that reads the file gets only the declared label. Give the claim the highest label of the pods that write to it.
* A volume can contain a Unix socket. If two governed pods use it, each pod gets the label of the data that it receives, and not the label of the volume. On some kernels, [`connect` fails](../limits.md#unix-sockets-of-two-pods) with `Operation not permitted` for each socket that is not a datagram socket. When you add the first policy to pods that run, `send` and `write` on their open connections fail with the same error.
* Containers of one pod can exchange data through `emptyDir` volumes. In `SandboxScope` and `ContextLeaseScope`, this has no effect on the result, because the pod has the label. In `TaskScope`, Rhodamine does not see this exchange.
* A process can receive an open file from a different process. In `TaskScope`, only the process that opened the file gets the label.

## Related documents

* [Labels](../concepts/labels.md)
* [Policies](../concepts/policies.md)
* [Architecture](../concepts/architecture.md)
* [Limits](../limits.md)
* [Troubleshooting](../operations/troubleshooting.md)
