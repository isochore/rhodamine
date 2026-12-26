# Labels

A label describes the data that a subject received. A subject is a pod, a process, or one request, as the [scope](#scope-of-a-subject) selects. The [wire proxy and the eBPF programs](architecture.md#components) join the label of new data into the label of the subject before the application receives the data. They compare the label with the guards before the subject sends data.

A label has 16 bytes:

| Part | Values | Function |
| :--- | :--- | :--- |
| Secrecy | 0 to 255 | How secret the data is. A higher number is more secret. |
| Compartments | A set of names, 64 at most | The categories of the data, for example `CustomerPII` |
| Integrity | 0 to 255 | How much the system trusts the data. A lower number is less trusted. |
| Lineage | 32 bits | Which sources could have caused the label |
| Flags | 16 bits | The version of the compartments, and how the label was made |

Only secrecy, compartments, and integrity have an effect on enforcement.

A subject that received no data has the lowest label: secrecy 0, no compartments, and integrity 255.

This document is for the author of a policy. [Information flow control](information-flow-control.md) explains the problem that labels solve, and [Lattice](lattice.md) has the formal model.

## Secrecy

Rhodamine compares only the numbers. These values are a convention:

| Secrecy | Data |
| ---: | :--- |
| 0 | Public |
| 64 | Internal |
| 128 | Confidential |
| 192 | Restricted |
| 255 | Top secret |

## Integrity

A pod with low integrity received data that an attacker could have written, for example a web page or an email. An agent that reads such data can follow the instructions of the attacker. A guard with a minimum integrity thus protects an API from a pod that an attacker influences.

| Integrity | Source of the data |
| ---: | :--- |
| 255 | The system verified the data |
| 128 | An authenticated internal service |
| 64 | An authenticated partner |
| 0 | An external source without trust |

## Compartments

Secrecy has one order, so it cannot keep two types of secret data apart. A compartment can. A sink that accepts `PaymentCard` does not accept `CustomerPII`, even if the secrecy of both is 192.

The `CompartmentDictionary` with the name `default` gives each compartment a bit. It is cluster-scoped, and no other name is valid.

```yaml
apiVersion: rhodamine.isochore.github.io/v1alpha1
kind: CompartmentDictionary
metadata:
  name: default
spec:
  epoch: 1
  compartments:
    - name: CustomerPII
      bitIndex: 0
      description: Regulated customer data
    - name: PaymentCard
      bitIndex: 1
    - name: ProductionSecrets
      bitIndex: 2
```

These rules apply to the dictionary:

* It has 64 compartments at most. Each `bitIndex` is unique and is in the range 0 to 63.
* `epoch` is 1 or higher, and cannot decrease.
* You can add a compartment without a new epoch.
* To remove a compartment or to change its `bitIndex`, increase `epoch`. One change can increase it by 255 at most, because a label has only the low 8 bits.
* The bit of a removed compartment stays reserved for its name, because labels in use can still have it. A different compartment cannot get this bit. If the removed compartment returns with a different bit, increase `epoch`.
* The controller keeps the last epoch and the removed compartments if you delete the object. The same rules apply when you create the object again.

If a change breaks a rule for the epoch or for a removed compartment, the stored compartments stay in effect. The condition `Accepted` is then false with the reason `ChangeNotPermitted`.

After an increase of the epoch, each node adds the new bit of each moved compartment to the labels in use. It does not remove the old bit. A label can thus become stricter than necessary, and a new pod does not have this effect.

A name that the dictionary does not have fails closed. In a source or an annotation, it gives the label all 64 compartments. In a guard, the name permits no compartment.

## Join

When a subject receives data, its new label is the join of its label and the label of the data:

| Part | Rule |
| :--- | :--- |
| Secrecy | The higher value |
| Compartments | The union |
| Integrity | The lower value |

For example, an agent reads a claim from a database and then reads a web page:

| Step | Label of the data | Label of the agent |
| :--- | :--- | :--- |
| Start | | secrecy 0, no compartments, integrity 255 |
| Read the claim | secrecy 192, `CustomerPII`, integrity 128 | secrecy 192, `CustomerPII`, integrity 128 |
| Read the web page | secrecy 0, no compartments, integrity 0 | secrecy 192, `CustomerPII`, integrity 0 |

The order of the two steps does not change the result. If the agent reads the same data again, its label does not change. [Lattice](lattice.md#join) has the proof.

## Guard

A guard has the bounds `maxSecrecyTier`, `allowedCompartments`, and `minIntegrityTier`. It accepts a label if all of these conditions are true:

* The secrecy is not higher than `maxSecrecyTier`.
* Each compartment of the label is in `allowedCompartments`.
* The integrity is not lower than `minIntegrityTier`.

The agent in the example has secrecy 192, `CustomerPII`, and integrity 0:

| Bounds of the guard | Result |
| :--- | :--- |
| `maxSecrecyTier: 64`, `minIntegrityTier: 0` | Not accepted. The secrecy is too high, and the guard does not permit `CustomerPII`. |
| `maxSecrecyTier: 192`, `allowedCompartments: [CustomerPII]`, `minIntegrityTier: 128` | Not accepted. The integrity is too low. |
| `maxSecrecyTier: 192`, `allowedCompartments: [CustomerPII]`, `minIntegrityTier: 0` | Accepted |

If more than one guard applies to a destination, the label must satisfy all of them.

## Why a label does not go down

An application can keep each byte that it received. The data can be in its memory, in a file, or in a different container of the pod. Rhodamine cannot see which data a request contains, because the application can encode it. Thus only the full history of the subject gives a safe answer, and the label of a subject does not go down.

A change of the configuration also does not lower a label. If you delete a policy or remove an annotation from a Secret, the pods that run keep their labels.

These methods give a lower label:

* Send the data through a declassifier. The output gets a lower label within a limit that an administrator set, and the node signs a receipt. The label of the pod that sends the data does not change. See [Declassification](../guides/declassification.md).
* Delete the pod. A new pod starts with a new label.
* Use a scope with a shorter life than the pod.

## Scope of a subject

The field `granularityMode` of a policy selects the subject:

| Scope | Subject | Use it for |
| :--- | :--- | :--- |
| `SandboxScope` (default) | The pod | Agent sandboxes, jobs, and workers for one tenant |
| `TaskScope` | A process and its descendants | Servers that start one process for each task |
| `ContextLeaseScope` | One inbound HTTP request | Servers that process many requests in one process |

`SandboxScope` is the strictest scope. The other scopes give more precision, and they add conditions.

### SandboxScope

The pod has one label. The label stays until the pod is deleted, also when a container starts again. The subject is not the container, because the containers of a pod share the loopback interface, IPC, and `emptyDir` volumes. Two containers could exchange data there without a join. A process that creates a child cgroup keeps the label of its pod.

### TaskScope

Each process has its own label, and all threads of the process share it. A child process starts with the label of its parent. The label that applies to a process is the join of its own label and the label of the pod.

If Rhodamine cannot assign data to one process, the label of the data goes to the pod. An example is a socket that two processes read.

`TaskScope` has these conditions:

* The node must have Linux 6.6 or later and [reliable process hooks](architecture.md#capabilities-of-a-node). On other nodes, the pod uses `SandboxScope`. The column `TaskScope` of `kubectl get flownodes` shows the result for each node.
* The pod must not be a sandbox with its own kernel, such as gVisor or Kata Containers. The node does not see its processes, so the pod uses `SandboxScope`.
* Processes of one pod can still exchange data through files, shared memory, keys of the kernel, Unix sockets, and loopback connections. Rhodamine does not see this. Use `TaskScope` only if the processes do not exchange sensitive data in these ways.
* The kernel can read the memory of a process after some calls that send data, for example `sendfile`. While this is possible, each new label of the process also goes to the pod. See [Labels and scopes](../limits.md#labels-and-scopes).
* A process can receive UDP from a Service, or from an address that is not a governed pod. It can then also get the label of a different direct packet to the same pod. See [Addresses of a Service](../limits.md#addresses-of-a-service).

### ContextLeaseScope

Each inbound HTTP request has a lease with its own label. The application must send the lease with each outbound request. A request in a lease carries the join of these labels:

* the label of the lease
* the labels of all leases that were active at the same time, unless `strictHeapIsolation` is `false`
* the direct label of the pod

An outbound request without a valid lease carries the label of the pod, which is the join of all leases and of the direct label. [Context leases](../guides/context-leases.md) has the details and the SDKs.

### Direct label

Rhodamine cannot assign some data to a lease. The direct label of the pod is the join of this input:

* the label of the pod at its start, from [Secrets and volumes](../guides/secrets-and-volumes.md)
* the files of annotated Secrets and volumes
* DNS answers
* responses to requests without a lease
* data on connections that are not HTTP, for example PostgreSQL

Each lease includes the direct label, also a lease that started before the data arrived. A server that reads sensitive data from PostgreSQL thus gets no benefit from leases for that data.

### Change of the scope

A change of a policy can select a different scope for a pod that runs. The change does not lower a label:

* When a pod leaves `TaskScope`, the labels of all its processes join the label of the pod and its direct label.
* When a pod enters `TaskScope`, each new label goes to the process and to the pod until the wire proxy confirms the new policies.
* When a pod leaves `ContextLeaseScope`, the label of the pod already has the labels of all leases.
* When a pod leaves `SandboxScope`, the label of the pod stays, and it applies to each process or lease. The new scope gives more precision only after you delete the pod and a new pod starts.

If more than one policy selects a pod, the strictest scope applies. See [Policies](policies.md#more-than-one-policy).

## Lineage

Lineage helps an operator find the cause of a label. Each source sets two of the 32 bits, and the SHA-256 digest of its name selects them. The join of two lineages has the bits of both.

| Source | Name |
| :--- | :--- |
| A source in a policy | `<namespace>/<policy>/<source>` |
| The default external label | `external` |
| An annotated Secret | `secret/<namespace>/<name>` |
| An annotated PersistentVolumeClaim | `persistentvolumeclaim/<namespace>/<name>` |

If a bit of a source is not in the lineage, the source did not cause the label. If both bits are in the lineage, the source is possible but not certain, because different sources can share bits. [Label algorithms](label-algorithms.md#lineage) has the probability.

## Flags

| Flag | Meaning | Join |
| :--- | :--- | :--- |
| `DECLASSIFIED` | An attested declassifier made this label | Cleared |
| `HWM_CLAMPED` | The label of a lease includes the label of a different lease | Kept |
| `EPOCH`, 8 bits | The low 8 bits of the dictionary epoch | Cleared. The node sets it again when it sends the label. |

A receiver translates a label from the previous epoch of the dictionary, and rejects an older one.

Audit mode is not a flag, because it is a property of a guard. Otherwise a message could turn off enforcement at its receiver.

## Show the label of a pod

```sh
rhodaminectl flows --labels --namespace claims-prod
```

The output has one line for each governed pod. A label has the form `S=192 C={CustomerPII} I=0`: secrecy, compartments, and integrity. The output has the label of the pod. It does not have the labels of single processes in `TaskScope`.

## Related documents

* [Information flow control](information-flow-control.md)
* [Lattice](lattice.md)
* [Label algorithms](label-algorithms.md)
* [Policies](policies.md)
* [Limits](../limits.md)
* [Architecture](architecture.md)
* [Context leases](../guides/context-leases.md)
* [Declassification](../guides/declassification.md)
* [Secrets and volumes](../guides/secrets-and-volumes.md)
* [API reference](../reference/api.md)
