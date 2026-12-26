# Upgrade

This document describes the upgrade, the rollback, and the removal of Rhodamine, and what the pods of the cluster see at each step. The commands use the Helm release `rhodamine` in the namespace `rhodamine-system`.

## Before an upgrade

1. Read the release notes. They name each change of the memory layout in the kernel and each change that is not compatible.
2. Make sure that the cluster has Kubernetes 1.29 or later. Helm rejects the chart on an older version.
3. Make sure that all components and nodes operate. The exit status is 0 if they do:

   ```sh
   rhodaminectl status
   ```

4. Make sure that the nodes can get the images of the new version. While a pod `node` waits for its image, its node has no wire proxy.
5. If the new version changes a memory layout, read [Change of a memory layout](#change-of-a-memory-layout).

## Do the upgrade

Update the CustomResourceDefinitions first. Helm installs the files in the directory `crds` of a chart, but it does not change them in an upgrade:

```sh
helm show crds deploy/helm/rhodamine | kubectl apply --server-side --force-conflicts -f -
```

`--force-conflicts` is necessary, because the first installation made Helm the owner of the fields.

Then upgrade the release with your values:

```sh
helm upgrade rhodamine deploy/helm/rhodamine --namespace rhodamine-system --values values.yaml
kubectl rollout status deployment/controller --namespace rhodamine-system
kubectl rollout status daemonset/node --namespace rhodamine-system --timeout 1h
rhodaminectl status
```

Kubernetes changes the DaemonSet `node` on one node after the other. `node.maxUnavailable` permits more nodes at the same time. Each node needs about 10 seconds, and up to `wire.drainSeconds` more if connections are open. In a cluster with 100 nodes, use for example `10%`. The enforcer and the controller are Deployments with two replicas, so one replica answers while the other one starts.

Install a new version of the Envoy filter in your gateways at the end.

Use a new field of a policy only after `rhodaminectl status` shows the new version for each node, and after your gateways have the new filter. An [older component ignores the field](#different-versions-at-the-same-time).

### Order of the components

| Step | Component | Reason for its position |
| :--- | :--- | :--- |
| 1 | CustomResourceDefinitions | The API server removes a field that it does not know. |
| 2 | controller | It rejects a node that reports a capability that it does not know. |
| 3 | agent and wire proxy, in the pod `node` | They use the resources that the controller sends. |
| 4 | enforcer and Envoy filter | They verify the labels that the nodes sign. |

Helm starts the change of steps 2, 3, and 4 at the same time. This is safe, because different versions of these components can operate together during the upgrade.

### Different versions at the same time

| Connection | Why different versions can operate together |
| :--- | :--- |
| Controller to agent, controller to enforcer | The messages are protobuf messages. A component ignores a field that it does not know. A field number does not change its meaning. |
| Agent to wire proxy | Both are in one pod, so a node has the same version of both. The agent starts first and stops last. |
| Wire proxy to the wire proxy, the enforcer, or the Envoy filter on a different node | The tunnel has the protocol name `rhodamine/1`, and an envelope has the version 1. A receiver rejects a different value, and the flow fails. |
| Agent to the programs in the kernel | The new agent replaces the programs and uses their maps again. See [Labels and connections](#labels-and-connections). |

A component also ignores a new field if the field is part of a guard. If a policy uses such a field before the end of the upgrade, the old components apply the guard without it. The version 0.4.0-beta.1 does not know these fields:

| Field of a guard | What a component with version 0.4.0-beta.1 does |
| :--- | :--- |
| `credential` | It permits all traffic to the destination whose label satisfies the guard, also TLS from the application and other protocols. The server gets the key that the application sends, which can be the key of an attacker. |
| `jsonFields` | It applies the guard without this condition. A guard without other conditions then applies to all traffic to the destination, and to the DNS queries for its names. If the label of a pod does not satisfy the guard, the pod cannot use the destination. |
| `persistentVolumeClaims` | It ignores the guard, and applies the other guards of the policy. A pod with a label over the bounds can write to the volume, as without the guard. |

Thus keep the key in the application until the upgrade is complete. Then apply the policy with the `credential`, and remove the key from the application.

Without the chart, the agent and the wire proxy can have different versions on a node. The proxy then compares the size of the keys and the values of each map with its own layout. If a size is different, it does not use the maps, and the flows that need the proxy fail. Its log has `agent stream ended` with the text `the map has the key size`.

## What the pods see

This table shows the change of the pod `node` on one node. The chart gives the pod `wire.drainSeconds` and 10 more seconds to stop. The default is thus 35 seconds.

| Item | Wire proxy drains | Wire proxy and agent stop | New pod starts |
| :--- | :--- | :--- | :--- |
| Labels of pods, processes, and connections | Stay | Stay | Stay |
| Direct flows | Continue, with their guards | Continue, with their guards | Continue |
| New flows that need the proxy, and DNS queries of governed pods | Continue | Fail | Continue when the proxy opened its listeners |
| Open connections through the proxy | Complete their requests, and then end | Are closed | The application must connect again |
| New pods on the node | Get a network | Wait for a network | Get a network |
| Changes of policies | Arrive | Wait | Arrive |

While the wire proxy does not operate, a new flow from a governed pod on this node gets `connection refused` immediately. A flow from a different node to a governed pod on this node gets no answer. The wire proxy of the client waits for 10 seconds. It then answers with the HTTP status 502, or closes the connection.

A pod that no policy selects keeps its network and its connections during this change. A pod in the network of the node never waits. With `agent.unregisteredPods: Allow`, new pods do not wait for the agent, but they can then send data without a guard.

### Drain of the wire proxy

When the wire proxy receives `SIGTERM`, it does these steps:

1. It completes the open HTTP requests, and then closes their connections. It sends `GOAWAY` on HTTP/2 connections. New connections and DNS queries operate as before.
2. When all connections from before step 1 ended, it closes its listeners. It does this after 4/5 of `wire.drainSeconds` at the latest. A new connection then gets `connection refused`.
3. It completes the requests of the new connections and the open DNS queries for 1/5 of `wire.drainSeconds` at most. It closes these connections too.
4. It closes all connections that are left. Examples are WebSocket, Kafka, and TLS connections that it does not read.
5. It sends its last events to the agent for 3 seconds at most.

With the default of 25 seconds, a request that is open at step 1 has 20 seconds or more to complete. A request that is open at step 2 on a new connection has 5 seconds. If your applications have longer requests, increase `wire.drainSeconds`.

New connections fail from step 2 to the start of the new proxy. This time is up to 5 seconds longer if a new connection does not end, and it increases with `wire.drainSeconds`.

If all guards that need the proxy for a destination have `failureMode: FailOpenWithAlert`, the kernel sends the new connections directly 3 seconds after step 2. [Failure mode](../concepts/policies.md#failure-mode) has the exceptions.

The new proxy has new keys. The other nodes reject its connections until the controller distributed these keys. The pod `node` is ready after that. A request in a [context lease](../guides/context-leases.md) that started before the restart gets the label of the pod.

### Labels and connections

The programs and the maps are pinned in `/sys/fs/bpf/rhodamine`, so they operate without the agent. The new agent replaces each program in one step, or attaches the new program before it removes the old one. No packet passes without a check. The labels of pods are in the maps and stay.

The agent also reads its last configuration from `/run/rhodamine`. It can thus register new pods before it has a connection to the controller.

If the agent cannot load the new programs, it puts the earlier programs and maps back and stops. The pods that run keep their labels and guards.

### Change of a memory layout

If a new version changes the layout of a map, the agent makes a new map and copies the entries. The old and the new programs run together until the new map has all labels. A new version can add fields only to the end of a value. If the agent cannot convert a map, it stops with the error `the layout changed from ... to ..., and no conversion exists`, and the earlier programs continue.

The version 0.5.0 has the same layout as 0.4.0-beta.1 for each map that both have. Its new data is in new maps. This upgrade thus copies no map.

A change of a map also ends the open connections of the node that go through the wire proxy. With the chart, each upgrade ends these connections, because the wire proxy stops too.

On a kernel with full or lazy preemption, one operation can lose its label during this copy. [Limits](../limits.md#upgrade-of-rhodamine) describes the condition. This command on a node shows the preemption of the kernel. If it shows no line, the kernel has neither mode:

```sh
grep -E '^CONFIG_PREEMPT(_LAZY|_DYNAMIC)?=' /boot/config-"$(uname -r)"
```

`CONFIG_PREEMPT_DYNAMIC=y` means that the kernel can change the mode. The file `/sys/kernel/debug/sched/preempt` then has the active mode in parentheses. The condition applies to the modes `full` and `lazy`.

If the loss of this label is not acceptable, move the governed pods to other nodes before you upgrade the node.

## If an upgrade fails

The DaemonSet stops at the first node that is not ready, so the other nodes keep the old version. With a larger `node.maxUnavailable`, more nodes stop. The guards and the labels stay on all nodes.

| Cause | Sign | Effect on the node | Correction |
| :--- | :--- | :--- | :--- |
| The node cannot get the image. | The pod `node` has the status `Init:ImagePullBackOff`. | Flows that need the proxy and DNS queries of governed pods get `connection refused`. New pods have no network. | [Roll back](#roll-back), or make the image available. |
| No controller operates. | The pod `node` runs, but is not ready. | Requests through the proxy get the HTTP status 502, and other connections through it are closed, because the new keys do not arrive. DNS operates. New pods get a network, and the policies of their namespace from the saved configuration. | Correct the controllers. The rollout then continues without an operation from you. |
| The new agent cannot start. | The init container `agent` starts again and again. | The same as for the first cause. | Read [its error](troubleshooting.md#the-pod-node-of-rhodamine-does-not-start), and roll back. |

In a test of the first and the third cause, the node operated again 4 s after the start of `helm rollback`.

A node that you drain during the upgrade also gets the new version, because the pods `node` tolerate all taints.

## Roll back

```sh
helm rollback rhodamine --namespace rhodamine-system
```

Obey these rules:

* Do not apply the CustomResourceDefinitions of the old version. The API server would remove the new fields from the policies that have them.
* Remove the new fields from your policies before the rollback. The old components [ignore them](#different-versions-at-the-same-time). If you remove a `credential`, the application needs its own key again.
* Before a rollback to 0.4.0-beta.1, delete the governed pods in a [sandbox](../installation.md#sandboxes), and set `agent.sandboxes` to `false`. The old agent removes the border of a sandbox that still runs. Such a pod then has no guards with Kata Containers, and no network with gVisor. If you upgrade again, `PodsConfined` is false for it until you delete it.
* After a rollback from 0.5.0 to 0.4.0-beta.1, the labels and the other guards stay. The old agent removes the programs for the guards of volumes and for the [keys of the kernel](../limits.md#keys-of-the-kernel). After that, a pod with a label over the bounds can write to a volume with a guard. A governed pod can use the keys of a different pod.
* If you upgrade again after that, the programs do not know the files and the keys from before. The bounds of a volume then apply to all data of each pod that runs already and can write to it. A governed pod cannot use a key from before. To end these effects, delete the pod.
* If the version that you leave added a field to a map, the old agent cannot read the new map. It stops with the error `no conversion exists`, and the rollback stops at this node. The pods that run keep their labels and their guards. Flows that need the proxy fail, and new pods on the node have no network. The maps `flows`, `flow_labels`, `proxied`, and `socks` do not have this limit, because the agent never copies them. The version 0.5.0 added no field.

For the last case, install the version that you left again, or a corrected version of it. The new pods then get their network, their labels, and their guards. If you must have the old version, [restart the machine](../installation.md#restart-a-machine) of each node. The pinned maps are in the memory of the kernel, so they are then gone.

> [!WARNING]
> Do not restart the machine while governed pods are on the node. A pod that starts again after a restart of the machine gets only the labels of its Secrets and volumes. It loses the labels of its earlier network traffic, but the data in its `emptyDir` volumes can stay.

## Change the epoch of the dictionary

A change that removes a compartment, or gives it a different bit, needs a higher `spec.epoch`. [Compartments](../concepts/labels.md#compartments) describes the rules. This change does not need an upgrade.

1. Make sure that all nodes are connected. `rhodaminectl status` shows this. A node without a connection keeps the old bits, and the other nodes reject its labels after a second change.
2. Make sure that the condition `Accepted` of each policy is true:

   ```sh
   kubectl get flowlatticepolicies --all-namespaces
   ```

   Correct a policy with a different value before you continue.
3. Change the compartments and increase `spec.epoch` by 1.
4. Wait until `kubectl get compartmentdictionaries` shows the new value in the column `ACTIVE`.
5. Do step 2 again. A policy that names a removed compartment now has the reason `UnknownCompartment`. Correct it immediately.

These are the effects:

* Each node adds the new bit of a moved compartment to the labels in use. It does not remove the old bit, so a label can be stricter than necessary until the pod is deleted.
* If the condition `Accepted` of a policy has the reason `Invalid` or `TooLarge`, its pods can be without a new policy set. A pod that runs then keeps the old set with the old bits. A source or a volume then adds only the old bit of a moved compartment, and other nodes do not see the new compartment. The agent adds the new bit when the pod gets a valid set.
* If a policy names a removed compartment, it stays in effect. Its sources add all 64 compartments, and its guards do not permit the removed one. The label of a pod keeps these compartments until you delete the pod.
* If a compartment moved, the kernel drops the packets of an open connection whose rule came from a DNS answer that ended. The application must connect again. If compartments were only removed, such a connection [keeps its old guard](../limits.md#open-connections-and-dns-names), which can permit them.
* A receiver translates the labels of the previous epoch, and rejects older ones. Before a second change, wait until your brokers have no messages of the previous epoch.

To reverse a change, increase the epoch again and write the old compartments. The epoch cannot decrease. This is also true after you delete the object, because the Secret `dictionary-epochs` has the last epoch.

### Use the bit of a removed compartment again

The controller reserves the bit of a removed compartment. A new compartment thus needs a different bit, also if it only replaces the name. This command shows all bits that are not free. A name that is not in `spec.compartments` is a removed compartment:

```sh
kubectl get compartmentdictionary default --output jsonpath='{.status.current.bits}'
```

If no other bit is free, release the reserved bits:

1. Delete all governed pods of the cluster, and do not start one before step 4 is complete. A label with a reserved bit is then in no memory.
2. Save the `CompartmentDictionary` in a file, and delete the object.
3. Delete the Secret `dictionary-epochs` in `rhodamine-system`.
4. Change the compartments in the file, increase `spec.epoch` by 1, and create the object.

The consumers reject the messages that your brokers have from before the change.

## Remove Rhodamine

> [!WARNING]
> The removal stops all guards and removes all labels. If you install Rhodamine again, the pods that run get only the labels of their Secrets and volumes. They do not get those of their earlier network traffic. Start such pods again after the new installation.

1. Delete the policies. The guards stop, and the controller deletes the ConfigMap `rhodamine-interception-ca` from each namespace:

   ```sh
   kubectl delete flowlatticepolicies --all --all-namespaces
   ```

2. Remove the interception CA from the trust stores of your applications, if you added it. See [TLS interception](../guides/tls-interception.md).
3. Remove the Envoy filter and the `ext_authz` filter from your gateways. A gateway denies all requests if it cannot connect to the enforcer.
4. Remove the release:

   ```sh
   helm uninstall rhodamine --namespace rhodamine-system
   ```

   Before Helm deletes the DaemonSet, the Job `cleanup` runs `rhodaminectl cleanup`. This command replaces each pod `node` with a pod that only removes the pinned programs and maps. When all nodes are clean, it deletes the DaemonSet. The enforcement on a node stops when its programs are removed. The pods keep their network, but a pod in a sandbox can lose it for some seconds, until its guest asks for the MAC address of its gateway again. Open connections through the wire proxy get `wire.drainSeconds` to complete.
5. Delete the objects that Helm does not own:

   ```sh
   kubectl delete namespace rhodamine-system
   kubectl delete crd compartmentdictionaries.rhodamine.isochore.github.io declassifierbindings.rhodamine.isochore.github.io \
     flowlatticepolicies.rhodamine.isochore.github.io flownodes.rhodamine.isochore.github.io
   ```

These objects stay after step 4:

| Object | Content |
| :--- | :--- |
| Secrets `controller-ca`, `geneve-key`, `interception-ca`, `dictionary-epochs`, and the ConfigMap `ca` in `rhodamine-system` | Keys, the last epochs of the dictionary, and its removed compartments. The controller made them. |
| CustomResourceDefinitions, and all objects of these types | The dictionary, the bindings, and a `FlowNode` for each node with its public keys. If you delete a CustomResourceDefinition, Kubernetes deletes its objects. |
| Annotations of Secrets and PersistentVolumeClaims | The labels that you gave to them. They have no effect without Rhodamine. |
| Before Linux 6.6, a `clsact` filter at the interfaces of each pod that was governed | The filter has no effect. It stays until the pod ends. |
| A routing rule and its table in the network of each pod in a [sandbox](../installation.md#sandboxes) | They have no effect. They stay until the pod ends. |
| `net.ipv4.tcp_tw_reuse` in the network of each pod that was governed | The value 1, until the pod ends. See [New connections of a pod](../limits.md#new-connections-of-a-pod). |

No object of Rhodamine has a finalizer, so the sequence of the deletions cannot block a namespace.

Keep the Secret `dictionary-epochs` and the `FlowNode` objects if you install Rhodamine again and your brokers have messages with labels. Without the `FlowNode` objects, the consumers reject these messages.

### A node that is not clean

If a node does not answer, the Job fails after 4 minutes. Helm then keeps the release, and the DaemonSet stays with the pods that only remove the programs. No agent runs in this condition. This command continues the work and shows the names of the nodes that are not clean:

```sh
rhodaminectl cleanup
```

When the command completes, start `helm uninstall` again.

A node also needs more than 4 minutes if `wire.drainSeconds` is long and a connection stays open. The option `--timeout` of `helm uninstall` does not change the limit of the Job. Use `rhodaminectl cleanup --timeout` with a longer time.

To keep Rhodamine in place of the removal, wait until the command completes, and then restore the release. `helm upgrade` is not possible after a removal that failed. Use the number of the revision that has the status `uninstalling`:

```sh
helm history rhodamine --namespace rhodamine-system
helm rollback rhodamine 2 --namespace rhodamine-system
```

If a node cannot run the pod, remove the release without the Job:

```sh
helm uninstall rhodamine --namespace rhodamine-system --no-hooks
```

The kernel of the node then continues to apply the last rules, and new pods have no network. Remove the programs on the node itself as root, or restart the machine:

```sh
rm -r /sys/fs/bpf/rhodamine /run/rhodamine
```

Delete the pods in a [sandbox](../installation.md#sandboxes) also. After this command, a pod with gVisor has no network, and a runtime that waits for the agent stays stopped.

Before Linux 6.6, this command does not stop the filter at the interfaces of the governed pods, which can drop data from `sendfile` and `splice`. Delete these pods, or restart the machine.

## Related documents

* [Limits](../limits.md)
* [Architecture](../concepts/architecture.md#when-a-component-stops)
* [Troubleshooting](troubleshooting.md)
* [Security](security.md)
