# Conditions, events, and receipts

Rhodamine reports its state in three ways:

* The controller writes conditions into the status of its resources.
* Each node reports events, for example a violation of a guard.
* Each node signs a receipt when a declassifier decreases a label.

Rhodamine does not create `Event` objects of Kubernetes, so `kubectl get events` does not show violations.

## Conditions

| Resource | Condition | Is True if |
| :--- | :--- | :--- |
| `FlowLatticePolicy` | `Accepted` | The policy is valid and in effect |
| | `ResolvedRefs` | Each Service and each binding that the policy names exists |
| | `PodsConfined` | No selected pod can avoid the guards because of a privilege, a runtime class, or a node without enforcement |
| `CompartmentDictionary` | `Accepted` | The compartments of the specification are in use |
| `DeclassifierBinding` | `Accepted` | The dictionary has a grant for the binding |
| `FlowNode` | `Connected` | The node has a stream to the controller |
| | `FunctionsAvailable` | The kernel of the node permits each [function](../concepts/architecture.md#capabilities-of-a-node), except for Geneve, which is an option of the installation |

[Status conditions](../concepts/policies.md#status-conditions) has the reasons for `FlowLatticePolicy` and their effect on the pods. The other resources have these reasons:

| Resource | Status | Reason | Meaning |
| :--- | :--- | :--- | :--- |
| `CompartmentDictionary` | True | `Accepted` | The compartments are in use. |
| | False | `ChangeNotPermitted` | The change needs a different `spec.epoch`, or it gives a different compartment the bit of a removed one. The old compartments stay in use. The message has the permitted epochs, or the bit. |
| `DeclassifierBinding` | True | `Granted` | `status.effective` has the transform: the limits of the binding and of the grant together. |
| | False | `NoGrant` | The dictionary has no grant for the namespace. |
| | False | `ServiceAccountConflict` | A different binding of the namespace has the same ServiceAccount. The message has its name. |
| `FlowNode`, `Connected` | True | `StreamOpen` | The controller received the first message of the stream. |
| | False | `StreamClosed` | The last stream of the node ended. |
| | False | `NodeDeleted` | The `Node` object does not exist. The controller deletes the `FlowNode` object after the last key of the node ends. |
| `FlowNode`, `FunctionsAvailable` | True | `AllAvailable` | No function is off. |
| | False | `UnixStreamsRefused` | Two governed pods cannot connect their Unix sockets, because the kernel [can skip a tracing program](../limits.md#preemption-in-the-kernel). |
| | False | `HooksSkipped` | The kernel can also skip a process hook. The message has the functions that are off, and the correction. |
| | False | `NoHooks` | The kernel does not support the process hooks. |
| | False | `NoTaskScope` | The kernel is older than Linux 6.6, so `TaskScope` is not available. |

The condition `Connected` is information for an operator, and no component uses it for a decision. With the reason `NodeDeleted`, the stream can be open for a short time.

Use `kubectl wait` to wait for a condition:

```sh
kubectl wait --for=condition=Accepted flowlatticepolicy/claims-triage --namespace claims-prod --timeout=30s
```

## Events

An event describes one decision about one pod. The agent of the node gets the events of the kernel and of the wire proxy. It removes data that a pod can choose, and then sends the event to three places:

* an OpenTelemetry collector, if you [configure one](../operations/observability.md#events-and-receipts)
* the clients of `rhodaminectl flows`
* a list in memory with the last 4,096 events of the node

The enforcer sends no events. It writes a [log message](../operations/observability.md#logs) for each request that it denies.

### Kinds

| Kind | From | Meaning |
| :--- | :--- | :--- |
| `KIND_VIOLATION` | Kernel, wire proxy | A label does not agree with a guard, a packet cannot carry its label, or the kernel cannot follow the data of a socket. A process that uses a kernel key of a different pod or of the node also has this event. If `blocked` is false, the guard is in audit mode and the flow continued. A text in `reason` then tells that a pod can write to a volume with a guard, although its label is over the bounds. |
| `KIND_LABEL_CHANGE` | Kernel, wire proxy | The label of the pod increased. |
| `KIND_UNREGISTERED` | Kernel, agent | A pod used the network, or a Unix socket of a different pod, before its registration. This is also the event if the wire proxy did not confirm a new pod. |
| `KIND_FAIL_OPEN` | Kernel | The wire proxy does not operate, and a guard with `FailOpenWithAlert` permitted a new flow. |
| `KIND_ENVELOPE_REJECTED` | Wire proxy | The label of a request or a message is not valid, or a connection has no tunnel. |
| `KIND_DECLASSIFIED` | Wire proxy | A declassifier made an output with a different label. The pod is the declassifier. |
| `KIND_MAP_FULL` | Kernel | A map in the kernel is full. The operation failed. |

`rhodaminectl flows` shows the kind without `KIND_`. It shows `AUDIT` for a violation that is not blocked.

The kernel reports equal events one time in each second at most. This does not apply to `KIND_LABEL_CHANGE` and `KIND_FAIL_OPEN`. If a buffer is full, events are lost, but the guards stay in effect. The metrics `rhodamine_events_lost_total` and `rhodamine_wire_reports_dropped_total` count the lost events.

The queue of the wire proxy for the agent has space for 8192 reports, and all pods of the node share it. The proxy keeps 1024 events of one pod at most in this queue. It drops more events of the pod until the agent receives some of them.

### Fields

`rhodaminectl flows --output json` writes one JSON object on each line:

```json
{"time":"2026-01-02T03:04:05Z","kind":"KIND_VIOLATION","node":"node-a","podUid":"3f2c9a64-5a0e-4f0c-9a57-7f1f6f0f3c21","namespace":"claims-prod","pod":"claims-triage-agent-0","blocked":true,"label":{"secrecy":192,"integrity":0,"flags":0,"lineage":2147483649,"compartments":"1"},"destination":"*.slack.com:443","protocol":"http","method":"POST","path":"","rules":["claims-prod/claims-triage/outbound-slack"],"reason":"","pid":0}
```

The OpenTelemetry log record has the same data in its attributes. The record has the event name `rhodamine.flow`. Its severity is `WARN` if the flow was blocked or if the kind is `KIND_FAIL_OPEN`, and `INFO` for all other events. The body is the value of `reason`.

| JSON field | Attribute | Value |
| :--- | :--- | :--- |
| `time` | The time of the record | Time of the decision |
| `kind` | `rhodamine.event.kind` | One of the kinds above |
| `blocked` | `rhodamine.event.blocked` | True if Rhodamine stopped the flow |
| `node` | `k8s.node.name` of the resource | Node of the pod |
| `podUid` | `k8s.pod.uid` | UID of the pod |
| `pod` | `k8s.pod.name` | Name of the pod |
| `namespace` | `k8s.namespace.name` | Namespace of the pod |
| `label.secrecy` | `rhodamine.label.secrecy` | Secrecy tier, 0 to 255 |
| `label.integrity` | `rhodamine.label.integrity` | Integrity tier, 0 to 255 |
| `label.compartments` | `rhodamine.label.compartments` | One bit for each compartment. JSON has a decimal string, and the attribute has a hexadecimal string such as `0x1`. |
| `label.lineage` | `rhodamine.label.lineage` | One bit for the type of each source. The attribute has a hexadecimal string. |
| `label.flags` | None | Internal data, such as the epoch of the dictionary |
| `destination` | `destination.address` | The address and the port of the other end of the connection. For an outbound HTTP request, this is the host in the request if its name has a dot. For an inbound connection, this is the client. |
| `protocol` | `network.protocol.name` | `http`, `dns`, `tcp`, `udp`, `icmp`, `icmpv6`, `fragment`, or the number of a different IP protocol |
| `method` | `http.request.method` | HTTP method, or `_OTHER` for a method that is not standard |
| `path` | `url.path` | Path of an HTTP request without the query. It is empty if the destination is outside the cluster. |
| `rules` | `rhodamine.rules` | Names, see below |
| `reason` | The body of the record | Cause of `KIND_ENVELOPE_REJECTED`, or text from the agent. A `KIND_VIOLATION` has a text in four cases. The first is a refused connection [between the Unix sockets of two pods](../limits.md#unix-sockets-of-two-pods). The second is a refused [key of the kernel](../limits.md#keys-of-the-kernel). The third is a pod that can write to a [volume with a guard](../guides/secrets-and-volumes.md#limit-the-data-in-a-volume), although its label is over the bounds. The fourth is a [fragment of a sandbox](../limits.md#limits-with-agentsandboxes). |
| `pid` | `process.pid` | Process, if the kernel knows it. If not, 0. |

In an event from the wire proxy, `destination`, `method`, and `path` have 1024 bytes each at most. The proxy removes the end of a longer value.

The resource of the record also has `service.name` with the value `rhodamine-agent`, and `service.version`.

`rules` depends on the kind:

| Kind | Content of `rules` |
| :--- | :--- |
| `KIND_VIOLATION` | The guards that do not permit the label, as `<namespace>/<policy>/<guard>`. The list is empty if no guard is the cause. |
| `KIND_LABEL_CHANGE` | The sources that increased the label, or the workload ID of the sender |
| `KIND_DECLASSIFIED` | The binding, as `<namespace>/<name>` |

A pod with secret data can select the host name and the path of a request. The event for a blocked request must not carry this data out. The agent thus changes these fields before the event leaves the node:

* It replaces the part of an external host name before the registered domain with `*`. In the example, the request was to a longer name below `slack.com`.
* It replaces a host name that is not valid with `*`.
* It removes the query of each path, and the full path for an external destination.

A path for a destination in the cluster stays in the event. `internalCIDRs` in the values of the chart sets which addresses are in the cluster.

## Receipts

A receipt shows that a declassifier changed data and that the node lowered the label. [Declassification](../guides/declassification.md#receipts) describes how to verify a receipt and how long to keep the public keys.

The wire proxy makes the receipt and signs it with the storage key of the node. The agent sends it as an OpenTelemetry log record with the event name `rhodamine.declassification.receipt` and the severity `INFO`. The body is a [DSSE envelope](https://github.com/secure-systems-lab/dsse/blob/master/envelope.md) in JSON:

| Field | Value |
| :--- | :--- |
| `payloadType` | `application/vnd.in-toto+json` |
| `payload` | The statement, in Base64 |
| `signatures[0].keyid` | `<node>/stored/<epoch>`, which is the storage key in the `FlowNode` object |
| `signatures[0].sig` | Ed25519 signature of the DSSE pre-authentication encoding, in Base64 |

The payload is an [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md). This example is the payload of the test vector `test/vectors/receipt.json`, with spaces:

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    {
      "name": "output",
      "digest": {
        "sha256": "b702f5d85a6b8dd2222d8b38de512c8889ff22ba9000f4dfe8084ad165894294"
      }
    }
  ],
  "predicateType": "https://rhodamine.isochore.github.io/attestation/declassification/v1",
  "predicate": {
    "time": "2026-01-02T03:04:05Z",
    "node": "node-a",
    "keyEpoch": 7,
    "sourceWorkloadId": "spiffe://cluster.local/ns/claims-prod/sa/claims-triage-agent",
    "binding": "claims-prod/settlement-webhook-validator",
    "imageDigests": [
      "sha256:8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e"
    ],
    "input": {
      "digest": {
        "sha256": "4dbfcd917f548a1670b71b995b27ded621d3c441c8cc99e1a447f9b412d6c54a"
      }
    },
    "inputLabel": {
      "secrecy": 192,
      "integrity": 0,
      "flags": 0,
      "lineage": 2147483649,
      "compartments": "9223372036854775809"
    },
    "outputLabel": {
      "secrecy": 64,
      "integrity": 128,
      "flags": 2,
      "lineage": 2147483649,
      "compartments": "9223372036854775808"
    }
  }
}
```

| Field | Value |
| :--- | :--- |
| `subject[0].digest.sha256` | SHA-256 digest of the body that the declassifier returned |
| `predicate.time` | Time of the operation on the clock of the node |
| `predicate.node`, `predicate.keyEpoch` | Node and epoch of the key. They must agree with `keyid`, which the signature does not include. |
| `predicate.sourceWorkloadId` | Workload ID of the pod that sent the input |
| `predicate.binding` | `DeclassifierBinding`, as `<namespace>/<name>` |
| `predicate.imageDigests` | Digests of the images that ran in the pod of the declassifier |
| `predicate.input.digest.sha256` | SHA-256 digest of the request body |
| `predicate.inputLabel`, `predicate.outputLabel` | Labels before and after the operation. `compartments` is a decimal string, because JSON numbers lose the precision of 64 bits. |

A receipt contains the digests of the data, but not the data.

### Lost receipts

The wire proxy puts the receipt into a queue in memory, and then sends the output with the lower label. It does not wait until the agent or a collector has the receipt. A receipt can thus be lost after the output left:

* The proxy process is killed while the receipt is in the queue.
* The connection to the agent breaks while the receipt is on its way.
* The agent fails before it exports the receipt.
* The proxy stops, and the queue is not empty after 3 seconds.

If the agent does not run, the receipts stay in the queue and go to the agent after the next connection. The queue has space for 8192 reports, and for 1024 reports of one pod. Reports are the receipts and the events of the proxy. A receipt is a report of the pod of the declassifier.

If there is no space for the receipt, the proxy does not lower the label, and the output keeps its high label. The metric [`rhodamine_wire_reports_dropped_total`](metrics.md#wire-proxy) counts each such report.

## Related documents

* [Observability](../operations/observability.md)
* [Metrics](metrics.md)
* [Troubleshooting](../operations/troubleshooting.md)
* [Declassification](../guides/declassification.md)
