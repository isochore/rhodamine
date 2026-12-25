# Observability

Rhodamine gives four types of information about its operation:

| Type | Source | Use |
| :--- | :--- | :--- |
| [Metrics](#metrics) | All components | Alerts, and the load of the components |
| [Logs](#logs) | All components | Cause of a failure |
| [Events and receipts](#events-and-receipts) | Each node | Decisions about the data of a pod |
| [Conditions](../reference/events.md#conditions) | Status of the resources | State of a policy, a binding, or a node |

The chart does not install a monitoring system. This document has a configuration for Prometheus and for an OpenTelemetry collector.

## Metrics

Each component serves `/metrics` with plain HTTP. The [metrics reference](../reference/metrics.md) has all names and labels.

| Component | Pod | Name of the port | Port | Chart value |
| :--- | :--- | :--- | ---: | :--- |
| Controller | `controller-...` | `metrics` | 9466 | |
| Enforcer | `enforcer-...` | `metrics` | 9467 | |
| Agent | `node-...`, container `agent` | `metrics` | 9464 | `agent.metricsPort` |
| Wire proxy | `node-...`, container `wire` | `wire-metrics` | 9465 | `wire.metricsPort` |

The pods `node-...` use the network of the node. Prometheus must thus have access to the ports 9464 and 9465 on the address of each node. [Network policies](security.md#network-policies) describes how to limit this access.

This Prometheus configuration finds the pods of all components from the names of their ports:

```yaml
scrape_configs:
  - job_name: rhodamine
    kubernetes_sd_configs:
      - role: pod
        namespaces:
          names: [rhodamine-system]
    relabel_configs:
      - source_labels: [__meta_kubernetes_pod_container_port_name]
        regex: metrics|wire-metrics
        action: keep
      - source_labels: [__meta_kubernetes_pod_node_name]
        target_label: node
      - source_labels: [__meta_kubernetes_pod_name]
        target_label: pod
      - source_labels: [__meta_kubernetes_pod_container_name]
        target_label: container
```

Prometheus needs the permissions `get`, `list`, and `watch` for `pods` in the namespace `rhodamine-system`. The Prometheus Operator can use a `PodMonitor` with the same names of the ports.

### Health

The controller, the enforcer, and the agent serve the paths for the probes of the kubelet at the same ports. The wire proxy serves them only on `127.0.0.1` of the node, at the port `wire.healthPort` (9468):

| Component | `/healthz` | `/readyz` gives the status 200 when |
| :--- | :--- | :--- |
| Controller | The process answers | The first configuration of the cluster is complete |
| Enforcer | The process answers | The first configuration from the controller arrived |
| Agent | The process answers | The agent has a configuration, from the controller or from the disk of the node |
| Wire proxy | The process answers | The configuration and the keys are complete |

An agent that loses its connection to the controller stays ready, because it continues to use its last configuration. Use the alert `RhodamineNodeNotConnected` to find such a node.

## Alerts

These rules use the labels of the configuration above:

```yaml
groups:
  - name: rhodamine
    rules:
      - alert: RhodamineTargetDown
        expr: up{job="rhodamine"} == 0
        for: 5m
        labels: {severity: critical}
        annotations:
          summary: "{{ $labels.container }} on {{ $labels.node }} gives no metrics"
      - alert: RhodamineNodeNotConnected
        expr: rhodamine_agent_controller_connected == 0
        for: 15m
        labels: {severity: warning}
        annotations:
          summary: "The agent on {{ $labels.node }} has no connection to the controller"
      - alert: RhodamineWireNotConnected
        expr: rhodamine_agent_wire_connected == 0
        for: 2m
        labels: {severity: critical}
        annotations:
          summary: "The wire proxy on {{ $labels.node }} has no stream to the agent"
      - alert: RhodaminePodWaits
        expr: rhodamine_agent_pods{state="waiting"} > 0
        for: 5m
        labels: {severity: critical}
        annotations:
          summary: "{{ $value }} pods on {{ $labels.node }} are not registered"
      - alert: RhodamineSlotsNotReleased
        expr: rhodamine_agent_pods{state="removed"} > 100
        for: 15m
        labels: {severity: warning}
        annotations:
          summary: "The wire proxy on {{ $labels.node }} does not release removed pods"
      - alert: RhodamineAgentErrors
        expr: increase(rhodamine_agent_errors_total[10m]) > 0
        for: 10m
        labels: {severity: warning}
        annotations:
          summary: "The operation {{ $labels.operation }} fails on {{ $labels.node }}"
      - alert: RhodamineViolation
        expr: increase(rhodamine_events_total{kind="KIND_VIOLATION", blocked="true"}[5m]) > 0
        labels: {severity: info}
        annotations:
          summary: "Rhodamine stopped a flow on {{ $labels.node }}"
      - alert: RhodamineFailOpen
        expr: increase(rhodamine_events_total{kind="KIND_FAIL_OPEN"}[5m]) > 0
        labels: {severity: critical}
        annotations:
          summary: "A flow on {{ $labels.node }} did not go through the wire proxy"
      - alert: RhodamineMapFull
        expr: increase(rhodamine_events_total{kind="KIND_MAP_FULL"}[5m]) > 0
        labels: {severity: critical}
        annotations:
          summary: "A map in the kernel of {{ $labels.node }} is full"
      - alert: RhodamineEnvelopeRejected
        expr: increase(rhodamine_events_total{kind="KIND_ENVELOPE_REJECTED"}[5m]) > 0
        labels: {severity: warning}
        annotations:
          summary: "The wire proxy on {{ $labels.node }} rejected a label"
      - alert: RhodamineClockDifference
        expr: |
          histogram_quantile(0.99, sum by (node, le) (rate(rhodamine_wire_clock_difference_seconds_bucket[10m]))) > 2
          or
          histogram_quantile(0.99, sum by (node, pod, le) (rate(rhodamine_enforcer_envelope_clock_difference_seconds_bucket[10m]))) > 2
        for: 5m
        labels: {severity: warning}
        annotations:
          summary: "The clock of {{ $labels.node }} or of its clients is wrong"
      - alert: RhodamineEventsLost
        expr: |
          increase(rhodamine_events_lost_total[10m]) > 0
          or
          increase(rhodamine_wire_reports_dropped_total[10m]) > 0
        labels: {severity: warning}
        annotations:
          summary: "Events of {{ $labels.node }} are lost"
      - alert: RhodamineMemoryRefused
        expr: increase(rhodamine_wire_memory_refused_total[10m]) > 0
        labels: {severity: warning}
        annotations:
          summary: "A pod on {{ $labels.node }} is at its memory limit in the wire proxy"
      - alert: RhodaminePolicyRejected
        expr: max(rhodamine_controller_rejected_policies) > 0
        for: 5m
        labels: {severity: critical}
        annotations:
          summary: "{{ $value }} policies are not in effect"
      - alert: RhodamineServiceRejected
        expr: max(rhodamine_controller_rejected_services) > 0
        for: 5m
        labels: {severity: warning}
        annotations:
          summary: "{{ $value }} Services are above a limit"
      - alert: RhodamineUnconfinedPod
        expr: max(rhodamine_controller_unconfined_pods) > 0
        for: 5m
        labels: {severity: warning}
        annotations:
          summary: "{{ $value }} governed pods can avoid the guards"
      - alert: RhodamineAuthenticationFailures
        expr: sum by (code) (increase(rhodamine_controller_authentication_failures_total[10m])) > 5
        labels: {severity: warning}
        annotations:
          summary: "The controller rejects clients with the code {{ $labels.code }}"
      - alert: RhodamineNoLeader
        expr: |
          max(leader_election_master_status{job="rhodamine", name="controller"}) == 0
          or
          absent(leader_election_master_status{job="rhodamine", name="controller"})
        for: 5m
        labels: {severity: critical}
        annotations:
          summary: "No replica of the controller is the leader"
      - alert: RhodamineEnforcerNotConnected
        expr: rhodamine_enforcer_controller_connected == 0
        for: 15m
        labels: {severity: warning}
        annotations:
          summary: "The enforcer {{ $labels.pod }} has no connection to the controller"
      - alert: RhodamineEnforcerPoliciesInvalid
        expr: rhodamine_enforcer_policies_valid == 0
        for: 5m
        labels: {severity: warning}
        annotations:
          summary: "The enforcer {{ $labels.pod }} uses old Cedar or Rego policies"
```

| Alert | Effect | Next step |
| :--- | :--- | :--- |
| `RhodamineTargetDown` | Depends on the component, see [When a component stops](../concepts/architecture.md#when-a-component-stops) | Examine the pod and the network path from Prometheus. |
| `RhodamineNodeNotConnected` | Changes of policies do not arrive. A new pod gets the default of its namespace. | [A node is not connected](troubleshooting.md#a-node-is-not-connected) |
| `RhodamineWireNotConnected` | New governed pods have no network. If the proxy does not run, the flows that need it fail. | Examine the container `wire`. |
| `RhodaminePodWaits` | The pods have no network. | [A pod has no network](troubleshooting.md#a-pod-has-no-network) |
| `RhodamineSlotsNotReleased` | If all slots are in use, new pods have no network. | [A pod has no network](troubleshooting.md#a-pod-has-no-network) |
| `RhodamineAgentErrors` | Depends on the label [`operation`](../reference/metrics.md#agent) | Read the log of the agent. |
| `RhodamineViolation` | The flow stopped. | [An application gets `EPERM`](troubleshooting.md#an-application-gets-eperm) or [Status 403](troubleshooting.md#status-403) |
| `RhodamineFailOpen` | Data can leave without a check of the guards that need the proxy. | [Failure mode](../concepts/policies.md#failure-mode) |
| `RhodamineMapFull` | New flows of all pods on the node can fail. | [Kernel and scale](../limits.md#kernel-and-scale) |
| `RhodamineEnvelopeRejected` | The request or the message did not arrive. | [Reasons of a rejected envelope](troubleshooting.md#reasons-of-a-rejected-envelope) |
| `RhodamineClockDifference` | With a difference of more than 5 seconds, all requests with an envelope fail. | Synchronize the clocks. |
| `RhodamineEventsLost` | The guards stay in effect, but the record of the decisions has gaps. | [Wire proxy](../limits.md#wire-proxy) |
| `RhodamineMemoryRefused` | New connections of the pod fail. | [Other statuses](troubleshooting.md#other-statuses) |
| `RhodaminePolicyRejected` | A new version of a policy is not in effect, or new pods have no network. | [A policy is not accepted](troubleshooting.md#a-policy-is-not-accepted) |
| `RhodamineServiceRejected` | Governed pods cannot send a label to the Service. TCP connections to its cluster address fail. | [Policies and Services of one namespace](../limits.md#policies-and-services-of-one-namespace) |
| `RhodamineUnconfinedPod` | The guards do not stop an attacker in the pod, or the pod ran without enforcement. | [Pods with privileges](../concepts/policies.md#pods-with-privileges) |
| `RhodamineAuthenticationFailures` | A node or an enforcer gets no configuration, or a different client tries to connect. | [A node is not connected](troubleshooting.md#a-node-is-not-connected) |
| `RhodamineNoLeader` | The status of the policies does not change, and a new version of the dictionary is not in effect. The controller also does not rotate its keys. | Examine the Deployment `controller`. |
| `RhodamineEnforcerNotConnected` | The enforcer uses its last configuration, and denies the labels of new nodes. | [Behavior during a failure](../guides/gateways.md#behavior-during-a-failure) |
| `RhodamineEnforcerPoliciesInvalid` | A change of the Cedar or Rego policies is not in effect. | Read the log of the enforcer. |

The rules have these properties:

* `RhodamineViolation` shows that a guard operates. It can be frequent, so do not page a person for it. A query in the log storage can select one guard, because an event has its name.
* A counter with a label, such as `rhodamine_agent_errors_total`, does not exist before its first increase. `increase()` does not see this first value. `RhodamineAgentErrors` and `RhodamineAuthenticationFailures` thus start only if the failure occurs again.
* `RhodamineClockDifference` also starts on the nodes that communicate with the node with the wrong clock. That node has the highest value.
* A pod that does not exist has no target, and `up` then has no value. `kube-state-metrics` shows a node without the pod of Rhodamine in `kube_daemonset_status_number_unavailable`.

If you do not use the enforcer, the last two alerts never start.

## Logs

All components write JSON to the standard error stream, one object on each line. The level comes from the value `logLevel` of the chart (`info`). The enforcer has no such setting, and always writes from the level `INFO`.

```sh
kubectl logs --namespace rhodamine-system deployment/controller --all-pods
kubectl logs --namespace rhodamine-system deployment/enforcer --all-pods
kubectl logs --namespace rhodamine-system node-7xk2p --container agent
kubectl logs --namespace rhodamine-system node-7xk2p --container wire
```

`kubectl get pods --namespace rhodamine-system --selector app.kubernetes.io/component=node --output wide` shows the pod of each node.

The controller, the agent, and the enforcer write the fields at the first level:

```json
{"time":"2026-01-02T03:04:05.000000006Z","level":"WARN","msg":"no connection to the controller","error":"...","retry_in":1000000000}
```

The wire proxy writes the message and its other values in the object `fields`:

```json
{"timestamp":"2026-01-02T03:04:05.000006Z","level":"WARN","fields":{"message":"agent stream ended","error":"transport error: ..."},"target":"wire::config"}
```

Two types of lines are plain text and not JSON: the cause if the wire proxy cannot start, and `exporter export timeout` of the agent if an OpenTelemetry collector does not answer.

| Component | Fields |
| :--- | :--- |
| Controller | `node`, `pod`, `reason`, `removed`, `error`, and the fields of the controller-runtime library |
| Agent | `namespace`, `pod`, `uid`, `address`, `policy_set`, `slot`, `binding`, `reason`, `attached`, `registered`, `state`, `resources`, `capabilities`, `kubepods`, `epoch`, `moved`, `active`, `device`, `retry_in`, `error` |
| Enforcer | `status`, `reason`, `route`, `sinks`, `workload`, `guard`, `label`, `file`, `retry_in`, `error` |
| Wire proxy | `pod`, `name`, `address`, `topic`, `kept`, `total`, `kind`, `reason`, `error` |

`retry_in` is in nanoseconds. `namespace` and `pod` have the name of the pod in all components except the wire proxy. Some messages of the wire proxy have the UID of the pod in the field `pod`.

These messages show a state that needs an action:

| Component | Message | Meaning |
| :--- | :--- | :--- |
| Controller | `a policy is not valid, so nodes do not register its pods` | `error` has the policy and the cause. |
| Controller | `the node has too many keys, so verifiers reject the messages of its oldest valid keys` | The wire proxy of the node started again many times. |
| Agent, enforcer | `no connection to the controller` | The client tries again after the time in `retry_in`. |
| Controller, agent, enforcer | `no SVID from the SPIFFE Workload API` | `error` has the cause. A component that has a valid SVID continues to use it. |
| Agent | `the wire proxy did not confirm the pod` | If `registered` is `false`, the pod has no network. |
| Agent | `the <operation> operation failed` | The same operation as in the metric `rhodamine_agent_errors_total` |
| Agent | `the declassifier is not attested` | `reason` has the cause, for example an image that is not in the binding. |
| Agent | `the kernel does not support tcx, so packets between nodes have no label` | A labeled pod cannot send UDP to a governed pod on a different node. |
| Enforcer | `denied a request` | `reason` has the cause, and `sinks` the guards of the route. |
| Enforcer | `a request violates a guard in audit mode` | The request continued. |
| Enforcer | `the last valid policies stay active` | A Cedar or Rego policy has an error. |
| Wire proxy | `listeners not open` | The pod has no network. |
| Wire proxy | `declassifier not available` | The guard stopped the request. |
| Wire proxy | `the certificate of the server is not trusted` | `reason` has the cause. |
| Wire proxy | `Kafka records rejected`, `NATS message rejected` | The consumer did not get these messages. |
| Wire proxy | `NATS request refused` | `error` has the cause. The proxy closed the connection. |

With the levels `info`, `warn`, and `error`, the logs do not have the header fields, the paths, or the bodies of requests. They have names of pods, addresses, and DNS names of policies.

## Events and receipts

An [event](../reference/events.md#events) describes one decision about a pod, and a [receipt](../reference/events.md#receipts) one declassification. The agent keeps the last 4,096 events of the node in memory. To keep all events, and to keep any receipt, send them to an OpenTelemetry collector. Add its address to the values of the chart:

```yaml
agent:
  env:
    - name: OTEL_EXPORTER_OTLP_ENDPOINT
      value: http://collector.monitoring.svc:4317
```

The agent sends OpenTelemetry log records with OTLP over gRPC. It has no OTLP over HTTP. With `http://`, the connection has no encryption. With `https://`, the agent compares the certificate of the collector with the public CAs. The [standard variables](https://opentelemetry.io/docs/specs/otel/protocol/exporter/) for the certificates, the headers, and the time limits also apply. `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` replaces the address for log records only.

The agent uses the network of the node. A NetworkPolicy of the collector must thus permit the addresses of the nodes.

The agent sends the records in batches, one time in each second at least. If the collector does not answer, a queue keeps 2,048 records, and new records then replace the oldest ones. No metric counts them, but the agent writes the message `exporter export timeout` to its log. Compare the number of records in your storage with these metrics:

| Event name of the record | Metric |
| :--- | :--- |
| `rhodamine.flow` | `rhodamine_events_total` |
| `rhodamine.declassification.receipt` | `rhodamine_declassification_receipts_total` |

To examine the events without a collector, use `rhodaminectl`:

```sh
rhodaminectl flows --namespace claims-prod --follow
```

This command needs the permission to run a command in the pods of the agent. This is [equal to root on the nodes](security.md#local-access-to-the-agent).

## Related documents

* [Metrics](../reference/metrics.md)
* [Conditions, events, and receipts](../reference/events.md)
* [Troubleshooting](troubleshooting.md)
* [Security](security.md)
