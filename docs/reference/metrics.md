# Metrics

Each component of Rhodamine serves its metrics at `/metrics` in the Prometheus text format, with plain HTTP and without authentication. [Security](../operations/security.md#network-policies) describes how to limit access to these ports. [Observability](../operations/observability.md) has a scrape configuration and alerts.

| Component | Flag | Default address | Prefix |
| :--- | :--- | :--- | :--- |
| Controller | `--metrics-address` | `:9466` | `rhodamine_controller_` |
| Agent | `--metrics-listen-address` | `:9464` | `rhodamine_agent_`, and `rhodamine_` for events |
| Wire proxy | `--metrics-listen-address` | `:9465` | `rhodamine_wire_` |
| Enforcer | `-metrics-listen-address` | `:9467` | `rhodamine_enforcer_` |

The controller, the agent, and the enforcer serve `/healthz` and `/readyz` at the same address. The wire proxy serves them at `--health-listen-address`, by default `127.0.0.1:9468`.

The names of pods, policies, and hosts are not in the metrics of the controller, the agent, and the wire proxy. The metrics of the enforcer have the names of guards.

The controller, the agent, and the enforcer also have the metrics of the Go runtime (`go_*`) and of the process (`process_*`). The wire proxy does not have them.

## Controller

Each replica has these metrics. All replicas compute the same configuration, so use `max` for the gauges about policies, Services, and pods. Use `sum` for the streams and the counters.

| Metric | Type | Labels | Meaning |
| :--- | :--- | :--- | :--- |
| `rhodamine_controller_streams` | Gauge | `role` | Open configuration streams of this replica. |
| `rhodamine_controller_authentication_failures_total` | Counter | `code` | Streams that the controller rejected during the authentication. |
| `rhodamine_controller_sent_resources_total` | Counter | | Changed and removed resources in all messages to clients. |
| `rhodamine_controller_policy_sets` | Gauge | | Compiled policy sets. There is one for each policy, for each namespace, and for each different combination of policies that pods have. |
| `rhodamine_controller_rejected_policies` | Gauge | | Policies with the condition `Accepted` = False. |
| `rhodamine_controller_rejected_services` | Gauge | | Services with a governed pod that are above a [limit](../limits.md#policies-and-services-of-one-namespace). Nodes get only their cluster addresses. |
| `rhodamine_controller_unconfined_pods` | Gauge | | Governed pods that [can avoid the guards](../concepts/policies.md#pods-with-privileges), because of a privilege, a runtime class, or a node without enforcement. |
| `rhodamine_controller_compile_seconds` | Histogram | | Time to compile one combination of policies. |
| `rhodamine_controller_build_seconds` | Histogram | | Time to compute the configuration of the cluster. |

The label `role` is `node` or `gateway`. The label `code` is the name of a gRPC code:

| `code` | Cause |
| :--- | :--- |
| `Unauthenticated` | The token or the certificate is absent or not valid. |
| `PermissionDenied` | The identity is not that of an agent or an enforcer. |
| `Unavailable` | The API server did not answer. |
| `ResourceExhausted` | The controller did not complete the authentication of a different stream from the same address. |

A stream ends after 1 hour at most, and the client then connects again. A small change of `rhodamine_controller_streams` is thus normal.

The controller uses the controller-runtime library, which adds its own metrics. `leader_election_master_status{name="controller"}` is 1 in the replica that is the leader. `controller_runtime_reconcile_errors_total` counts the errors of each internal controller.

## Agent

| Metric | Type | Labels | Meaning |
| :--- | :--- | :--- | :--- |
| `rhodamine_agent_controller_connected` | Gauge | | 1 if the agent has the full configuration from an open stream to the controller. |
| `rhodamine_agent_wire_connected` | Gauge | | 1 if the wire proxy has a stream to the agent. |
| `rhodamine_agent_pods` | Gauge | `state` | Pods of the node. |
| `rhodamine_agent_label_slots` | Gauge | | Number of pods that can have a label on this node: 4,095. |
| `rhodamine_agent_errors_total` | Counter | `operation` | Operations that failed. The agent does them again. |
| `rhodamine_agent_wire_confirmation_timeouts_total` | Counter | | Changes of a pod that the wire proxy did not confirm in 3 seconds. |
| `rhodamine_events_total` | Counter | `kind`, `blocked` | [Events](events.md#events) from the kernel and from the wire proxy. |
| `rhodamine_events_lost_total` | Counter | | Events that the kernel could not give to the agent, because the buffer was full. |
| `rhodamine_program_runs_skipped_total` | Counter | `program` | Calls for which the kernel did not run a program, because it [preempted a different thread](../limits.md#preemption-in-the-kernel) in the same program. |
| `rhodamine_observer_events_lost_total` | Counter | | Events that a client of `rhodaminectl flows --follow` was too slow to read. |
| `rhodamine_declassification_receipts_total` | Counter | | [Receipts](events.md#receipts) from the wire proxy. |

The label `state` has these values:

| `state` | Meaning |
| :--- | :--- |
| `governed` | At least one policy selects the pod, and its guards are active. |
| `ungoverned` | No policy selects the pod. |
| `waiting` | The pod is not registered. It has no network if `--unregistered-pods` is `Block`. |
| `removed` | The pod ended, and the agent did not remove its data yet. The agent waits for 1 minute, and until the wire proxy does not use the pod. |

The label `operation` has these values:

| `operation` | Failed operation |
| :--- | :--- |
| `register` | Write the policies or the label of a pod, or set the steering of its connections |
| `unregister` | Remove the data of a pod that ended |
| `policy` | Remove a combination of policies that no pod uses |
| `peer` | Write the address of a governed pod or of a Service |
| `geneve` | Attach the programs to the Geneve device, or write a key |
| `dictionary` | Move the compartments in the labels after a change of the dictionary |
| `scan` | Read the pods from the cgroups of the node |
| `addresses` | Read the local addresses of the node |
| `steer` | Set the steering of a pod after a restart |
| `save` | Write the configuration to the disk of the node |

The kernel reports equal events one time in each second at most, except changes of a label and `FailOpenWithAlert`. `rhodamine_events_total` thus does not count packets.

The label `kind` has the name of the event kind, for example `KIND_VIOLATION`. The label `blocked` is `true` or `false`. All combinations exist from the start with the value 0, and thus also combinations that never occur.

## Wire proxy

| Metric | Type | Labels | Meaning |
| :--- | :--- | :--- | :--- |
| `rhodamine_wire_agent_connected` | Gauge | | 1 while the stream to the agent is open. |
| `rhodamine_wire_outbound_connections_total` | Counter | | Connections from governed applications. |
| `rhodamine_wire_inbound_connections_total` | Counter | | Connections to governed applications. |
| `rhodamine_wire_http_requests_total` | Counter | | HTTP requests in both directions. |
| `rhodamine_wire_violations_blocked_total` | Counter | | Flows that a guard stopped in the proxy. |
| `rhodamine_wire_violations_audited_total` | Counter | | Flows in the proxy that violate a guard in audit mode. |
| `rhodamine_wire_declassifications_total` | Counter | | Outputs of the declassifiers on this node. |
| `rhodamine_wire_envelopes_rejected_total` | Counter | `reason` | Envelopes that the proxy rejected, and connections without a necessary tunnel or with HTTP that the proxy cannot control. |
| `rhodamine_wire_clock_difference_seconds` | Histogram | | Difference between the time of an envelope and the clock of the receiver. |
| `rhodamine_wire_memory_refused_total` | Counter | | Connections and messages above the memory limit of a pod. |
| `rhodamine_wire_reports_dropped_total` | Counter | | Events and receipts that found a full queue to the agent, or 1024 reports of the same pod in it. |

Violations that the kernel stops are not in `rhodamine_wire_violations_blocked_total`. Use `rhodamine_events_total{kind="KIND_VIOLATION"}` for all violations.

If a receipt does not fit in the queue, the proxy counts it in `rhodamine_wire_reports_dropped_total`, and the output is not declassified.

[Troubleshooting](../operations/troubleshooting.md#reasons-of-a-rejected-envelope) has the cause and the correction for each `reason`: `malformed`, `unknown_key`, `key_expired`, `binding`, `signature`, `clock`, `dictionary_epoch`, `replay`, `replay_cache_full`, `no_tunnel`, `opaque_http`, and `wrong_workload`.

The clock difference is always positive, so it does not show which clock is late. It includes the time in the network. Envelopes of stored messages, and envelopes that are not authentic, are not included. The upper limits of the buckets are 0.01, 0.05, 0.1, 0.5, 1, 2, 5, 10, and 60 seconds.

## Enforcer

| Metric | Type | Labels | Meaning |
| :--- | :--- | :--- | :--- |
| `rhodamine_enforcer_controller_connected` | Gauge | | 1 if the enforcer has a stream to the controller. |
| `rhodamine_enforcer_policies_valid` | Gauge | | 1 if the last read of the policy directory had no error. |
| `rhodamine_enforcer_check_duration_seconds` | Histogram | `status` | Time of a decision. |
| `rhodamine_enforcer_guard_violations_total` | Counter | `guard`, `mode` | Requests that violate a guard. |
| `rhodamine_enforcer_envelope_rejections_total` | Counter | `reason` | Requests that the enforcer denied because of their envelope. |
| `rhodamine_enforcer_envelope_clock_difference_seconds` | Histogram | | The same as `rhodamine_wire_clock_difference_seconds`, for the clock of the enforcer. |

The label `status` is the HTTP status of the decision, and `200` is a permission. The label `guard` has the form `<namespace>/<policy>/<guard>`. The label `mode` is `enforce` or `audit`. In the mode `audit`, the enforcer does not deny the request.

The label `reason` has the same values as in the wire proxy, but without `no_tunnel`, `opaque_http`, and `wrong_workload`. The value `missing` is for a request without an envelope on a route that needs one. The value `destination` is for an envelope whose address is not in a guard of the route.
