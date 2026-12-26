# Troubleshooting

Each section of this document starts from one symptom. It has the command that finds the cause, the possible causes, and the correction.

| Symptom | Section |
| :--- | :--- |
| A pod does not become ready, or a component of Rhodamine does not start | [A pod does not start](#a-pod-does-not-start) |
| All connections of a new pod fail | [A pod has no network](#a-pod-has-no-network) |
| Some connections stop, or do not open | [A connection has a timeout or ends](#a-connection-has-a-timeout-or-ends) |
| `Operation not permitted` | [An application gets `EPERM`](#an-application-gets-eperm) |
| HTTP 403 | [Status 403](#status-403) |
| HTTP 428 | [Status 428](#status-428) |
| HTTP 502, 503, 413, or 400 | [Status 502](#status-502) and [Other statuses](#other-statuses) |
| A DNS query fails | [A DNS answer is `REFUSED`](#a-dns-answer-is-refused) |
| `Accepted` is `False` | [A policy is not accepted](#a-policy-is-not-accepted) |
| `Connected` is `False` | [A node is not connected](#a-node-is-not-connected) |
| `FunctionsAvailable` is `False`, or `rhodamine_program_runs_skipped_total` increases | [The kernel skips a program](#the-kernel-skips-a-program) |
| The kubelet starts a container again and again | [A probe fails](#a-probe-fails) |
| A guard stops a pod that must have a low label | [A label is higher than expected](#a-label-is-higher-than-expected) |
| Kafka or NATS messages are absent | [A consumer does not get messages](#a-consumer-does-not-get-messages) |

The examples use the pod `claims-triage-agent-0` in the namespace `claims-prod`, and the node `node-a`.

## Start here

Examine the components, the nodes, and the policies. The exit status is 1 if one of them is not ready:

```sh
rhodaminectl status
```

Then examine the events and the label of the pod:

```sh
rhodaminectl flows --namespace claims-prod --pod claims-triage-agent-0
rhodaminectl flows --labels --namespace claims-prod
```

The first command shows the recent events. Add `--follow`, and do the operation that fails again. The second command shows only governed pods that the agent registered.

[Kinds](../reference/events.md#kinds) has the meaning of each event. If `RULES` of a `VIOLATION` is empty, no guard is the cause: the packet cannot carry the label, or the type of socket is not permitted.

Most events from the kernel have no text in `REASON`. There are three exceptions. The first is a refused connection between the Unix sockets of two pods. The second is a refused key of the kernel. The third is a pod that can write to a [volume with a guard](../guides/secrets-and-volumes.md#limit-the-data-in-a-volume), although its label is over the bounds. An external host name appears without the labels before its registered domain, for example `*.example.com`.

Some causes are only in the logs of the node. Find the node of the pod, and then the pod of Rhodamine on that node:

```sh
kubectl get pod claims-triage-agent-0 --namespace claims-prod --output wide
kubectl get pods --namespace rhodamine-system --selector app.kubernetes.io/component=node --output wide
```

Read the logs of its two containers:

```sh
kubectl logs --namespace rhodamine-system node-7xk2p --container agent
kubectl logs --namespace rhodamine-system node-7xk2p --container wire
kubectl logs --namespace rhodamine-system deployment/controller
```

The logs are JSON lines. This document gives the text of the message and the names of its other fields.

## A pod does not start

Rhodamine does not stop the creation of a pod or the start of a container. It stops the network of a pod until the registration, so a container that needs the network can wait or fail.

```sh
kubectl describe pod claims-triage-agent-0 --namespace claims-prod
```

| Sign | Cause | Correction |
| :--- | :--- | :--- |
| An init container does not end, or its log has a network timeout. | The pod has no network. | See [A pod has no network](#a-pod-has-no-network). |
| The events of the pod show an unsuccessful probe. | The kubelet cannot get an answer. | See [A probe fails](#a-probe-fails). |
| The log of the application has `Operation not permitted`. | The kernel refused an operation. | See [An application gets `EPERM`](#an-application-gets-eperm). |
| The API server rejects the pod because of Pod Security. | The namespace has the level `baseline`, which Rhodamine recommends, and the pod has a privilege that the level does not permit. | Remove the privilege. See [Pods with privileges](../concepts/policies.md#pods-with-privileges). |

### The pod `node` of Rhodamine does not start

The effect depends on the programs in the kernel. If an earlier agent loaded them, new pods on the node have no network, and the pods that run keep their network, labels, and guards. If no agent loaded them, for example in a first installation, all pods have a network, and the node has no enforcement.

```sh
kubectl describe pod --namespace rhodamine-system node-7xk2p
```

If the status is `Init:0/1` and the events contain `configmap "ca" not found`, the controller did not operate yet. Examine the pods of the Deployment `controller`, and correct their error. The pod `node` then starts without an operation from you.

For all other conditions, read the log of the agent before its last stop:

```sh
kubectl logs --namespace rhodamine-system node-7xk2p --container agent --previous
rhodaminectl check
```

The last message of the agent is `the agent stopped`. The field `error` has the cause:

| Error | Cause | Correction |
| :--- | :--- | :--- |
| `no kubepods cgroup below <path>` | The path is not the cgroup v2 hierarchy of the node. | Use cgroup v2 on the node. Set `--cgroup-root` to the mount point. |
| `loading the datapath: map <name>: the layout changed from ... to ..., and no conversion exists` | A newer version made the map. | Install the newer version again. See [Roll back](upgrade.md#roll-back). |
| `probing the kernel: ...`, or `loading the datapath: ...` with a different error | The kernel does not have a necessary function, or the container does not have its privileges. | Examine `PROBLEMS` in the output of `rhodaminectl check`. See [Capabilities of a node](../concepts/architecture.md#capabilities-of-a-node). |
| `the agent pod <uid> has no cgroup below <path>` | The variable `POD_UID` is wrong, or the container does not see the cgroups of the node. | Use the manifest of the chart without a change to this variable and to the volumes. |
| `serving metrics: ...` | A different process of the node uses the port 9464. | Set `--metrics-listen-address`. |

If the containers run but are not ready, they wait for the controller. The path `/readyz` of the agent then answers `no configuration from the controller`, and the path `/readyz` of the wire proxy, at `127.0.0.1:9468` of the node, answers `the configuration or the keys are not complete`. See [A node is not connected](#a-node-is-not-connected).

### A pod in a sandbox does not start

With `agent.sandboxes`, the runtime of a sandbox stops until the agent prepared the network of the pod. If the pod stays in `ContainerCreating`, examine the agent of its node:

| Sign | Cause | Correction |
| :--- | :--- | :--- |
| The events of the pod have `Operation not permitted` from the runtime. | No agent runs on the node. | See [The pod `node` of Rhodamine does not start](#the-pod-node-of-rhodamine-does-not-start). The kubelet starts the pod again when the agent operates. |
| The pod has no event, and `ps` on the node shows its runtime with the state `T`. | The agent ended in this moment, and no new one runs. If the program of gVisor has a name other than `runsc`, each start without an agent has this sign. | The same. The next agent lets the runtime continue. |
| The agent operates again after more than 4 minutes. A pod with gVisor stays in `ContainerCreating`, also after you delete it. | The kubelet ended its request while the runtime was stopped. The shim of gVisor then waits without end. | On the node, end the process `containerd-shim-runsc-v1` whose argument `-id` is the sandbox of the pod. The kubelet then starts or deletes the pod. |
| The log of the agent has `the sandbox operation failed` each second. | The agent cannot make the border, so the runtime waits. | Correct the error in the field `error`. If this needs more than 4 minutes, see the row above. |

## A pod has no network

The kernel drops all packets of a pod until the agent registers it. The connections of the pod have a timeout, its DNS queries fail, and other pods cannot connect to it. A connection to a Unix socket of a different pod fails with `EPERM`. A pod with `hostNetwork: true` does not have this symptom.

```sh
rhodaminectl flows --node node-a
kubectl logs --namespace rhodamine-system node-7xk2p --container agent | grep claims-triage-agent-0
```

An event `UNREGISTERED` some seconds after the start of the pod confirms the symptom. Use `--node`, because an event has no pod name if the agent does not know the pod yet.

If the log has the message `the pod is registered`, the pod has a network. Continue with [A connection has a timeout or ends](#a-connection-has-a-timeout-or-ends). Otherwise, find the message in this table:

| Message | Cause | Correction |
| :--- | :--- | :--- |
| `the wire proxy did not confirm the pod`, with `attached` = `false`. The event has the reason `the pod has no network because the wire proxy did not confirm it`. | The wire proxy does not operate. A new governed pod needs it. | Examine the log of the container `wire`. |
| The same message, with `attached` = `true` | The proxy cannot open its listeners in the pod. Its log has `listeners not open` with the error. | If the error is an address in use, the application uses the port 15480 or 15481. Change the port of the application. |
| `the register operation failed`, with the error `policy set <name> is not in the configuration` | The controller did not send the policies of the pod. | See [A policy is not accepted](#a-policy-is-not-accepted). |
| `the register operation failed`, with the error `all <number> label slots are in use` | A node has more slots than it can have pods. The slots of removed pods are thus not free: the agent keeps a slot for one minute, and until the wire proxy reports that it does not use the pod. `rhodamine_agent_pods{state="removed"}` has the number of these pods. | Examine the container `wire` and the metric `rhodamine_agent_wire_connected`. If the proxy runs, start it again. |
| `the scan operation failed` | The agent cannot read the pods of the container runtime. | Set `--runtime-socket` to the CRI socket of the node. |
| No message about the pod, but `no connection to the controller` or `no SVID from the SPIFFE Workload API` since the start of the agent | An agent that never had a configuration registers only the pods of `--bootstrap-namespaces`, and the pods that ran before the programs were in the kernel. | See [A node is not connected](#a-node-is-not-connected). |
| No message about the pod, but the controller writes `a policy is not valid, so nodes do not register its pods` | A policy that selects the pod does not compile. | See [A policy is not accepted](#a-policy-is-not-accepted). |
| No message about the pod, but the controller writes `nodes do not register a new pod of the namespace` | The policies of the namespace are above a limit, and the controller has no policy set for the pod. | See the reason `TooLarge` in [A policy is not accepted](#a-policy-is-not-accepted). |

If the agent does not run, see [The pod `node` of Rhodamine does not start](#the-pod-node-of-rhodamine-does-not-start).

> [!WARNING]
> `--unregistered-pods=Allow` also removes the symptom, but each new pod can then send data before its guards exist.

[Start of a pod](../concepts/architecture.md#start-of-a-pod) describes the sequence.

## A connection has a timeout or ends

The kernel compares the label with the guards for each packet, and not only when a connection opens. The packets of an open connection thus stop when the label becomes too high.

```sh
rhodaminectl flows --namespace claims-prod --pod claims-triage-agent-0 --follow
```

Examine the client and the server, because the guards of the server apply to its replies.

| Sign | Cause | Correction |
| :--- | :--- | :--- |
| `VIOLATION` with a guard, on a connection that operated before | The label of the pod increased while the connection was open. | Find the source in the events `LABEL_CHANGE`. Move the work to two pods, or change the bounds of the guard. |
| `VIOLATION` on the server, with the client as the destination | A guard in the policy of the server does not accept the reply. | Change the target or the bounds of this guard. |
| `VIOLATION` with empty `RULES` | A packet that is not TCP cannot carry the label to a governed pod or to a Service. | Use TCP, or enable Geneve. See [Traffic between governed pods](../limits.md#traffic-between-governed-pods). |
| `UNREGISTERED` | The pod is not registered. | See [A pod has no network](#a-pod-has-no-network). |
| `ENVELOPE_REJECTED` with the reason `no_tunnel` | A node did not know the address of a new governed pod. | Connect again. If it continues, make sure that the two nodes are [connected](#a-node-is-not-connected). |
| `ENVELOPE_REJECTED` with the reason `opaque_http` | The client sent HTTP in a form that the proxy did not find at the start of the connection. | See [Reasons of a rejected envelope](#reasons-of-a-rejected-envelope). |
| The same event for each connection to one Service, and the controller writes `governed pods cannot send labels to service/<namespace>/<name>` | The Service is above a limit, so nodes get only its cluster addresses. | Decrease the number of its external addresses and ports. See [Policies and Services of one namespace](../limits.md#policies-and-services-of-one-namespace). |
| No event. The client gets `Connection refused` immediately. | The flow needs the wire proxy, and the proxy does not operate. | Start the proxy. See [Failure mode](../concepts/policies.md#failure-mode). |
| `VIOLATION` with the protocol `fragment` | A pod in a sandbox sent or got a datagram above the MTU. | Use TCP or smaller datagrams. See [Limits with `agent.sandboxes`](../limits.md#limits-with-agentsandboxes). |
| No event. Many connections of one node end at the same time, and the log of the proxy has `draining`. | The wire proxy started again. | Connect again. |
| No event. A connection to a destination with `tls.mode: Originate` ends immediately. | The application does not use HTTP or TLS, and the proxy does not send plain text to this destination. | Use TLS in the application, or limit the source or the guard to the ports with HTTP. |
| No event. The metric `rhodamine_wire_memory_refused_total` increases. | The pod is at its memory limit in the proxy. | Decrease the number of parallel connections, or increase `--pod-memory-mib`. |
| No event and no message in the logs | The cause is not Rhodamine, for example a NetworkPolicy, the CNI, or the server. | Examine the NetworkPolicies of the two namespaces. The proxy connects from the network of the pod, so they apply to it. |

The dictionary can also be a cause. If you moved a compartment, some open connections stop, and the application must connect again. See [Open connections and DNS names](../limits.md#open-connections-and-dns-names).

## An application gets `EPERM`

The text of this error is `Operation not permitted`. The kernel refuses an operation at once if it knows the result.

```sh
rhodaminectl flows --namespace claims-prod --pod claims-triage-agent-0
```

| Operation and event | Cause | Correction |
| :--- | :--- | :--- |
| `connect` or `sendto`, `VIOLATION` with a guard | The guard does not accept the label. | Compare `LABEL` with the bounds of the guard. See [Correct a violation](#correct-a-violation). |
| The same event, but the label is in the bounds | The guard has a `credential`, and it accepts only HTTP requests. The application uses TLS or UDP. | Use `http://` and the TLS port in the application. See [APIs of language models](../guides/model-apis.md#step-3-change-the-application). |
| `sendto`, `VIOLATION` with empty `RULES` and with a destination | UDP or a different protocol cannot carry the label to a governed pod or to a Service. | Use TCP, or enable Geneve. |
| `socket`, `VIOLATION` with empty `RULES` and without a destination | The kernel cannot check the data of this socket type, for example `AF_PACKET` or SMC. Governed pods cannot use it. | Run tools such as `tcpdump` on the node and not in the pod. Use TCP in place of SMC. |
| `sendmsg`, `VIOLATION` with empty `RULES` and without a destination | The process sends an open file (`SCM_RIGHTS`) to a different governed pod through a Unix socket. | Send the data and not the file. |
| `connect` or `sendto` to a Unix socket, `UNREGISTERED` | One of the two pods is not registered. | See [A pod has no network](#a-pod-has-no-network). |
| `open`, `rename`, `unlink`, `chmod`, or a different change in a volume, `VIOLATION` with a guard and without a destination | The guard has `persistentVolumeClaims`, and it does not accept the label. | Write to the volume before the pod gets the data, or use a different pod. See [Limit the data in a volume](../guides/secrets-and-volumes.md#limit-the-data-in-a-volume). |
| `open` of a file in a Secret or in a different volume, the same event | The pod has a file open for write in a volume with a guard, for example a log file or a database. A shared mapping (`mmap`) of such a file, and a named pipe, have this result until you delete the pod. | Close this file first, or read the data in a different pod. |
| `connect` or `send` to a Unix socket of a different pod, `VIOLATION` with the text `one of the two pods can write to a volume with a guard` in `REASON` | The two pods have a policy. | Use datagrams or TCP, or mount the claim with `readOnly: true`. See [Unix sockets of two pods](../limits.md#unix-sockets-of-two-pods). |
| `connect` or `send` to a Unix socket of a different pod, `VIOLATION` with the text `the kernel can skip the programs that follow a Unix stream` in `REASON` | The kernel of the node has the preemption mode `full` or `lazy`. A new connection has the same result. | Use datagrams or TCP, or put the two processes into one pod. See [Unix sockets of two pods](../limits.md#unix-sockets-of-two-pods). |
| `keyctl` or `add_key`, `VIOLATION` with the text `the pod cannot use a kernel key` in `REASON` | The key belongs to a different pod or to the node. A process that reads `/proc/keys` has the same event. | Use a new session keyring. See [Keys of the kernel](../limits.md#keys-of-the-kernel). |
| All operations, `MAP_FULL` | A map in the kernel is full. | Decrease the number of pods or open connections on the node. See [Kernel and scale](../limits.md#kernel-and-scale). |
| All operations, without an event | The cause is not Rhodamine. Capabilities, seccomp, and AppArmor give the same error. | Examine `securityContext` of the pod. |

If a process opens a file of a volume with a label, and the kernel cannot store the label, the open also fails with `EPERM`. The event is `MAP_FULL`.

### Correct a violation

A guard does not accept a label if the secrecy is too high or the integrity is too low. It also does not accept a compartment that it does not permit. These corrections are possible:

* If the label is wrong, see [A label is higher than expected](#a-label-is-higher-than-expected).
* If the label is correct and the destination must not get the data, change the application.
* If the destination can get such data, increase `maxSecrecyTier`, decrease `minIntegrityTier`, or add the compartment to `allowedCompartments`.
* If the destination can get a changed form of the data, use a [declassifier](../guides/declassification.md).

A label does not go down. After a correction of a source, delete the pod.

## Status 403

Read the body of the response. A response of the wire proxy has the content type `application/problem+json`, and the fields `detail` and `guards`. A gateway sends plain text. If the body has neither form, the application made the response.

```sh
rhodaminectl flows --namespace claims-prod --pod claims-triage-agent-0
```

| `detail` | Cause | Correction |
| :--- | :--- | :--- |
| `a guard does not accept the label of the data`, with an event at the client | A guard in the policy of the client. `guards` has its name. | See [Correct a violation](#correct-a-violation). If the request must go to a declassifier, see [A declassifier is not used](#a-declassifier-is-not-used). |
| The same text, with an event at the server | A guard in the policy of the server does not accept the response. | Change the target or the bounds of this guard. |
| The same text, and `guards` is empty | The pod has a file open for write in a volume with a guard, and the data is over the bounds. The event has the name of the guard. | Close the file first, or get the data in a different pod. See [Limit the data in a volume](../guides/secrets-and-volumes.md#limit-the-data-in-a-volume). |
| `a guard stopped the body of the request` | The label increased while the client sent the body. | Read the sensitive data after the request, or in a different pod. |
| `a guard with a credential does not accept this host, this method, or a key in the query` | The request goes to an address of the guard, but its host is not a host of the guard. The other causes are the method `CONNECT` or `TRACE`, an `Upgrade`, and a parameter such as `api_key`. | Use the exact name in `dnsPatterns` or the name of the Service, and remove the key from the URL. See [Credential of a destination](../concepts/policies.md#credential-of-a-destination). |
| `the label of the request is not valid` | The server side rejected the envelope. The event `ENVELOPE_REJECTED` is at the server. | See [Reasons of a rejected envelope](#reasons-of-a-rejected-envelope). |

If the request uses HTTPS from the application, there is no status 403. The proxy cannot read the request, and it closes the connection or the kernel refuses it.

### A declassifier is not used

A guard with `RedirectToDeclassifier` has the result `Deny` in these conditions:

| Sign | Cause | Correction |
| :--- | :--- | :--- |
| The condition `ResolvedRefs` of the policy is `False`, with the reason `UnresolvedBinding`. | The binding does not exist, or it is not accepted. | See [Dictionary and bindings](#dictionary-and-bindings). |
| The agent on the node of the declassifier writes `the declassifier is not attested`. The field `reason` has the cause, for example `an image with the digests [...] ran in the pod and is not in the binding` or `the ServiceAccount <namespace>/<name> does not match`. | The pod is not the declassifier that the binding describes. | Correct the binding, or correct the Deployment and delete the pod. See [Declassification](../guides/declassification.md#step-3-add-the-binding). |
| The agent writes `the declassifier is not attested` with the reason `the kubelet made <number> containers in the pod, and the agent knows <number>`, and the reason stays. | The kubelet removed a container before the agent had its image. See [the conditions](../guides/declassification.md#step-3-add-the-binding). If the first number is lower than the second one, `agent.kubeletDir` is not the directory of the kubelet. | Delete the pod, or correct `agent.kubeletDir`. |
| The agent writes `the declassifier is not attested` with the reason `the pod has no valid configuration`. | A policy that selects the declassifier does not compile, or the policies of the namespace are above a [limit](../limits.md#policies-and-services-of-one-namespace). | Examine the conditions of the policies in the namespace of the declassifier. |
| The wire proxy of the client writes `declassifier not available`. | The proxy cannot connect to the declassifier, or gets no answer in 30 seconds. | Make sure that the Service has ready endpoints, and that a policy selects its pods. |
| `guards` also has a guard with `Deny`. | `Deny` has priority. | Change that guard. |
| None of these | The body is larger than 4 MiB, the request uses WebSocket or `CONNECT`, or the declassifier refused the request. It is also possible that the guard does not accept the label of its output. | Examine the log of the declassifier and the transform of the binding. |

### Reasons of a rejected envelope

An envelope has the label of a request or a message, with a signature of the node that sent it. Between two wire proxies, it has an authentication code in place of the signature. The metric `rhodamine_wire_envelopes_rejected_total` counts each reason.

| Reason | Cause | Correction |
| :--- | :--- | :--- |
| `clock` | The clocks of the two nodes differ by more than 5 seconds. | Synchronize the clocks. Monitor `rhodamine_wire_clock_difference_seconds`. |
| `unknown_key` | The receiver does not have the public key of the sender, for example during the start of a node. | If it continues, make sure that the two nodes are [connected](#a-node-is-not-connected). |
| `key_expired` | The key of the sender ended, because the controller did not operate for a long time. | Start the controller. For stored messages, see [A consumer does not get messages](#a-consumer-does-not-get-messages). |
| `destination` | Only at a gateway. The route names no guard with the Service of the gateway in `target`, or a different server used an envelope that it received. | Add a guard with `kubernetesService` for the gateway to the route, also if only Cedar or Rego policies make the decision. See [Address of the gateway](../guides/gateways.md#address-of-the-gateway). |
| `binding` | A component between the two pods changed the method, the host, or the path of the request. | Configure that component to keep them. |
| `signature` or `malformed` | A component changed the envelope, or an application made one. | Find the component that changes the header `x-rhodamine-flow-bin`. |
| `replay` | The same envelope arrived two times. A component sent the request again, or a person copied it. | Disable the retries of the component. The client can send the request again, because it then gets a new envelope. |
| `replay_cache_full` | The receiver gets more requests than its cache can record. | Use more replicas. See [Replay protection](../guides/gateways.md#replay-protection). |
| `dictionary_epoch` | The two nodes have different epochs of the dictionary. | Wait for the configuration. If it continues, make sure that the two nodes are connected. |
| `no_tunnel` | A connection from a governed pod did not use the tunnel. | See [A connection has a timeout or ends](#a-connection-has-a-timeout-or-ends). |
| `opaque_http` | The request line of the client was not complete in 10 seconds, or the client sent HTTP/2 after the server sent data. The proxy could not remove the reserved headers. | Send the request line at once. A client with HTTP/2 must send its preface before it waits for the server. |
| `wrong_workload` | The address of the endpoint of a `DeclassifierBinding` led to a pod with a different ServiceAccount. The proxy did not send the request to it. | Examine the Service and its EndpointSlices. A different Service can have the same address in `externalIPs`. |

### Status 403 from a gateway

The enforcer and the Envoy filter write `denied a request` with the reason. The message of the filter is in the log of Envoy. This command reads the log of one replica of the enforcer:

```sh
kubectl logs --namespace rhodamine-system deployment/enforcer | grep 'denied a request'
```

| Text | Cause | Correction |
| :--- | :--- | :--- |
| `the request has no envelope` | The client is not a governed pod, or it connects to an external address of the gateway. It is also possible that its application starts TLS and the policy does not have the TLS mode `Intercept`. A policy that selects the pods of the gateway has the same result. | Use the Service of the gateway, and select the client with a policy, but not the gateway. For other clients, change the [mode of the route](../guides/gateways.md#modes-of-a-route). |
| `envelope rejected: <reason>` | The envelope is not valid. | See [Reasons of a rejected envelope](#reasons-of-a-rejected-envelope). |
| `the label violates sink guard <name>` | The guard does not accept the label. | See [Correct a violation](#correct-a-violation). |
| `sink guard "<name>" does not exist` | The route has a wrong name, or the policy was deleted. | Correct the name in the route. |
| `denied by the Cedar policies [...]` or `data.rhodamine.allow is not true` | A policy of the enforcer denies the request. | Examine the policy directory of the enforcer. |
| No text | The enforcer did not answer, and Envoy denied the request. | Start the enforcer. See [Behavior during a failure](../guides/gateways.md#behavior-during-a-failure). |

## Status 428

The request needs an approval, or a declassifier that the sender must call.

```sh
kubectl get declassifierbindings --namespace claims-prod
```

| Body | Cause | Correction |
| :--- | :--- | :--- |
| `application/problem+json` with the detail `a guard does not accept the label of the data` | The binding of the guard has no `endpoint`, so the wire proxy does not call a declassifier. | Send the data to the approval process, or add `endpoint` to the binding. See [Approval by a person](../guides/declassification.md#approval-by-a-person). |
| `sink guard <name> needs declassification` | A gateway denied the request. A gateway does not call a declassifier, also if the binding has an endpoint. | Send the request to the address in the header `x-rhodamine-declassifier-uri`. |

If the response of a gateway does not have the header `x-rhodamine-declassifier-uri`, a policy selects the pods of the gateway. Their proxy then removes the header. See [Gateways](../limits.md#gateways) in the limits.

## Status 502

```sh
kubectl logs --namespace rhodamine-system node-7xk2p --container wire | grep 'not trusted'
```

| `detail` | Cause | Correction |
| :--- | :--- | :--- |
| `the upstream is not available`, and the log has `the certificate of the server is not trusted` | The proxy does not accept the certificate of the server. The field `reason` is `unknown_issuer`, `expired`, `different_name`, or `other`. | For `unknown_issuer`, see [Add a private CA](../guides/tls-interception.md#add-a-private-ca). For the other reasons, correct the certificate or the host name. |
| `the upstream is not available`, without this message | The server does not run, refuses the connection, or closes it before the response. With `tls.mode: Originate`, the server can also have no TLS on this port. In the first seconds of a client, see also [Traffic between governed pods](../limits.md#traffic-between-governed-pods). | Examine the server and the NetworkPolicies. |
| `the label of the response is not valid`, with an event `ENVELOPE_REJECTED` at the client | The envelope of the response is not valid. | See [Reasons of a rejected envelope](#reasons-of-a-rejected-envelope). |
| The same text, without an event | A CloudEvent or a JSON response of an MCP server is not valid, or it is larger than 4 MiB and has no envelope. | Examine the response of the server. |
| `the response of the application is not valid` | The proxy of the server cannot read a JSON response or a CloudEvent that must get a label. One cause is an application that ended it too early. | Examine the log of the application. |

The proxy writes the other causes only with the log level `debug`. Set `--log-level wire=debug`, and find the message `upstream failed` with the field `kind`. This setting starts the proxy again and ends its connections.

If the body is not `application/problem+json`, the status comes from the server or from a load balancer.

## Other statuses

These statuses have the content type `application/problem+json` if the wire proxy made them:

| Status and `detail` | Cause | Correction |
| :--- | :--- | :--- |
| 400, `the target or the host of the request is not valid` | The request has more than one `Host` header, or one that is not valid. The other causes are user information in the host, such as `name@host`, and a scheme that is not `http` or `https`. | Correct the client. |
| 400, `the request has no host for the TLS connection` | The destination has `tls.mode: Originate`, and the request has no `Host` header with a valid name. | Send the DNS name of the server in the `Host` header. |
| 400, `the body of the request is not complete` | The client ended the connection before the end of the body. | Examine the client. |
| 400, `the body of the request is not valid` | The body is not a valid CloudEvent or JSON-RPC message, or the proxy cannot give the event a label. | Correct the client. See [CloudEvents over HTTP](../guides/events-and-storage.md#cloudevents-over-http). |
| 413, `the event is too large for its label` or `the message is too large for its label` | The body is larger than 4 MiB, and the proxy cannot add or find its label. | Send smaller messages. See [HTTP](../limits.md#http) in the limits. |
| 503, `the credential of a guard is not available` | The Secret of the guard does not exist, or its annotation does not permit the host. If the condition `ResolvedRefs` is true, the node does not have the value yet. | Examine the condition [`ResolvedRefs`](#a-credential-is-not-available). |
| 503, `the credential needs TLS or a governed server` | The guard has a Service and no TLS mode, and the endpoint is not a governed pod. | Set `tls.mode: Originate`. For a server without TLS, write a policy that selects its pods. |
| 503, `two guards have different credentials` | Two guards of the pod have this host, and their headers or values are different. | Use one credential for each host. |
| 503, `the guards changed during the request` | A new policy arrived while the proxy received the body. | Send the request again. |
| 503, `the pod is at its memory limit` | The connections of the pod use all of `--pod-memory-mib`. | Decrease the number of parallel requests, or increase the limit. |
| 503, `the proxy cannot check the request` | The proxy has an internal failure. Its log has `request not checked` with the error. | Correct the error. If it continues, start the proxy again. |

A gateway answers 503 with `the enforcer has no configuration` or `the filter has no configuration` until its first connection to the controller.

## A DNS answer is `REFUSED`

A DNS query can carry data, so the guards also apply to the name in a query. See [DNS queries](../concepts/policies.md#dns-queries).

```sh
rhodaminectl flows --namespace claims-prod --pod claims-triage-agent-0
```

| Sign | Cause | Correction |
| :--- | :--- | :--- |
| `VIOLATION`, and the destination is a DNS name | The label does not satisfy a guard for the name, for the address of the resolver, or for all external addresses (`0.0.0.0/0` without `ports`). | See [Correct a violation](#correct-a-violation). To permit the queries but not the connections to other ports, add `ports` to the guard. An attacker can then send data in the names. |
| No event, and the wire proxy writes `DNS query not checked` | The proxy has an internal failure. The field `error` has the cause. | Correct the error. If it continues, start the proxy again. |
| No event, and the query is a zone transfer or has a class other than `IN` | The proxy does not support it. | Do not use such queries in a governed pod. |
| No event, and the name has a character that is not printable, or a dot in a label | The proxy cannot compare such a name with the policies. | Use a different name. |
| No event, and none of these conditions | The resolver of the cluster refused the query. | Send the same query from a pod without a policy, and examine the resolver. |

The answer `SERVFAIL` has a different cause: the resolver did not answer, or the answer is above a [limit](../limits.md#dns).

## A policy is not accepted

```sh
kubectl get flowlatticepolicies --namespace claims-prod
kubectl describe flowlatticepolicy claims-triage --namespace claims-prod
rhodaminectl policy lint --namespace claims-prod
```

The metric `rhodamine_controller_rejected_policies` is the number of these policies in all namespaces. The reason and the message of the condition `Accepted` have the fault. [Status conditions](../concepts/policies.md#status-conditions) has the effect of each reason on the pods.

| Reason | Correction |
| :--- | :--- |
| `InvalidSelector` | Correct `workloadSelector`. Until then, the policy selects all pods of the namespace. |
| `UnknownCompartment` | Correct the name of the compartment, or add it to the dictionary. The names are case-sensitive. |
| `Invalid`, and the message starts with `a different policy of the namespace is not valid` | Correct the policy that the message names. |
| `TooLarge`, and the message has the name of a Service | This Service uses the most entries. Set `ports` in the source or the guard that refers to it, or ask the owner of the Service to remove addresses. |
| `TooLarge`, with a different message | Remove address blocks and ports from the policies, or move some of the pods and their policies to a different namespace. See [Policies and Services of one namespace](../limits.md#policies-and-services-of-one-namespace). |
| `Invalid`, with a different message | Correct the field that the message names. The API server normally rejects such a policy, so also make sure that the CRDs and the controller are from the same release. |

If `rhodaminectl status` shows `no Accepted condition`, the controller did not process the policy. Examine its log.

A guard can also have no effect in a policy that is accepted. In that case, examine the condition `ResolvedRefs` and the findings of `rhodaminectl policy lint`.

### A credential is not available

The condition `ResolvedRefs` has the cause, but not the value:

```sh
kubectl describe flowlatticepolicy anthropic --namespace claims-prod
```

| Reason | Cause | Correction |
| :--- | :--- | :--- |
| `UnresolvedCredential` | The Secret or its key does not exist, or the value has a character that is not valid in a header. | Correct the Secret. A file with a new line at its end is a frequent cause. |
| `UnresolvedCredential`, and the message has the annotation | The annotation `rhodamine.isochore.github.io/credential-for` does not have each host of the guard. | Add the host in the message to the annotation. |
| `UnresolvedCredential`, and the message has the name of a header | The name does not have a word for a credential. | Use the header in the documentation of the server, for example `authorization` or `x-api-key`. |
| `UnresolvedCredential`, and the message has an endpoint | The guard has a Service and no TLS mode, and an endpoint is not a governed pod. | Set `tls.mode: Originate`. For a server without TLS, write a policy that selects its pods. |
| `CredentialConflict` | Two guards of one pod have different credentials for one host. | Use one credential for each host. |

### Dictionary and bindings

```sh
kubectl describe compartmentdictionary default
kubectl describe declassifierbinding payout-validator --namespace claims-prod
```

| Reason | Cause | Correction |
| :--- | :--- | :--- |
| `ChangeNotPermitted` | The change of the dictionary needs a different `epoch`, or it uses the bit of a removed compartment. The old compartments stay in use. | Set `spec.epoch` to a value in the range that the message gives, or select a different `bitIndex`. If no bit is free, see [Use the bit of a removed compartment again](upgrade.md#use-the-bit-of-a-removed-compartment-again). |
| `NoGrant` | The dictionary has no grant for the namespace of the binding. | Add the [grant](../guides/declassification.md#step-1-add-the-grant). |
| `ServiceAccountConflict` | A different binding in the namespace has the same ServiceAccount. The message has its name. | Use one ServiceAccount for each binding. |

## A node is not connected

The labels and the guards of a node stay active without a connection, but new pods get stricter labels, and changes do not arrive. See [When a component stops](../concepts/architecture.md#when-a-component-stops).

```sh
kubectl get flownodes
kubectl describe flownode node-a
kubectl logs --namespace rhodamine-system node-7xk2p --container agent | grep -E 'no connection to the controller|no SVID'
```

If the reason of the condition `Connected` is `NodeDeleted`, the Kubernetes node does not exist. No correction is necessary: the controller deletes the `FlowNode` when the storage keys of the node end.

If the reason is `StreamClosed`, or if there is no `FlowNode` with the name of the node, find the field `error` in this table:

| Error | Cause | Correction |
| :--- | :--- | :--- |
| No message, because the agent does not run | The agent stopped. | See [The pod `node` of Rhodamine does not start](#the-pod-node-of-rhodamine-does-not-start). |
| It contains `Error while dialing` | The controller does not run, the address in `--controller-address` is wrong, or a NetworkPolicy blocks the port 9443. | Examine the Deployment `controller` and the NetworkPolicies. The agent connects again in 45 seconds or less after the controller is ready. |
| It contains `unexpected ID` with a SPIFFE ID | `spiffe.trustDomain` is not the trust domain of SPIRE, or the entry of the controller has a wrong path. | Correct the value or the entry. See [SPIFFE](../installation.md#spiffe). |
| It contains `tls: bad certificate`, and `spiffe.enabled` is `true` | The controller does not accept the SVID of the node. The SVID ended, or `spiffe.trustDomain` of the controller is not the trust domain of SPIRE. | Examine the agent of SPIRE on the node, and compare the trust domains. |
| No such message, but `no SVID from the SPIFFE Workload API` | SPIRE does not answer (`Error while dialing`), or it has no entry for the pod (`no identity issued`). | Examine the agent of SPIRE on the node, and the entries. The agent tries again after 30 seconds or less. |
| It contains `reading the CA of the controller` or `reading the ServiceAccount token` | A volume of the agent is absent. | Compare the volumes of the DaemonSet with the chart. |
| It contains `the client has no valid credentials` | The API server does not accept the token, or the token is not bound to a pod that exists. | Delete the pod `node` to get a new token. |
| It contains `is not an agent or an enforcer` | The ServiceAccount is not the one in `--agent-service-account` of the controller. | Correct the flag or the ServiceAccount. |
| It contains `the node "<name>" does not exist` | The Kubernetes node was deleted. | If the machine must be in the cluster, add the node again. |
| It contains `the authentication of a different stream from this address is not complete` | A different process with the address of the node opens streams to the controller. | None is necessary if the agent connects some seconds later. If the error continues, find the pod in the host network of the node that connects to the port 9443. |
| It contains `the controller cannot review the token now` | The API server does not answer the controller. | Examine the API server, and the RBAC permission of the controller for `tokenreviews`. |

The metric `rhodamine_agent_controller_connected` is 0 while there is no connection.

## The kernel skips a program

A kernel with the preemption mode `full` or `lazy` can stop a thread in a program. It then does not run this program for other threads on the same CPU. [Preemption in the kernel](../limits.md#preemption-in-the-kernel) describes the effect. The labels stay correct, because the agent finds such a kernel at its start and does not depend on these programs.

```sh
rhodaminectl status
kubectl get flownode node-a --output jsonpath='{.status.conditions[?(@.type=="FunctionsAvailable")]}'
```

| Sign | Cause | Correction |
| :--- | :--- | :--- |
| The reason is `UnixStreamsRefused`. | The BPF LSM is active, and the mode is `full` or `lazy`. The metric can increase for tracing programs such as `sock_send_length`. | None is necessary. If two governed pods must use a connection between their Unix sockets, use a kernel with the mode [`none` or `voluntary`](../limits.md#modes-of-the-preemption). |
| The reason is `HooksSkipped`, and the type of the hooks is `FmodRet`. | The BPF LSM is not active. | [Activate the BPF LSM](../installation.md#process-hooks). |
| The reason is `HooksSkipped`, and the type of the hooks is `LSM`. | The kernel also skips LSM programs, for example Linux 5.15. | Install a later kernel. |
| The reason is `NoHooks` or `NoTaskScope`. | The kernel does not have the functions for it. | See [Capabilities of a node](../concepts/architecture.md#capabilities-of-a-node). |
| The reason is `AllAvailable` or `UnixStreamsRefused`, and the metric increases for `file_open` or a different process hook. | A person changed the mode of the kernel after the start of the agent. | Start the agent again. |

## A probe fails

```sh
kubectl describe pod claims-triage-agent-0 --namespace claims-prod
rhodaminectl flows --namespace claims-prod --pod claims-triage-agent-0
```

| Sign | Cause | Correction |
| :--- | :--- | :--- |
| `UNREGISTERED`, or the pod is not in the output of `rhodaminectl flows --labels` | The kernel also drops the packets to a pod that is not registered. | See [A pod has no network](#a-pod-has-no-network). |
| Only the first probe after the start fails, with `context deadline exceeded` or `connection refused`. | The probe came before the registration of the pod, or before the application listened. | If the liveness probe has a `failureThreshold` of 1, increase it or add a `startupProbe`. |
| `VIOLATION`, and the destination is the address of a node or of a load balancer | A guard does not accept the reply to the client of the probe. | Add the addresses to `excludeCIDRs` of the guard. For the probes of the kubelet, you can also use an `exec` probe. |
| `VIOLATION` with a different destination | The code that answers the probe calls a service, and a guard does not accept this flow. | Do not call other services in the code of a probe. |
| The policy has `ContextLeaseScope`, and the wire proxy does not operate | In this scope, all inbound connections go through the proxy. | Examine the container `wire`. |
| The policy has `ContextLeaseScope`, and the probe gets the status 503 | The pod is at its memory limit in the proxy. | See [Other statuses](#other-statuses). |

A guard does not apply to a TCP reply to a process of the node, thus also not to the probes of the kubelet. It applies to all other clients. Examples are the health check of a load balancer, a pod in the host network, and a client of a node port.

A container that starts again keeps the label of its pod. If the label is the cause, a restart by the kubelet has no effect. Correct the policy, and delete the pod.

## A label is higher than expected

A label is too strict if its secrecy is too high, if its integrity is too low, or if it has too many compartments.

```sh
rhodaminectl flows --labels --namespace claims-prod
rhodaminectl flows --namespace claims-prod --pod claims-triage-agent-0 --history 1000
rhodaminectl policy lint --namespace claims-prod
```

Find the first event `LABEL_CHANGE` with the wrong value. `DESTINATION` is the peer that sent the data, and `RULES` has the source.

| Sign | Cause | Correction |
| :--- | :--- | :--- |
| Integrity 0 after a connection to an external address | The [default external label](../concepts/policies.md#default-external-label) applies. | Add a source with `cidrBlocks` and without `ports`, or set `defaultExternalLabel`. |
| Integrity 0, although a source with `dnsPatterns` or `ports` selects the address | Such a source adds to the default external label and does not replace it. Policy lint reports `StricterDefaultLabel`. | Use `cidrBlocks` without `ports`. |
| `RULES` has a SPIFFE ID | A governed pod with this label sent data. | Examine the label of that pod first. |
| `RULES` has the source of a broker | All data from the broker gets the label of this source, also before the pod reads a message. | Give the source the label of the data without an envelope. See [Events and storage](../guides/events-and-storage.md#label-of-a-stored-message). |
| `RULES` and `DESTINATION` are empty | A process opened a file in a volume with a label. | Mount the volume only in the pods that need it. |
| The label is high from the start, without an event | The pod uses an annotated Secret in an environment variable, or the node cannot see each first open of a volume. | See [Time of the label](../guides/secrets-and-volumes.md#time-of-the-label). |
| The label has the compartments of all Secrets in the namespace | The controller did not send the pod in 5 seconds, or the agent had no connection to the controller for more than 5 seconds. The pod then got the default of its namespace. | Start the controller, and then delete the pod. |
| The label has all 64 compartments | A source or an annotation has the name of a compartment that is not in the dictionary. For an annotation, the controller writes `has a value that is not valid in`. | Correct the name, and delete the pod. |
| An old compartment and a new compartment for the same data | You moved the compartment in the dictionary while the pod had the label. | Delete the pod. |
| The label changed when a different pod sent UDP | The source of the packet was the address of a Service, and the kernel could not find the exact sender. | Use TCP. See [Addresses of a Service](../limits.md#addresses-of-a-service). |

A label does not go down, and a container that starts again has the label of its pod. After each correction, delete the pod:

```sh
kubectl delete pod claims-triage-agent-0 --namespace claims-prod
```

If the label is correct, but one pod does work for more than one customer or task, see [Scope of a subject](../concepts/labels.md#scope-of-a-subject).

## A consumer does not get messages

Rhodamine removes a message with an envelope that is not valid. The message stays in the broker, and the consumer continues with the next one.

```sh
rhodaminectl flows --namespace claims-prod --pod claims-triage-agent-0
kubectl logs --namespace rhodamine-system node-7xk2p --container wire | grep 'rejected'
```

| Sign | Cause | Correction |
| :--- | :--- | :--- |
| `ENVELOPE_REJECTED` with the reason `key_expired` or `unknown_key`, for old messages | The message is older than the storage key of its producer. | Set `--storage-key-retention` of the controller to the [retention](../guides/events-and-storage.md#retention) of the topic. A key that ended does not come back, so write the messages again. |
| `unknown_key`, and the controller writes `the node has too many keys` | The wire proxy of the producer started many times, and the controller removed its oldest keys. | Find the cause of the restarts. |
| `ENVELOPE_REJECTED` with the reason `binding` | A component copied the message to a topic with a different name, or changed its payload. | Let a governed pod read the message and write it again. |
| `Kafka records rejected` with the reason `unreadable` or `too large` | The proxy cannot read the batch, or the batch is above a [limit](../limits.md#kafka-and-nats). The consumer gets no record of the batch. | Decrease the size of the batches. |
| `VIOLATION` at the producer, with the broker as the destination | A guard does not accept the label of the producer. The broker did not get the message. | See [Correct a violation](#correct-a-violation). |
| `VIOLATION` at the consumer, with the broker as the destination | The label of the consumer increased, and it cannot send its requests to the broker. | Use one consumer for each type of data. |
| No event, but `NATS message rejected` with the error `there is no current key ring` | The proxy started, and did not have the public keys of the producers yet. Core NATS does not send a message again. | Use JetStream with an acknowledgment policy. |
| The connection to NATS closes, and the wire proxy writes `NATS request refused` | The client used an operation that gives data without its envelope, for example a snapshot or a message trace. | Use the [permitted operations](../guides/events-and-storage.md#operations-of-jetstream). |
| `Keys` of a NATS KV client finds no key | The client asks for messages without a payload, and the envelope is not valid for them. | Use `Watch` or `WatchAll`. |
| A Kafka client cannot connect | The client needs a version of `Produce` or `Fetch` above 12. | Use a client that supports version 12. |

[Messages without a valid envelope](../guides/events-and-storage.md#messages-without-a-valid-envelope) has the behavior of each protocol.

## Related documents

* [Policies](../concepts/policies.md)
* [Labels](../concepts/labels.md)
* [Architecture](../concepts/architecture.md)
* [Limits](../limits.md)
* [Security](security.md)
* [Observability](observability.md)
