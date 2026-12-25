# Gateways

A gateway compares the label of each request with sink guards before the request arrives at a server. This document describes the two components that do this in Envoy, the sequence of their checks, and the reason for each check. It is for contributors who change these components, and for security reviewers.

[Gateways](../guides/gateways.md) in the guides has the configuration, the metrics, and the behavior during a failure. [Envelope](envelope.md) has the format of an envelope.

## Two stages

A guard can apply to one request at three places, in two stages:

| Stage | Place | Knows | Applies |
| :--- | :--- | :--- | :--- |
| 1 | Kernel of the source | Address, port, and label of the process | Guards without a condition on the request |
| 2 | Wire proxy of the source | The HTTP request also | All guards in the policies of the source |
| 2 | Gateway before the sink | The HTTP request and the envelope | The guards that the route names, and the policies in Cedar and Rego |

The gateway is optional. Use it if the owner of the sink must select the guards, because a wire proxy uses only the policies of its client. It is also the only place for Cedar and Rego.

## Components

Two components have the same checks. They share the [test vectors](envelope.md#test-vectors) for envelopes, and `test/vectors/sink.json` for the conditions of a guard and the names of headers.

| | `enforcer` | `envoy-filter` |
| :--- | :--- | :--- |
| Form | A process with the Envoy API `ext_authz` over gRPC | A WebAssembly module (proxy-wasm) in each worker of Envoy |
| Language | Go | Rust |
| Gets its configuration from | The controller, over the [stream](control-plane.md#stream-to-a-node) | The enforcer, over HTTP |
| Configuration of a route | `context_extensions` of the route | The configuration of the filter, thus one for each listener or filter chain |
| Cedar and Rego | Yes | No |
| Work for each request | One call over the network | None outside Envoy |
| Place of the replay cache | Memory of the process | Shared data of the Envoy process |

[Why are there two components for gateways?](design-decisions.md#why-are-there-two-components-for-gateways) has the reason. The filter cannot open a gRPC stream with the credentials of a component, so it reads its configuration from the enforcer.

Both use four types of resource: the dictionary, the public keys of the nodes, the policy sets, and the bindings of declassifiers. A resource that is not valid has no effect. A request that needs it is thus denied: an unknown key makes the envelope not valid, and an unknown guard denies the request.

## Sequence of the checks

```text
check(request, route):
    if there is no configuration: return 503
    label = subject(request, route.mode)                 # can return 403
    if the request has an envelope that applies:
        if no guard of route contains envelope.destination: return 403
    methods = methods of the request, or UNKNOWN
    tools = tools of the request, or UNKNOWN
    result = 200
    if a guard of route does not exist: return 403
    for each group in [guards without mcpTools and jsonFields, guards with one of them]:
        for each guard of route in the group:
            if the conditions of the guard do not match methods, tools, and body: continue
            if label satisfies the bounds, and the guard has no credential: continue
            if the guard is in audit mode: count it; continue
            if its action is RedirectToDeclassifier, and the binding exists,
                    and the guard has no credential:
                if result is 200: result = 428 with the URI of the declassifier
            else: result = 403
        if result is not 200: stop
    if result is 200, and there are Cedar or Rego policies:
        if methods is UNKNOWN, or has more than 8 items: result = 403
        if one of the policies does not permit one of the methods: result = 403
    remove all headers x-rhodamine-*
    return result
```

These properties are necessary for a correct change:

* The default is to deny. An unknown mode, an unknown guard, an error in a policy, and an absent configuration each deny the request.
* A guard with a credential accepts no label. It promises that only its hosts get a request with the credential, and a gateway cannot examine this. The controller does not send the credential to a gateway.
* The guards that do not need the body decide first. If one of them denies the request, the guards with `mcpTools` or `jsonFields` have no effect. The filter can thus decide before it has the body, and the enforcer gives the same result.
* In each of these two groups, a guard that denies has priority over a guard that permits declassification. The sequence of the guards in the route has no effect on the result.
* One request uses one version of the configuration. The enforcer holds a read lock for the check of the envelope and the guards. The filter keeps a reference to the version that it had at the headers, also when it continues at the body.
* An answer of the component contains no part of the request, because the request can contain the data that the guard stopped.

The filter removes the headers before the checks and keeps the envelope in its memory. The enforcer gives Envoy a list of headers to remove. If a request has two envelope headers, both components join the two values with a comma. The result is not correct base64, so the check denies the request.

### Names of headers

Some servers make a variable from the name of a header, as CGI does. WSGI and Rack do this too. `X_Rhodamine_Lease` and `x-rhodamine-lease` are then the same header for the application. Some servers also replace each other character that is not a letter or a digit. The enforcer, the filter, and the wire proxy thus compare names with one rule: each such character is equal to `-`. The rule applies to these headers:

* the reserved headers `x-rhodamine-*`, which the components remove in each form
* the headers that replace the method, and the content type and the content coding of a body for `mcpTools` and `jsonFields`

A component reads an envelope or a lease only from the name with `-`.

### Versions of a guard

A route refers to a guard by the name `<namespace>/<policy>/<guard>`. The controller sends one policy set for each policy, also if the policy selects no pod. An incorrect policy thus has no effect on the guards of the other policies.

The enforcer applies an update of the stream only when it is [complete](control-plane.md#stream-to-a-node), and the filter gets its bundle from the enforcer. Each component thus has one version of each guard, and the bounds have the epoch of the dictionary that translates the labels. If the stream ends during an update, the last complete configuration stays active.

### Conditions of a guard

`httpMethods` uses the method of the request and each method in the headers `x-http-method-override`, `x-http-method`, and `x-method-override`, in each [form of the name](#names-of-headers). Many frameworks take the method from one of them. Each item of a list with commas counts. If a value has a character that no method in a guard can have, the methods are `UNKNOWN`. Envoy, for example, gives the enforcer the text `POST!` for the bytes `POST\xa0`, and a framework can remove the last byte.

`mcpTools` needs the body, and the algorithm for the names of the tools is the same as in the wire proxy. See [MCP and A2A](wire-proxy-protocols.md#mcp-and-a2a).

| Body | Tools |
| :--- | :--- |
| Complete, and correct JSON-RPC | The names in it |
| Complete, and not correct JSON-RPC | `UNKNOWN` |
| Complete, and the headers permit an encoding other than UTF-8 | `UNKNOWN` |
| Only a part of it arrived | `UNKNOWN` |
| Absent, and the request can have a body | `UNKNOWN` |
| Absent, and the request has none | No tool |

`UNKNOWN` makes each condition on this value match.

`jsonFields` also needs the body. A complete body is compared with the [algorithm of the wire proxy](wire-proxy-protocols.md#fields-of-a-json-body), and the condition does not match a request that has none. It matches in each other row of the table.

The enforcer sees a body only if Envoy has the option `with_request_body`. Envoy removes `transfer-encoding` before the check, and HTTP/2 does not announce a body. The enforcer thus treats an absent body as possible, except for `GET` and `HEAD` without `content-length` and without a header that replaces the method. An MCP client uses such a `GET` to open a stream of events.

The parser in each language gets the headers together with the body, so no caller can forget the encoding. Envoy gives a repeated header to the enforcer as one value with commas. The rule thus refuses a repeated header and a comma in the same way. If the configuration of Envoy excludes `content-type` or `content-encoding`, the enforcer sees the same request as without the header. Correct requests without these headers exist, so the enforcer cannot refuse them. The [guide](../guides/gateways.md#envoy) thus forbids this configuration.

The filter applies the guards without `mcpTools` and `jsonFields` before Envoy sends the headers to the server. It asks for the body only if a guard of the route has one of these conditions. It then keeps the headers in memory until the body is complete. The server can thus receive the headers of a request that such a guard denies, but no byte of its body.

The filter cannot hold these headers. By default, Envoy gives no body to a filter that stops at the headers. The option `allow_on_headers_stop_iteration` changes this, but the filter cannot see if it is set, and without it each request with a body would stop. The guard loses no protection: it permits a request with the same headers and a different body.

## Request without an envelope

A request without an envelope has one of three causes: a client without a policy, a client outside the cluster, or a governed pod that starts TLS itself. The proxy cannot add an envelope in the third case. At the gateway, the three look the same. The mode of the route thus says which of them the route expects:

| Mode | With an envelope | Without an envelope |
| :--- | :--- | :--- |
| `internal` (default) | Verifies it | 403 |
| `optional` | Verifies it. If it is not valid: 403. | The external label |
| `ingress` | Ignores it, and uses the external label | The external label |

`internal` is the default because of the third case. If the gateway gave the external label to each request without an envelope, a pod with secret data could start TLS itself and become public.

The modes `optional` and `ingress` permit exactly this. They are safe only if the policy of each governed pod has a guard for the Service of the gateway. This guard must have these properties:

* `enforcementMode: Enforce` and `failureMode: FailClosed`
* Bounds that are the same as at the gateway, or stricter

The kernel and the wire proxy of the source apply this guard to TLS that they cannot read, in each TLS mode. The gateway then needs no label. [Guard at the source](../guides/gateways.md#guard-at-the-source) has an example.

## Destination of an envelope

A correct signature, a correct method, and a correct path are not sufficient. A server that no policy selects receives the envelopes of its clients, and it can send one of them to the gateway.

Example: `report` has secrecy 200, and the guard of the gateway permits secrecy 64 at most. `agent` has secrecy 0, and it sends `POST /v1/items` with the authority `api.example` to `report`. The proxy of `agent` adds an envelope with secrecy 0. The process in `report` sends the same method, authority, and path to the gateway with this envelope, but with its own secret body. Each check of the signature and the time succeeds.

The envelope thus contains the address and the port to which its client connected. The gateway does not know its own addresses, because a Service and a load balancer change them before the packet arrives. It uses the guards of the route in place of them:

```text
contains(guard, destination):            # destination = 16 bytes address, 2 bytes port
    for each policy set P that has the guard:
        for (port, protocol) in [(destination.port, TCP), (0, 0)]:
            find the longest prefix in P for the address with this port and protocol
            if the rule of this prefix has the guard: return true
    return false
```

This is the same search as in the kernel. The rule of a prefix already contains the guards of all shorter prefixes, so one search for each port is sufficient. See [Policy compiler](control-plane.md#policy-compiler).

The route must thus name at least one guard with the Service of the gateway in its target. The envelope of the example has the address of `report`, which is not in this guard, so the gateway answers with 403.

The check has one limit. If a guard contains a wide block, a server in the block can use the envelopes that it receives. [Address of the gateway](../guides/gateways.md#address-of-the-gateway) has the consequences for a policy author.

## Cedar and Rego

The enforcer changes the verified label to values that a person can write in a policy. A compartment becomes its name in the dictionary, also if it was removed. A bit can have no name, because a label in use keeps the old bit of a moved compartment. It becomes `unknown:<bit>`, for example `unknown:17`, and is thus visible to a policy that permits only known compartments.

| Value | Cedar | Rego |
| :--- | :--- | :--- |
| Workload in the envelope | Principal `Workload::"<id>"` | `input.principal` |
| Method in upper case, with one evaluation for each method of the request | Action `Action::"http:<METHOD>"` | `input.action` |
| `rhodamine.route` of the route | Resource `GatewayRoute::"<name>"` | `input.resource` |
| `secrecy_tier`, `integrity_tier` | Long | Number |
| `compartments` | Set of strings | Array of strings |
| `source_workload_id` | String | String |
| `declassified` | Boolean | Boolean |

The last four rows are members of `context.rhodamine`. The enforcer gives no entities to Cedar, so the operator `in` finds only the entity itself. The Rego query is `data.rhodamine.allow`.

If the directory has policies in both languages, both must permit the request. An error in the evaluation also denies it. In Cedar, a `forbid` policy that fails has no effect on the decision, so the enforcer denies the request if one policy fails. The text of an error can contain values from the request. The answer and the log thus have only the names of the policies, or the location in the Rego file.

The enforcer reads the directory every 5 seconds and compares a digest of its files. It does not use notifications of the file system, because a ConfigMap volume changes through a symbolic link. If a new version does not compile, the last valid version stays active. Each file is a part of one set: one incorrect file stops the change of all files.

[Write a Cedar or Rego policy](../guides/gateways.md#write-a-cedar-or-rego-policy) has examples.

## Replay protection

An envelope is valid for 5 seconds before and after its time. A component must remember the [replay ID](envelope.md#replay-id) of each envelope for as long as the envelope can be valid. This time is 10 seconds at most. An envelope with a time 5 seconds in the future is valid until 5 seconds after that time.

A list with a time for each ID would need a search for old IDs. Both components use two sets in place of it:

```text
insert(id, now):
    if now is a new window of 10,001 ms:
        previous = current; current = empty       # after two windows without a request: both empty

    if id is in previous or in current: return replay
    if size(previous) + size(current) is at the limit: return replay_cache_full
    add id to current
```

An ID stays for one full window at least, and for two at most, thus for 10 to 20 seconds. The time for one request is constant. If the clock moves back, all IDs stay for the new window and the next one. Otherwise an attacker who can change the clock of the node could use an old envelope again.

A full cache denies new envelopes. The alternative is to remove an old ID, but then an attacker could fill the cache and use a copy again. [Replay protection](../guides/gateways.md#replay-protection) in the guide has the size of each cache.

### Cache of the filter

Each worker of Envoy has its own instance of the module, and an instance has its own memory. A cache in this memory would accept a copy one time for each worker. The filter thus keeps its cache in the shared data of the Envoy process, which all workers use.

The host copies a complete value for each read and each write. The cache thus has 1,024 values, and the first 2 bytes of the replay ID select one of them. A value has 512 IDs at most:

```text
 0        8        12                  12+16c              12+16n
+--------+--------+-------------------+-------------------+
| window | c      | c IDs of the      | n-c IDs of the    |
| i64    | u32    | previous window   | current window    |
+--------+--------+-------------------+-------------------+
```

The two integers are big-endian. The window is the number of the window since the Unix epoch.

The host has a compare-and-swap for each value. If a different worker changed the value after the read, the filter reads it again. It denies the request after 256 attempts, or if the host reports a different error.

## Bundle for the filter

The enforcer serves its resources at `GET /v1/bundle` as one protobuf message. The message has the same type as an update of the stream. It is deterministic, and its `ETag` is the SHA-256 digest of its bytes.

The filter requests the bundle every 500 ms until the first one arrives, and then every 5 seconds with `If-None-Match`. If a request fails, the last bundle stays active. Each worker has its own copy, and it keeps only the guards that its configuration names.

The filter sends a bearer token, and the enforcer compares it in constant time. The bundle contains public keys and policies. A person who can change it on the network could add a key, so this path needs TLS.

## What the check does not prove

| Fact | Consequence |
| :--- | :--- |
| The envelope does not contain a digest of the body. The proxy sends the headers before it has the body. | A person who can read the path to the gateway can use a copy of an envelope with a different body. |
| Each process has its own replay cache, and a restart empties it. | A copy is possible one time at each replica that did not receive the original, or that started again after it. |
| The component does not compare the workload with the node that signed the envelope. | A node under the control of an attacker can use each workload ID. |
| A client can connect to the server without the gateway. | The gateway does not see the request. |

TLS between the pod and the gateway prevents the first two. It is necessary if a person can read the traffic on this path. [Gateways](../limits.md#gateways) in the limits has the action for each row.

A route of the gateway without a check must remove the header `x-rhodamine-flow-bin`. Its server otherwise receives an envelope that has the address of the gateway and that no component used.

## Related documents

* [Gateways](../guides/gateways.md) in the guides: configuration, metrics, and failures.
* [Envelope](envelope.md): fields, bindings, and the checks of a receiver.
* [Wire proxy: protocols and declassifiers](wire-proxy-protocols.md): the procedure for `RedirectToDeclassifier`.
* [Threat model](threat-model.md#6-gateways-and-brokers): attackers at a gateway.
