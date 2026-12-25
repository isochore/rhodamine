# Policies

A `FlowLatticePolicy` does two tasks for the pods that it selects. Its sources give a [label](labels.md) to the data that the pods receive. Its sink guards limit the labels that can go to a destination.

A pod that at least one policy selects is a governed pod. A pod that no policy selects has no label and no guards.

This policy protects an agent that reads insurance claims and web pages:

```yaml
apiVersion: rhodamine.isochore.github.io/v1alpha1
kind: FlowLatticePolicy
metadata:
  name: claims-agent
  namespace: claims-prod
spec:
  enforcementMode: Enforce
  workloadSelector:
    matchLabels:
      app: claims-agent
  sources:
    - name: claims-database
      match:
        kubernetesService:
          name: claims-postgres
          namespace: data-prod
      applyLabel:
        secrecyTier: 192
        integrityTier: 128
        compartments: [CustomerPII]
    - name: web-browser
      match:
        mcpServers: ["mcp://web-browser.tools.svc"]
      applyLabel:
        secrecyTier: 0
        integrityTier: 0
  sinkGuards:
    - name: internet
      target:
        cidrBlocks: ["0.0.0.0/0", "::/0"]
        excludeCIDRs: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
      bounds:
        maxSecrecyTier: 64
        minIntegrityTier: 0
    - name: payouts
      target:
        kubernetesService:
          name: ledger
          namespace: finance-prod
        httpMethods: [POST, PUT, PATCH, DELETE]
      bounds:
        maxSecrecyTier: 192
        allowedCompartments: [CustomerPII]
        minIntegrityTier: 128
```

After the agent reads a claim, it cannot send data to the internet. After it reads a web page, it cannot make a payout. It can still send a `GET` request to the ledger.

The [API reference](../reference/api.md) has all fields, types, and limits.

## Select pods

`workloadSelector` is a Kubernetes label selector for pods in the namespace of the policy. An empty selector (`{}`) selects all pods of the namespace.

A selector that is not valid also selects all pods, and the condition `Accepted` reports it. A fault in a selector thus cannot remove the guards of a pod.

## Select peers

A source has the field `match`, and a guard has the field `target`. Both use the same fields. A peer matches if at least one of the first four fields selects its address and all other conditions are true.

| Field | Selects | Maximum |
| :--- | :--- | ---: |
| `cidrBlocks` | Addresses. A block selects only addresses of its own IP family. | 256 |
| `dnsPatterns` | The addresses in DNS answers for an exact name, or for `*.` and a suffix | 256 |
| `kubernetesService` | All addresses of one Service. The default for `namespace` is the namespace of the policy. | 1 |
| `mcpServers` | Model Context Protocol servers in the form `mcp://<host>[:<port>]`. The host is a Service, such as `mcp://name.namespace.svc`, an address, or a DNS name. | 64 |
| `excludeCIDRs` | Removes addresses from `cidrBlocks`. It has no effect on the other fields. | 256 |
| `ports` | TCP and UDP ports. For a Service, these are service ports. If the field is absent, all ports match. A guard with `ports` applies to SCTP only for a port of a Service. | 64 |
| `httpMethods` | HTTP methods in upper case. Only in a guard. | 16 |
| `mcpTools` | Names of MCP tools, with the wildcards `*` and `?`. Only in a guard. | 64 |
| `jsonFields` | Members in the JSON body of a request, with patterns for their values. Only in a guard. See [Fields of a JSON body](#fields-of-a-json-body). | 16 |
| `protocol` | `Kafka` or `NATS`. The proxy detects HTTP, MCP, and A2A. | |
| `tls.mode` | How the wire proxy handles TLS: `Passthrough` (default), `Originate`, or `Intercept`. See [TLS interception](../guides/tls-interception.md). | |
| `persistentVolumeClaims` | PersistentVolumeClaims in the namespace of the policy that a pod writes to. An item is an exact name, or a prefix and `*`. Only in a guard. See [Volumes](#volumes). | 64 |

The API server rejects these combinations:

* none of `cidrBlocks`, `dnsPatterns`, `kubernetesService`, `mcpServers`, and `persistentVolumeClaims`
* `excludeCIDRs` without `cidrBlocks`
* `httpMethods`, `mcpTools`, `jsonFields`, or `persistentVolumeClaims` in a source
* `protocol` together with `httpMethods`, `mcpTools`, `jsonFields`, `mcpServers`, or `tls.mode: Originate`
* `persistentVolumeClaims` together with a different field of `target`, `credential`, `RedirectToDeclassifier`, or `FailOpenWithAlert`

A guard with a [`credential`](#credential-of-a-destination) has more conditions.

### Services

A Service selects these addresses:

* the service ports on its cluster addresses, external addresses, and load balancer addresses
* the node ports on the addresses of all nodes, also on those that are not in the status of the `Node` object, for example the address of the CNI bridge
* the target ports on the addresses of its endpoints, also on those that are not in the `EndpointSlice` object, for example the addresses of the other IP family
* the host ports of its endpoints (`hostPort`) on the addresses of their nodes, if they go to a target port
* the node ports, the target ports, and the host ports on `fe80::/10`, because each network device of a node or a pod has a link-local address
* the DNS names of an `ExternalName` Service and of a load balancer that has a host name

A Service selects only its declared ports. An application can listen on a different port of the same pod, and the Service does not select that port.

An endpoint is each pod in an `EndpointSlice` object of the Service, also if the pod is not ready. A pod that ended is not an endpoint.

The controller updates the addresses when the Service, its endpoints, or the nodes change. See [Node ports](../limits.md#node-ports-and-replaced-source-addresses) for the addresses of a node that it does not know.

### DNS names and CIDR blocks

The kernel compares addresses and not names. A DNS pattern gets its addresses from DNS answers, and the field that you select thus has an effect on security:

| | CIDR block or Service | Exact DNS name | Wildcard |
| :--- | :--- | :--- | :--- |
| Known addresses | All | The addresses in the DNS answers. The proxy also resolves the name every 30 seconds. | Only the addresses in the answers to pods of the node that have the same policies |
| A pod uses a fixed address without a DNS query | The rule applies | The rule applies if the proxy knows the address | The rule does not apply |
| Default external label | A source with `cidrBlocks` and without `ports` replaces it | The source adds to it | The source adds to it |

Use a CIDR block, a Service, or an exact name for a source that has secrecy. An application can read from a wildcard source with a fixed address, and then its label does not include the source.

A wildcard matches one or more labels. `*.example.com` matches `a.example.com` and `a.b.example.com`, but not `example.com`. If more than one pattern matches a name, all their sources and guards apply. A rule from a DNS answer stays for 60 seconds after the TTL of the answer.

### DNS queries

A DNS query can carry data out of a pod, because an attacker can read the names at a name server. The wire proxy thus receives all traffic to port 53 from governed pods and applies the guards to each query:

* The guards with a matching `dnsPatterns` apply.
* For a name outside the cluster domain, the guards for `0.0.0.0/0` apply also. If the label does not satisfy a guard, the answer is `REFUSED`.
* If a guard has the exact name, the guards for `0.0.0.0/0` do not apply to a query of the type `A`, `AAAA`, or `HTTPS`. The proxy makes this query new, so the pod cannot put data into it. A pod with secret data can thus find the address of a permitted API.

If the DNS server is governed, it must also have port 53 with TCP. See [DNS](../limits.md#dns).

A guard with `ports`, `httpMethods`, `mcpTools`, or `jsonFields` does not apply to the queries for external names. To stop this path, use a guard with `cidrBlocks: ["0.0.0.0/0", "::/0"]` and without these fields, as in the example.

## Sources

`applyLabel` is the label of the data from the peers. It joins the label of the subject before the application receives data. `secrecyTier` and `integrityTier` are necessary, and both have the range 0 to 255.

If more than one source selects a peer, all their labels apply. If a governed pod sends data to a different governed pod, the label of the sender also applies.

### Default external label

`defaultExternalLabel` is the label of each peer outside the cluster. If no policy of the pod sets it, the label has secrecy 0 and integrity 0. A pod that receives data from the internet thus has integrity 0.

A source replaces the default label only for addresses that it selects with `cidrBlocks` and without `ports`. All other sources add to the default label, and cannot make it weaker:

* A source with `ports` does not know which service answers on the other ports.
* A source with `dnsPatterns` depends on DNS answers, and an attacker can influence a DNS answer.
* A source with `kubernetesService` selects only the declared ports. This has an effect only for a Service that has an address outside the cluster.

This policy gives the addresses of a partner a higher integrity than the internet:

```yaml
apiVersion: rhodamine.isochore.github.io/v1alpha1
kind: FlowLatticePolicy
metadata:
  name: partner-reports
  namespace: claims-prod
spec:
  workloadSelector:
    matchLabels:
      app: reports
  defaultExternalLabel:
    secrecyTier: 0
    integrityTier: 0
  sources:
    - name: partner
      match:
        cidrBlocks: ["198.51.100.0/24"]
      applyLabel:
        secrecyTier: 128
        integrityTier: 64
```

The flag `--internal-cidrs` of the controller has the addresses inside the cluster. The default is `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `169.254.0.0/16`, `fc00::/7`, and `fe80::/10`. If the pods or the nodes use other ranges, add them.

> [!NOTE]
> A peer inside the cluster that no source selects has no label. If it is a pod without a policy, its data joins nothing. Add a source for each internal service that has sensitive data or data without trust.

## Sink guards

`bounds` is the highest label that the target accepts. `maxSecrecyTier` and `minIntegrityTier` are necessary. If `allowedCompartments` is absent or empty, the guard accepts only labels without a compartment.

A destination that no guard selects accepts each label.

### Conditions on the request

`httpMethods`, `mcpTools`, and `jsonFields` limit a guard to some requests. The wire proxy must read the request to apply them. If a guard has more than one of them, all must match.

If the proxy cannot read the traffic, all guards of the destination apply, as if each condition matched. This occurs for TLS with the mode `Passthrough`, for a protocol that the proxy does not know, and for UDP. A guard on `POST` thus also stops a `GET` request that uses HTTPS. To read HTTPS, set `tls.mode`.

Some frameworks take the method from the header `x-http-method-override`, `x-http-method`, or `x-method-override`. The wire proxy, the enforcer, and the Envoy filter thus compare `httpMethods` with the method of the request and with each method in these headers. A name with underscores, such as `x_http_method_override`, has the same effect, because some servers do not distinguish it. A header can have a list with commas. If a value has a character that is not a letter, a hyphen, a comma, or white space, each condition `httpMethods` matches.

`mcpTools` needs the body of the request, and MCP uses UTF-8. A server can decode a body in a different way because of its headers. With `charset=utf-7`, for example, the server sees a different name of the tool in the same bytes. Each condition `mcpTools` thus matches in these cases:

* `Content-Type` has a `charset` that is not `utf-8`, or more than one `charset`.
* `Content-Type` is present more than one time, or it has a comma or an unusual character or form.
* `Content-Encoding` is present. The enforcer and the Envoy filter permit the value `identity`.
* The method, the name of a tool, or the name of its member has a NUL character (`\u0000`). A server in C can read only the text before it.

### Fields of a JSON body

`jsonFields` limits a guard to requests that use some functions of an API. An API for a model, for example, can start a tool that sends data to a different server. This guard stops such a request from a subject with the secrecy 128, and permits the other requests of this subject:

```yaml
sinkGuards:
- name: no-server-tools
  target:
    kubernetesService: {name: model}
    jsonFields:
    - name: mcp_servers
    - name: type
      values: ["mcp", "web_search*"]
  bounds:
    maxSecrecyTier: 0
    minIntegrityTier: 0
```

The condition matches if the body has one of the members at any depth. Each member with the name counts, also if an object has the name two times.

| Part | Comparison |
| :--- | :--- |
| `name` | Without the case, `_`, `-`, and spaces. `mcp_servers` thus also selects `mcpServers`. Only ASCII characters are valid, because servers do not agree about the case of other letters. |
| `values` absent | Each value matches, also `null`. |
| `values` with a text, `true`, `false`, or `null` | With the wildcards `*` and `?`, and without the case, white space, and control characters |
| A number in the body | Matches each pattern, because a number has more than one form |
| An array in the body | Matches if one of its elements matches |
| An object in the body | Does not match a pattern. Its members can match a different item of `jsonFields`. |

An escape such as `\u006d` is the same as its character. The condition also matches each body that is not empty and that the proxy cannot read safely:

* The body is not one correct JSON document in UTF-8, or it has more than 128 levels of arrays and objects.
* The name of a member has a NUL character (`\u0000`), or a value that `values` compares has one. A server in C can read only the text before it.
* `Content-Type` is absent or is not `application/json`, or one of the cases for `mcpTools` occurs. A multipart upload is thus such a body.

A request without a body does not match. The condition does not examine these items:

* the path, the query, and the headers
* JSON in a text, for example `arguments` of a tool call in the history of a conversation
* data that is not in the request, for example a stored prompt that a member names by its ID

Select the member that refers to such data, for example the one with the ID. An API can also get a new function with a new name, and the guard does not know it. For a server that you do not control, first give a guard without a condition the correct bounds. Then use `jsonFields` for the functions that extend the flow.

The wire proxy keeps a body with at most 4 MiB until it has all of it. A server thus receives no byte of a request that the guard stops. The proxy examines a larger body while it sends the body. If a member matches after this limit, the proxy stops the request, but the parts before the match arrived at the server. The proxy also keeps the last part until it knows that the document is complete. The protection of a larger body thus needs a server that does not use a JSON document without its end.

If the action of the guard is `RedirectToDeclassifier`, a body above 4 MiB is denied, because a declassifier receives 4 MiB at most.

### Credential of a destination

A guard can permit a destination, but it cannot see which account of the destination gets the data. An attacker who controls the application can thus use a different API key at a permitted API. A guard with `credential` prevents this. The wire proxy sets a header with the value of a Secret in each request, and removes the credentials that the application sends:

```yaml
sinkGuards:
- name: ledger-api
  target:
    kubernetesService: {name: ledger, namespace: finance-prod}
    tls: {mode: Originate}
  credential:
    header: authorization
    prefix: "Bearer "
    secretKeyRef: {name: ledger-token, key: token}
  bounds:
    maxSecrecyTier: 192
    minIntegrityTier: 0
```

The application does not need the key, so remove the Secret from the pod. [APIs of language models](../guides/model-apis.md) has complete policies.

| Field | Meaning |
| :--- | :--- |
| `header` | Name of the header, for example `authorization` or `x-api-key`. The name must have a word for a credential. A server can return a header with a different function, for example `X-Request-Id`, to the application. |
| `prefix` | Text before the value, for example `"Bearer "`. Not necessary for all servers. |
| `secretKeyRef` | Name and key of a Secret in the namespace of the policy. The value must not have a space or a new line at its ends. |

#### Consent of the Secret

The Secret must have the annotation `rhodamine.isochore.github.io/credential-for`. Its value is a list of the hosts that can get the credential, with commas between them:

* each name in `dnsPatterns`
* `<service>.<namespace>.svc` for `kubernetesService`

Without this annotation, a person who can write a policy but not read Secrets could send a Secret to a different host. With it, a person who can write policies in the namespace can use the Secret only for these hosts.

#### Requests that get the credential

The host of the request must be one of these names, and must be the name in the TLS connection to the server:

* an exact name in `dnsPatterns`. Wildcards are not valid.
* for a Service, `<service>.<namespace>`, `<service>.<namespace>.svc`, and the same name with the cluster domain. `<service>` alone is valid if the Service is in the namespace of the policy.

`cidrBlocks` adds addresses to the guard, but no hosts. Use it with `dnsPatterns` for the known addresses of the server. The guard then also stops a different host at these addresses.

For all other data to the destination, the guard accepts no label, also not the lowest one:

* a request to a different host, or with the method `CONNECT` or `TRACE`
* a request with an `Upgrade` to a protocol other than WebSocket
* a request with a credential in the query, for example `?api_key=`
* TLS that the application starts, unless `tls.mode` is `Intercept`
* a different protocol in plain text, and UDP

The proxy removes the header `header`, and each other header whose name contains a word for an identity, for example `cookie` or `x-auth-token`. It does this also in the trailers. A [declassifier](../guides/declassification.md) and an event do not get the credential.

The proxy sends the credential only on an encrypted connection. This is a TLS connection that the proxy makes, or its connection to a governed pod. A process in the pod can thus not read the value from the network.

In these cases, the application gets the status 503, also in the mode `Audit`, and the proxy does not send the request:

* The node does not have the credential.
* Two guards have different credentials for one host.
* The guard has no TLS mode, and the endpoint of the Service is not a governed pod.

#### Conditions of a guard with a credential

A credential applies to all requests, so the API server rejects these combinations:

* `credential` together with `httpMethods`, `mcpTools`, `jsonFields`, `protocol`, or `mcpServers`. Use a second guard for such a condition.
* `credential` without `dnsPatterns` and `kubernetesService`, or with a wildcard in `dnsPatterns`
* `dnsPatterns` or `cidrBlocks` without the TLS mode `Originate` or `Intercept`
* `failureMode: FailOpenWithAlert`
* a `header` without a word for a credential, for example `x-request-id` or `host`, and each header that starts with `proxy-`

A Service can have a credential without a TLS mode, but only its governed pods then get requests. Policy lint reports this as `CredentialWithoutTLS`. If an endpoint is not a governed pod, the policy has the condition `ResolvedRefs` with the reason `UnresolvedCredential`.

The controller sends the credential only to nodes with a pod that has the guard. If you change the value of the Secret, the nodes get the new value in some seconds, and no restart is necessary. [Credentials](../limits.md#credentials) has the limits.

### Volumes

A guard with `persistentVolumeClaims` limits the data that a pod can write to a volume:

* A pod with a label over the bounds cannot open a file of the volume for write.
* While a pod has a file of the volume open for write, it cannot get data over the bounds.

This guard applies to each pod that mounts the claim without `readOnly: true`. [Limit the data in a volume](../guides/secrets-and-volumes.md#limit-the-data-in-a-volume) has an example and the results for an application.

### Violations

`onViolation.action` selects the result of a flow that the guard does not accept:

| Action | Result |
| :--- | :--- |
| `Deny` (default) | The kernel refuses the connection or the operation on a file, or the proxy answers with HTTP 403. The body is a problem document with the names of the guards. |
| `RedirectToDeclassifier` | The proxy sends the request to a declassifier. `declassifierBindingRef` is necessary, and it is the name of a `DeclassifierBinding` in the same namespace. See [Declassification](../guides/declassification.md). |

If the label violates a guard with `Deny` and a guard with `RedirectToDeclassifier`, the result is `Deny`.

## Enforcement modes

`enforcementMode` applies to all guards of the policy:

| Mode | Result of a violation |
| :--- | :--- |
| `Enforce` (default) | Rhodamine stops the flow and reports it. |
| `Audit` | Rhodamine reports the violation and permits the flow. |

In `Audit`, the wire proxy also sets the [credential](#credential-of-a-destination) of a guard. A request that this guard does not accept gets no credential, and keeps the credentials of the application.

Sources operate in both modes, so labels also rise in `Audit`. Start a new policy in `Audit`, examine the events, and then change the mode:

```sh
rhodaminectl flows --namespace claims-prod --follow
```

An event with the type `AUDIT` is a flow that `Enforce` would stop. An event with a text in `REASON` is an exception: [the kernel cannot refuse a write to a volume](../guides/secrets-and-volumes.md#limit-the-data-in-a-volume). Data in a [Unix socket from before a guard](../limits.md#unix-sockets-of-two-pods) is a second exception. After the change to `Enforce`, the pods that run keep the labels that they have.

Add Rhodamine to a cluster with applications in this sequence:

1. Use `Audit`. Give a label to the stores with sensitive data, and examine the events.
2. Use `Enforce` for the traffic to external addresses, and for the internal APIs that can delete or change data.
3. Add policies for the traffic between services and for the message brokers.

## Failure mode

`failureMode` selects the behavior of a guard while the wire proxy of the node does not operate.

These flows need the proxy:

* flows to a destination that has a guard with `httpMethods`, `mcpTools`, `jsonFields`, `credential`, or `RedirectToDeclassifier`
* flows to a destination that has a source or a guard with `mcpServers`, `protocol`, or the TLS modes `Originate` and `Intercept`
* flows to a governed pod, and DNS queries
* in `ContextLeaseScope`, TCP connections to each destination that has a source, a guard, or the default external label

The kernel applies all other guards, and they do not depend on the proxy.

| Mode | Behavior while the proxy does not operate |
| :--- | :--- |
| `FailClosed` (default) | The flows that need the proxy fail. |
| `FailOpenWithAlert` | After 3 seconds without a signal from the proxy, the kernel sends the flows directly to the destination and reports each one. |

> [!WARNING]
> While a flow fails open, the guards with `httpMethods`, `mcpTools`, `jsonFields`, or `RedirectToDeclassifier` have no effect on it. The other guards still apply. Do not use `FailOpenWithAlert` for a guard that protects against an attacker, because the attacker can wait for a failure of the proxy.

A destination fails open only if each guard that needs the proxy there has `FailOpenWithAlert`. A source that needs the proxy always fails closed. A destination with the TLS mode `Originate` always fails closed, because the kernel cannot add TLS.

In `ContextLeaseScope`, a destination fails open only if it has neither a source nor a default external label. Each of its guards must also have `httpMethods`, `mcpTools`, `jsonFields`, or `RedirectToDeclassifier`. The kernel does not know the lease of a flow, so it cannot apply the other guards.

## Granularity

`granularityMode` selects the subject that has a label: `SandboxScope` (default), `TaskScope`, or `ContextLeaseScope`. See [Scope of a subject](labels.md#scope-of-a-subject).

`strictHeapIsolation` is `true` by default. The API server accepts `false` only together with `ContextLeaseScope`. See [Context leases](../guides/context-leases.md#isolated-memory).

## More than one policy

More than one policy can select a pod. Their order has no effect:

| Property | Result |
| :--- | :--- |
| Sources | All sources apply. |
| Sink guards | All guards apply. Each guard keeps the mode of its policy. |
| `defaultExternalLabel` | The join of the labels of all policies that set it |
| `granularityMode` | The strictest mode, in the order `SandboxScope`, `ContextLeaseScope`, `TaskScope` |
| `strictHeapIsolation` | `true`, unless each policy with `ContextLeaseScope` sets `false` |
| `protocol` | One value applies to all sources and guards of a destination. If two of them set different values, the proxy does not read the messages, and all guards apply. |
| `tls.mode` | All modes apply to a destination: `Originate` to plain HTTP, and `Intercept` to TLS. |
| `credential` | All guards with a credential for a host must have the same header and the same value. If not, a request to the host gets the status 503. |

A second policy cannot remove a source or a guard of the first one. It can make the default external label weaker, because `defaultExternalLabel` and a source with `cidrBlocks` replace the built-in label with integrity 0. A platform team that must have integrity 0 for all external data can add it as a source. All sources apply, so the policy of a different team cannot make this label weaker.

This policy applies to all pods of a namespace, and the teams can add their own policies:

```yaml
apiVersion: rhodamine.isochore.github.io/v1alpha1
kind: FlowLatticePolicy
metadata:
  name: baseline
  namespace: claims-prod
spec:
  workloadSelector: {}
  sources:
    - name: internet
      match:
        cidrBlocks: ["0.0.0.0/0", "::/0"]
        excludeCIDRs: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
      applyLabel:
        secrecyTier: 0
        integrityTier: 0
  sinkGuards:
    - name: internet
      target:
        cidrBlocks: ["0.0.0.0/0", "::/0"]
        excludeCIDRs: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
      bounds:
        maxSecrecyTier: 64
        minIntegrityTier: 0
```

A person who can change or delete a policy can remove its guards. Limit write access with Kubernetes RBAC.

## Policy lint

The API server rejects a policy that is not valid. Policy lint finds policies that are valid but probably wrong. The controller writes the same findings to the status of the policy.

```sh
rhodaminectl policy lint -f policy.yaml -f dictionary.yaml
rhodaminectl policy lint -f policy.yaml --from-cluster
rhodaminectl policy lint --namespace claims-prod
```

The first command needs no cluster. The second command uses the dictionary, the Services, and the labels of the PersistentVolumeClaims of the cluster, and lets the API server validate the files. The third command reads the policies from the cluster. The exit status is 1 if there is a finding, so you can use the command in a CI job.

| Code | Cause | Correction |
| :--- | :--- | :--- |
| `Invalid` | The policy does not compile, or the API server rejects it. | Read the message. |
| `InvalidSelector` | `workloadSelector` is not valid, and selects all pods. | Correct the selector. |
| `UnknownCompartment` | The dictionary does not have the compartment. | Correct the name, or add it to the dictionary. |
| `UnresolvedService` | The Service does not exist, or it has no address for the selected ports. Only with a cluster. | Correct the name, the namespace, or `ports`. |
| `NeverMatches` | `excludeCIDRs` removes all addresses of a block. | Correct the blocks. |
| `OverlappingExcludes` | An excluded block is outside `cidrBlocks`, or is part of a different excluded block. | Remove the block. |
| `NoEffect` | The bounds of the guard accept all labels. | Correct the bounds, or remove the guard. |
| `WildcardSecrecy` | A source with secrecy uses a wildcard, and the application can avoid it. | Use an exact name, a CIDR block, or a Service. |
| `MethodNeedsTLSMode` | A guard reads the request, but the port normally has TLS (443, 6443, 8443, or 9443). The guard thus applies to all requests. | Set `tls.mode`, or accept this. |
| `UnresolvedCredential` | The Secret does not exist, does not have the key or a valid value, or its annotation does not have each host of the guard. An endpoint of its Service can also need `tls.mode`. Only the status of the policy has these causes. The other causes are a `header` without a word for a credential, and a Service of the type `ExternalName`. | Correct the Secret or the `header`. For an `ExternalName` Service, use `dnsPatterns`. |
| `CredentialConflict` | Two guards have different credentials for one host. | Use one credential for each host. |
| `CredentialWithoutTLS` | The guard has a Service and no TLS mode, so only the governed pods of the Service get requests. | If the Service has other endpoints, set `tls.mode: Originate`. |
| `ClaimBelowBounds` | The bounds of a guard permit data above the label of the PersistentVolumeClaim. A pod that reads this data gets a label that is too low. Only with a cluster. | Give the claim and the bounds the same values. |
| `ClaimAboveBounds` | The bounds do not permit the label of the PersistentVolumeClaim. A pod that opens a file of the volume gets this label, and it cannot write to the volume. Only with a cluster. | Give the claim and the bounds the same values. |
| `StricterDefaultLabel` | A source by DNS name or by port has a weaker label than the default external label, which also applies. | Use `cidrBlocks` without `ports`, or change the label. |

## Status conditions

```sh
kubectl get flowlatticepolicies --namespace claims-prod
```

The columns `Accepted`, `Resolved`, and `Confined` show the three conditions. The column `Pods` is the number of selected pods that did not end.

| Condition | Status | Reason | Meaning |
| :--- | :--- | :--- | :--- |
| `Accepted` | True | `Accepted` | The policy is in effect. The message has the other lint findings. It also has the number of selected pods that get all policies of the namespace because of a [limit](../limits.md#policies-and-services-of-one-namespace). |
| | False | `InvalidSelector` | The policy is in effect for all pods of the namespace. |
| | False | `UnknownCompartment` | The policy is in effect. An unknown name gives a source all compartments, and permits no compartment in a guard. |
| | False | `Invalid` | This policy, or a different policy of the namespace, does not compile. The message has the name of the policy with the error. |
| | False | `TooLarge` | The policies of the namespace are above a [limit](../limits.md#policies-and-services-of-one-namespace). A new pod for which the controller has no policy set has no network. |
| `ResolvedRefs` | True | `ResolvedRefs` | Each Service and each binding exists, and each guard with a credential has its value. |
| | False | `UnresolvedService` | A Service does not exist or has no address. The source or the guard has no effect for this Service. |
| | False | `UnresolvedCredential` | A guard has no credential, or an endpoint of its Service cannot get it. The requests get the status 503. |
| | False | `CredentialConflict` | Two guards of one pod have different credentials for one host. Each request to this host gets the status 503. |
| | False | `UnresolvedBinding` | A `DeclassifierBinding` does not exist or has no effect. A violation has the result `Deny`. |
| `PodsConfined` | True | `PodsConfined` | No selected pod can avoid the guards because of a privilege, a runtime class, or a [node without enforcement](#pods-without-enforcement). |
| | False | `UnconfinedPods` | At least one selected pod can avoid the guards. The policy stays in effect for all pods. The message has the number of these pods, and the names of the five oldest with one cause for each: `has a privilege`, `has the runtime class <name>` with the reason, `is on a node without an agent`, or `started before the agent`. |

A policy that does not compile fails closed. A new pod that it selects has no network, unless `agent.unregisteredPods` is `Allow`. A pod that runs already keeps the rules that it had before. The validation of the API server normally rejects such a policy before this occurs.

The error has no effect on a pod that only valid policies select while the controller operates. While the controller does not operate, a new pod in the namespace gets all policies of the namespace. If one of them does not compile, the pod has no network.

If a condition has more than one fault, the reason is that of the first one, and the message has all faults.

The metric `rhodamine_controller_rejected_policies` is the number of policies in all namespaces whose condition `Accepted` is false. Make an alert for a value above 0, because new pods can be without a network. Each replica of the controller has the same value, so use the maximum and not the sum.

### Pods with privileges

The kernel finds the pod of a packet from its socket. A process with the capability `NET_ADMIN` can send packets without such a socket, and no guard applies to them. Other privileges can also let a process avoid the guards. The condition `PodsConfined` is false if a selected pod that is on a node has one of these properties:

* `hostPID: true` or `hostIPC: true`
* a `hostPath` volume
* `privileged: true` in a container
* a capability in `capabilities.add` of a container that the Pod Security level `baseline` does not permit, for example `NET_ADMIN`, `SYS_ADMIN`, `BPF`, or `ALL`
* a `runtimeClassName` that is not in the chart value `controller.nodeKernelRuntimeClasses`, if the [guards for sandboxes](../limits.md#sandbox-runtimes) do not apply to the pod

Init containers and ephemeral containers also count. `hostNetwork: true` does not count.

The runtime class selects the program that starts the containers. Some of these programs, for example gVisor and Kata Containers, give the pod its own network stack. The guards apply to such a pod only with the chart value [`agent.sandboxes`](../installation.md#sandboxes). An added capability of its containers then does not count, because it has an effect only in the sandbox. Without the value, some of these runtimes do not operate in a governed pod. [Sandbox runtimes](../limits.md#sandbox-runtimes) has the results for each runtime. The value `controller.nodeKernelRuntimeClasses` has the runtime classes whose containers use the kernel and the network stack of the node. The default is `nvidia`, `nvidia-cdi`, and `nvidia-legacy`. If the cluster has a different runtime class of this type, add its name.

Remove the privilege, or set `agent.sandboxes` for a sandbox. The Pod Security level `baseline` rejects pods with one of the other properties, but it does not examine the runtime class. Use it for the namespace:

```sh
kubectl label namespace claims-prod pod-security.kubernetes.io/enforce=baseline
```

See [Governed pods with privileges](../operations/security.md#governed-pods-with-privileges) for the attacks.

### Pods without enforcement

The guards and the labels need the programs that the agent loads into the kernel. The condition `PodsConfined` is also false if a selected pod had a network without them:

* `is on a node without an agent`: the pod runs on a node whose agent did not connect to the controller after the last start of the machine.
* `started before the agent`: a container that runs now started before the enforcement on its node. The label of the pod does not contain its network traffic from that time.

The controller compares two fields in the status of the `FlowNode` object with the pod and the node:

| Field | Content |
| :--- | :--- |
| `bootID` | The boot of the machine in which the agent started. If it is different from `status.nodeInfo.bootID` of the `Node` object, the node has no enforcement. |
| `enforcedSince` | The start of the enforcement in this boot. A restart or an upgrade of the agent does not change it. |

If only the agent stops, the programs stay active, so the condition does not change. A pod that waits for its first container is not in the report.

Delete the pod after the agent has a connection. The new pod starts with a complete label. [Nodes without the agent](../installation.md#nodes-without-the-agent) describes how to prevent this for new nodes and for a restart of a machine.

The metric `rhodamine_controller_unconfined_pods` is the number of pods with one of these causes in all namespaces. It has no names of pods.

[Conditions](../reference/events.md#conditions) has the conditions of the other resources.

## Related documents

* [Labels](labels.md)
* [Limits](../limits.md)
* [Architecture](architecture.md)
* [Declassification](../guides/declassification.md)
* [Events and storage](../guides/events-and-storage.md)
* [Gateways](../guides/gateways.md)
* [APIs of language models](../guides/model-apis.md)
* [TLS interception](../guides/tls-interception.md)
* [Troubleshooting](../operations/troubleshooting.md)
