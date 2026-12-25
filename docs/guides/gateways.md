# Gateways

A gateway check applies sink guards in front of a sink. The check verifies the signed envelope that the wire proxy of the source attached to the request. It then compares the label in the envelope with the bounds of the guard.

The wire proxy of a governed pod also applies the guards of the pod, before a request leaves the pod. Add a gateway check in these conditions:

* Clients that no policy governs also send requests to the sink.
* A Cedar or Rego policy must make the decision.
* The team that owns the sink does not control the policies of the clients.

## Select a component

Two components do the check in Envoy. The enforcer is an `ext_authz` gRPC service. The Envoy filter is a WebAssembly module that runs in the Envoy process.

| | Enforcer | Envoy filter |
| :--- | :--- | :--- |
| Checks | Sink guards, then Cedar and Rego policies | Sink guards |
| Network calls | One gRPC call for each request | None for a request. It reads its configuration from the enforcer every 5 seconds. |
| Configuration | For each route | For each filter in a filter chain |
| Body of an MCP request | Needs `with_request_body` in Envoy | The filter reads the body |
| Label for the upstream | Optional `x-rhodamine-label-*` headers | None |
| If the enforcer stops | Envoy denies each request, if `failure_mode_allow` is not set | The last configuration stays active |

Use the enforcer if you need custom policies, or if the routes of one listener need different guards. Use the filter if a gRPC call for each request takes too much time. The filter also needs an enforcer, because the enforcer gives it the public keys and the guards.

## Order of the checks

1. Envoy sends the request headers, and the body if the configuration requires it.
2. The component verifies the envelope: the signature of the node, the time, the method, the authority, the path, and the nonce. The [mode](#modes-of-a-route) of the route can change this step.
3. The component compares the address in the envelope with the `target` of the guards that the route names. See [Address of the gateway](#address-of-the-gateway).
4. The component applies each sink guard that the route names. A guard with `httpMethods`, `mcpTools`, or `jsonFields` applies only to those requests. A header can [replace the method](../concepts/policies.md#conditions-on-the-request).
5. The enforcer evaluates its Cedar and Rego policies, if it has a policy directory.
6. The component removes all `x-rhodamine-*` headers, and Envoy sends the request to the upstream.

| Status | Condition |
| :--- | :--- |
| 403 | The envelope is absent, not valid, or for a different server. A guard or a policy denies the request. The route names a guard that does not exist. |
| 428 | A guard with `onViolation: RedirectToDeclassifier` denies the request. The header `x-rhodamine-declassifier-uri` has the URL of the declassifier, or the Kubernetes API path of the `DeclassifierBinding` if the binding has no endpoint. |
| 503 | The component has no configuration yet |

The body of the response has the reason. The guards that do not need the body decide first, and the guards with `mcpTools` or `jsonFields` apply only if they permit the request. If one guard of the same group denies a request and a different one permits declassification, the status is 403. A guard of a policy with `enforcementMode: Audit` only counts and logs the violation.

An application must not trust the address in `x-rhodamine-declassifier-uri` more than the rest of the response, because each upstream can send this header. The guards of the pod also check each request that the application sends to that address.

## Modes of a route

| Mode | Envelope | Use for |
| :--- | :--- | :--- |
| `internal` (default) | Necessary. A request without an envelope is denied. | Routes that only governed pods use |
| `optional` | Verified if the request has one. Otherwise the request gets the external label. | Routes that governed pods and other pods use |
| `ingress` | Ignored. Each request gets the external label. | Traffic from outside the cluster |

The enforcer denies a request on a route with an unknown mode. The filter rejects the configuration.

The external label of a gateway has secrecy 0, integrity 0, and no compartments. The flags `-external-secrecy-tier` and `-external-integrity-tier` of the enforcer change the tiers for all routes. The field `defaultExternalLabel` of a policy has no effect at a gateway.

> [!WARNING]
> In the modes `optional` and `ingress`, a governed pod can get the external label. The mode `ingress` ignores its envelope. In the mode `optional`, an application that starts TLS to the gateway has no envelope. Its request looks the same as one from a pod without a policy. These two modes need a [guard at the source](#guard-at-the-source).

## Write the guard

A route refers to a guard as `<namespace>/<policy>/<guard>`. This policy has the guard `prod/ledger/changes`:

```yaml
apiVersion: rhodamine.isochore.github.io/v1alpha1
kind: FlowLatticePolicy
metadata:
  name: ledger
  namespace: prod
spec:
  workloadSelector:
    matchLabels:
      app: agent
  sinkGuards:
    - name: changes
      target:
        kubernetesService:
          name: gateway
        httpMethods: [POST, PUT, PATCH, DELETE]
      bounds:
        maxSecrecyTier: 64
        minIntegrityTier: 128
```

At the source, the guard applies to the pods that the policy selects, and to the addresses in `target`. At the gateway, it applies to all clients of the route. The policy does not need to select a pod. The gateway does not compare the address of the upstream with `target`.

The gateway cannot find a guard, and thus denies the request, in these conditions:

* The policy or the guard does not exist, or it has a different name.
* A Service or an MCP server in `target` does not exist, so the guard has no address.
* The policy of the guard does not compile. The `Accepted` condition of the policy reports the error. An error in a different policy has no effect on the guard at the gateway.

A guard with a `credential` accepts no request at a gateway, because only the wire proxy of the source sets the credential. If a route names such a guard, the gateway denies each request with the status 403, and the log has the reason. In the mode `Audit`, it only counts and logs each request. Name a different guard without a credential in the route.

### Address of the gateway

A server in the cluster that no policy selects receives the envelope of each request that a wire proxy sends to it. The envelope thus contains the address and the port to which the application sent the request. The gateway accepts an envelope only if this address and port are in the `target` of at least one guard that the route names. Otherwise a server could send its own data to the gateway with the envelope of a governed pod.

This has these consequences for a route with the mode `internal` or `optional`:

* The route must name a guard with the Service of the gateway in `target`. Use `kubernetesService`, as in the example. This also applies to a route for which only Cedar or Rego policies make the decision.
* A guard that has only DNS names has no address, so it is not sufficient.
* If `target` contains a different server, the gateway accepts the envelopes for that server also. Do not use a wide block, such as `0.0.0.0/0`, in a guard that a route names.
* If the Service has a port without the check, set `ports` in `target` to the ports with the check. A server behind the other port can otherwise use the envelopes that it receives.
* A client can connect to the address of a new gateway pod, for example through a headless Service. It gets the status 403 until the component has this address from the controller.

If no guard has the address, the reason in the response starts with `envelope rejected: destination`.

### Guard at the source

The modes `optional` and `ingress` need this step. Without it, a governed pod can send data with each label to the gateway, and the gateway gives it the external label.

Add a guard for the Service of the gateway to the policies of all governed pods that can connect to it. The guard in `prod/ledger/changes` already does this for the pods with the label `app: agent` in the namespace `prod`. This policy does it for all pods of the namespace `claims-prod`:

```yaml
apiVersion: rhodamine.isochore.github.io/v1alpha1
kind: FlowLatticePolicy
metadata:
  name: gateway
  namespace: claims-prod
spec:
  workloadSelector: {}
  sinkGuards:
    - name: gateway
      target:
        kubernetesService:
          name: gateway
          namespace: prod
      bounds:
        maxSecrecyTier: 64
        minIntegrityTier: 128
```

The kernel and the wire proxy of the pod compare the label of the pod with this guard. If they cannot read a request, for example in TLS of the application, the guard also applies. This is true for each TLS mode. The guard must satisfy these conditions:

* The bounds are the same as those of the guard at the gateway, or stricter.
* The policy has `enforcementMode: Enforce`. The mode `Audit` only reports.
* The guard has `failureMode: FailClosed`, which is the default. With `FailOpenWithAlert`, a guard with `httpMethods`, `mcpTools`, `jsonFields`, or `RedirectToDeclassifier` has no effect while the wire proxy does not operate. See [Failure mode](../concepts/policies.md#failure-mode).
* The guard has all addresses of the gateway. `kubernetesService` includes the IP addresses of a load balancer. If the load balancer has a host name, the guard has only the addresses in the DNS answers. A pod can connect to a different address of it. Add all addresses of this load balancer to `cidrBlocks`.

In the mode `internal`, this guard is optional. Without it, a part of the request arrives at the gateway before the gateway denies it.

## Configure the enforcer

The enforcer needs a connection to the controller. The defaults of its flags agree with an installation in the namespace `rhodamine-system`. The controller accepts the token of the ServiceAccount `enforcer` in its own namespace, with the audience `rhodamine-controller`. The [command reference](../reference/cli.md) has all flags.

```sh
enforcer -tls-cert-file /etc/enforcer/tls/tls.crt -tls-key-file /etc/enforcer/tls/tls.key
```

The port 9191 has the `ext_authz` service. The port 9467 has `/metrics`, `/healthz`, and `/readyz`. `/readyz` gives 503 until the enforcer receives its first configuration.

### TLS

With `-tls-cert-file` and `-tls-key-file`, the `ext_authz` server and the bundle server accept only TLS 1.3. The enforcer reads the files for each handshake, so a new certificate needs no restart. Envoy uses TLS 1.2 as its default maximum for upstream connections. Set `tls_maximum_protocol_version`, as in the example.

Without these flags, the servers use plain text. This is safe only in a service mesh that has mutual TLS between Envoy and the enforcer. An attacker on the network path can otherwise change a denial into a permission.

The enforcer does not authenticate the clients of the `ext_authz` service. A client that can connect to the port 9191 can use a copied envelope there, and the gateway then rejects the original as a replay. Use a NetworkPolicy that permits only the gateway.

### Envoy

This configuration sends each request of the listener to the enforcer:

```yaml
static_resources:
  listeners:
    - name: ledger
      address:
        socket_address: {address: 0.0.0.0, port_value: 8080}
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ledger
                route_config:
                  request_headers_to_remove: [x-rhodamine-flow-bin]
                  virtual_hosts:
                    - name: ledger
                      domains: ["*"]
                      routes:
                        - match: {prefix: /}
                          route: {cluster: ledger}
                          typed_per_filter_config:
                            envoy.filters.http.ext_authz:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                              check_settings:
                                context_extensions:
                                  rhodamine.route: ledger
                                  rhodamine.sink: prod/ledger/changes
                                  rhodamine.mode: internal
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      transport_api_version: V3
                      grpc_service:
                        envoy_grpc: {cluster_name: enforcer}
                        timeout: 2s
                  - name: envoy.filters.http.router
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
  clusters:
    - name: ledger
      type: STRICT_DNS
      load_assignment:
        cluster_name: ledger
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address: {address: ledger.prod.svc, port_value: 8080}
    - name: enforcer
      type: STRICT_DNS
      typed_extension_protocol_options:
        envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
          "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
          explicit_http_config:
            http2_protocol_options: {}
      transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
          sni: enforcer.rhodamine-system.svc
          common_tls_context:
            tls_params:
              tls_maximum_protocol_version: TLSv1_3
            validation_context:
              trusted_ca: {filename: /etc/envoy/enforcer-ca.crt}
              match_typed_subject_alt_names:
                - san_type: DNS
                  matcher: {exact: enforcer.rhodamine-system.svc}
      load_assignment:
        cluster_name: enforcer
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address: {address: enforcer.rhodamine-system.svc, port_value: 9191}
```

| Context extension | Value |
| :--- | :--- |
| `rhodamine.sink` | The names of the guards, with a comma between them. All guards apply. If a request has an envelope, one of them must have the [address of the gateway](#address-of-the-gateway). |
| `rhodamine.route` | The name of the route for Cedar and Rego. It is necessary if the enforcer has a policy directory. |
| `rhodamine.mode` | `internal`, `optional`, or `ingress` |

Obey these rules for the Envoy configuration:

* Do not set `failure_mode_allow: true`. Envoy then permits each request while the enforcer does not answer.
* Set `request_headers_to_remove: [x-rhodamine-flow-bin]` for each listener at an address of the gateway, as in the example. The router of Envoy removes the header after the check. A route without the check otherwise sends the envelope to its upstream, and the upstream can use it at a route with the check.
* Do not select the pods of the gateway with a policy. Their inbound proxy removes the envelope, so the mode `internal` denies the requests of governed pods.
* Do not remove the `x-rhodamine-*` headers before the check, and do not exclude them with `allowed_headers` or `disallowed_headers`.
* Do not exclude the headers that [replace the method](../concepts/policies.md#conditions-on-the-request) with these fields. The enforcer then cannot see a method that the upstream can use.
* Do not exclude `content-type` and `content-encoding` with these fields. The enforcer cannot see that Envoy excluded a header. It then reads the body as UTF-8, but the upstream can decode it in a different way and see a different tool.
* Do not change the method, the authority, or the path before the check. The envelope contains a hash of them, so the check denies the request. The options `normalize_path`, `merge_slashes`, and `strip_matching_host_port` of the listener make such a change. They change a path or an authority that is not in the normal form.
* Do not put a second gateway check behind the first. The first check removes the envelope.

> [!NOTE]
> The tests of this repository use the static configuration of Envoy 1.40.2. They do not use Envoy Gateway or Istio. Those products can configure the same Envoy filters, but this guide has no configuration for them, because no test verifies one.

### Send the label to the upstream

With `-forward-label`, the enforcer adds these headers to a permitted request. A header without a value is absent.

| Header | Value |
| :--- | :--- |
| `x-rhodamine-label-secrecy` | 0 to 255 |
| `x-rhodamine-label-integrity` | 0 to 255 |
| `x-rhodamine-label-compartments` | The names of the compartments, with a comma between them |
| `x-rhodamine-label-workload` | The SPIFFE ID of the source |
| `x-rhodamine-label-declassified` | `true` or `false` |

The enforcer removes headers with these names that the client sent, also with an underscore in place of a hyphen. The upstream can trust them only if it accepts connections from the gateway alone.

## Write a Cedar or Rego policy

Set `-policy-dir` to a directory with `.cedar` files, `.rego` files, or both, for example a mounted ConfigMap. Each request must pass the sink guards and then the policies. If the directory has both languages, both must permit the request.

These two examples have the same function. They deny a change when the integrity is low, and they deny external egress after the source reads customer data. The tests of the enforcer run both.

```cedar
permit (principal, action, resource);

// Block changes when integrity is low. GET and HEAD stay available.
forbid (
    principal,
    action in [Action::"http:POST", Action::"http:PUT", Action::"http:PATCH", Action::"http:DELETE"],
    resource
)
when { context.rhodamine.integrity_tier < 128 };

// Block external egress after the workload reads customer data.
forbid (
    principal,
    action,
    resource in GatewayRoute::"external-internet-egress"
)
when {
    context.rhodamine.secrecy_tier > 64 ||
    context.rhodamine.compartments.contains("CustomerPII")
};
```

```rego
package rhodamine

default allow := false

allow if not forbidden

# Block changes when integrity is low. GET and HEAD stay available.
forbidden if {
	input.action in {"http:POST", "http:PUT", "http:PATCH", "http:DELETE"}
	input.context.rhodamine.integrity_tier < 128
}

# Block external egress after the workload reads customer data.
forbidden if {
	input.resource == "external-internet-egress"
	input.context.rhodamine.secrecy_tier > 64
}

forbidden if {
	input.resource == "external-internet-egress"
	"CustomerPII" in input.context.rhodamine.compartments
}
```

| Value | Cedar | Rego |
| :--- | :--- | :--- |
| SPIFFE ID of the source | `principal == Workload::"<id>"` | `input.principal` |
| Method | `action == Action::"http:POST"` | `input.action == "http:POST"` |
| `rhodamine.route` | `resource == GatewayRoute::"<name>"` | `input.resource` |
| Secrecy and integrity | `context.rhodamine.secrecy_tier`, `context.rhodamine.integrity_tier` | `input.context.rhodamine.secrecy_tier`, `input.context.rhodamine.integrity_tier` |
| Names of the compartments | `context.rhodamine.compartments` | `input.context.rhodamine.compartments` |
| Result of a declassifier | `context.rhodamine.declassified` | `input.context.rhodamine.declassified` |

The Cedar principal is empty for a request without an envelope. The enforcer gives no entity hierarchy to Cedar, so `in` finds only an equal entity. The Rego rule is `data.rhodamine.allow`, in Rego v1 syntax.

The method is in upper case. If a header [replaces the method](../concepts/policies.md#conditions-on-the-request), the enforcer evaluates the policies for the method of the request and for each method in the header. The policies must permit all of them. The enforcer denies a request with more than 8 methods, or with a value that is not a method.

If your nodes have different levels of trust, do not use the SPIFFE ID as the only condition. Root on one node is sufficient to sign an envelope with each SPIFFE ID. See [Root on a node](../operations/security.md#root-on-a-node).

Cedar and Rego deny a request that no rule permits. An error in the evaluation of a policy also denies the request.

The enforcer reads the directory every 5 seconds. If a new file is not valid, the last valid policies stay active, `rhodamine_enforcer_policies_valid` becomes 0, and the log has the error. At the start, an empty directory or a policy that is not valid stops the enforcer.

## Check the body of a request

A guard with `mcpTools` or `jsonFields` needs the body of the request. For the enforcer, add this field to the `ExtAuthz` configuration:

```yaml
with_request_body:
  max_request_bytes: 65536
  allow_partial_message: true
```

Set `max_request_bytes` to more than the largest correct request. The wire proxy adds an envelope of about 300 bytes to the `_meta` field of each MCP call. This envelope is for the wire proxy of the server. It has no address, so a gateway does not accept it, and the server cannot use it there. If the body is larger, Envoy sends a part of it. The enforcer then cannot examine the body, and each guard with `mcpTools` or `jsonFields` applies. With `allow_partial_message: false`, Envoy itself answers 413.

The guards with `mcpTools` also apply if the body is not one JSON-RPC message or a batch. The guards with `jsonFields` also apply if the body is not [one JSON document](../concepts/policies.md#fields-of-a-json-body). Both apply if the headers permit [an encoding other than UTF-8](../concepts/policies.md#conditions-on-the-request).

Without `with_request_body`, these guards apply to each request that can have a body. A `GET` or `HEAD` request without `content-length` and without a header that replaces the method counts as a request without a body. An MCP client opens an event stream with such a request. Over HTTP/2, such a request can have a body that the enforcer does not see. Thus always set `with_request_body` for a route with such a guard.

The filter holds the body until it reads all of it. The body must thus fit in the buffer of Envoy. If such a guard denies the request, the upstream can have the headers, but it does not receive a byte of the body. The other guards of the filter decide before the upstream receives the headers.

## Configure the Envoy filter

Build the module:

```sh
cargo build --release --package envoy-filter --target wasm32-wasip1
```

Start the enforcer with `-bundle-token-file`. The enforcer then serves the configuration of the filter on the port 9192. The file has a bearer token that you make. Put the same token in the environment variable `ENFORCER_TOKEN` of Envoy.

Replace the filter `envoy.filters.http.ext_authz` with this one:

```yaml
name: rhodamine
typed_config:
  "@type": type.googleapis.com/envoy.extensions.filters.http.wasm.v3.Wasm
  config:
    configuration:
      "@type": type.googleapis.com/google.protobuf.StringValue
      value: |
        {"cluster": "bundle", "mode": "internal", "sinks": ["prod/ledger/changes"]}
    vm_config:
      runtime: envoy.wasm.runtime.v8
      code:
        local: {filename: /etc/envoy/envoy_filter.wasm}
      environment_variables:
        host_env_keys: [ENFORCER_TOKEN]
```

The cluster `bundle` is the same as the cluster `enforcer` in the example, but with the port 9192 and without `typed_extension_protocol_options`.

| Field | Value |
| :--- | :--- |
| `cluster` | The Envoy cluster of the bundle server. Necessary. |
| `sinks` | A list with the names of the guards |
| `mode` | `internal` (default), `optional`, or `ingress` |
| `external_label` | `secrecy_tier` and `integrity_tier` for the modes `optional` and `ingress`. The default is 0 for both. |

The filter rejects a configuration with an unknown field or without a token. With a static configuration, Envoy then does not start. The filter reads the token one time, so a new token needs a restart of Envoy. Until the restart, the enforcer answers 401, and the last configuration stays active.

The filter has no configuration for a route. Use a different listener or filter chain for routes that need different guards.

## Replay protection

An envelope is valid for 5 seconds before and after the time in its signature. A component accepts each envelope one time and keeps its nonce for 10 to 20 seconds.

| | Scope of the cache | Capacity |
| :--- | :--- | :--- |
| Enforcer | One enforcer process | 1,048,576 envelopes (`-max-nonces`), for about 52,000 requests per second |
| Envoy filter | One Envoy process, with all its workers | 524,288 envelopes, for about 20,000 requests per second |

A component with a full cache denies each new envelope with the reason `replay_cache_full`.

The replicas do not share their caches. A person who copies an envelope can thus use it one time at each replica that has not received it, until it becomes too old. The copy is valid only for the same method, authority, and path. It is valid for a different body, because the envelope does not contain a hash of the body.

The address in the envelope prevents the use of a copy that a different server received. It does not prevent the use of a copy from the network between the client and the gateway. If a person can read this traffic, use TLS with the mode `Originate` or `Intercept` in the policy of the client. The listener of the gateway then needs a certificate, which the example does not show. In the mode `Passthrough`, the proxy cannot add an envelope to TLS of the application.

## Behavior during a failure

| Failure | Enforcer | Envoy filter |
| :--- | :--- | :--- |
| No first configuration | 503 | 503 |
| The enforcer does not answer | Envoy answers 403 | The last configuration stays active |
| No connection to the controller | The last configuration stays active | The last configuration stays active |
| The replay cache is full | 403 | 403 |
| The clock differs by more than 5 seconds | 403 | 403 |

While the last configuration stays active, a change of a policy has no effect. The component also does not learn new node keys. It then denies the envelopes of a new node, and of each node after its next key change.

Monitor these metrics:

* `rhodamine_enforcer_controller_connected` is 0 if the enforcer has no stream to the controller.
* `rhodamine_enforcer_envelope_rejections_total` has the reason of each rejected envelope. `clock` shows a clock problem, and `replay` shows a repeated request or an attack. `destination` shows an attack, or a route without a guard for the [address of the gateway](#address-of-the-gateway).
* `rhodamine_enforcer_guard_violations_total` has the name of the guard and the mode `audit` or `enforce`.
* `sink_filter.bundle_error` in the statistics of Envoy counts each unsuccessful read of the bundle.

The [metrics reference](../reference/metrics.md) has all metrics.

## Protect the path to the sink

A gateway check protects only the requests that pass through the gateway. A client that connects directly to the sink skips the envelope, the guards, and the policies.

* Permit connections to the sink only from the gateway. Use a NetworkPolicy, or mutual TLS with the identity of the gateway.
* Put a guard on the Service of the sink in the policy of each governed pod. The kernel and the wire proxy of the pod apply this guard on the direct path too.
* If the upstream reads the `x-rhodamine-label-*` headers, a direct client can send false ones. Do not enable `-forward-label` before the first rule is in effect.

A person who can change the Envoy configuration, the policies in the cluster, or the policy directory of the enforcer can remove a check. Limit this access with RBAC.

## Related documents

* [Policies](../concepts/policies.md)
* [Context leases](context-leases.md)
* [Declassification](declassification.md)
* [TLS interception](tls-interception.md)
* [Security](../operations/security.md)
