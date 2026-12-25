# TLS interception

A guard with `httpMethods`, `mcpTools`, `jsonFields`, `credential`, or `RedirectToDeclassifier` needs the content of a request. If the application uses HTTPS, the wire proxy sees only encrypted data, and each guard of the destination applies to all requests. The field `tls.mode` lets the proxy read these requests.

## Select the mode

Set `tls.mode` in the target of a guard, or in the match of a source:

```yaml
apiVersion: rhodamine.isochore.github.io/v1alpha1
kind: FlowLatticePolicy
metadata:
  name: github
  namespace: agents
spec:
  workloadSelector:
    matchLabels:
      app: coding-agent
  sinkGuards:
    - name: github-write
      target:
        dnsPatterns: [api.github.com]
        ports: [443]
        httpMethods: [POST, PUT, PATCH, DELETE]
        tls:
          mode: Intercept
      bounds:
        maxSecrecyTier: 64
        minIntegrityTier: 0
```

| Mode | Function of the wire proxy | Change to the application |
| :--- | :--- | :--- |
| `Passthrough` (default) | It sends the TLS data of the application to the server and does not read it. | None |
| `Originate` | It reads plain HTTP from the application and sends it to the server in TLS. | The application must use `http://` and the TLS port. |
| `Intercept` | It ends the TLS connection of the application with its own certificate. It reads the data and sends it to the server in a second TLS connection. | The application must trust the interception CA. |

Use `Passthrough` if no guard of the destination has a condition on the request. If a guard has one and you can change the URL in the application, use `Originate`, because it needs no CA on the nodes. Use `Intercept` for the other applications.

The mode applies to all connections to the selected addresses and ports. If more than one source or guard selects the same address, one `tls.mode` is sufficient. If they set `Originate` and `Intercept`, both modes apply: the proxy adds TLS to plain HTTP and reads the TLS that the application starts. `Passthrough` has no effect if a different source or guard sets one of these modes.

The mode `Originate` is not valid together with `protocol`. A destination with `Originate` always fails closed, also if its guard has `failureMode: FailOpenWithAlert`, because the kernel cannot add TLS.

### Data that the guards can see

| Data from the application | `Passthrough` | `Originate` | `Intercept` |
| :--- | :--- | :--- | :--- |
| HTTPS | Opaque | Opaque | Requests |
| Plain HTTP | Requests | Requests. The server gets TLS. | Requests |
| Kafka in TLS, with `protocol: Kafka` | Opaque | Not valid | Records |
| Different protocol in TLS | Opaque | Opaque | Opaque |
| Different protocol in plain text | Opaque | Refused | Opaque |
| QUIC and HTTP/3 | Opaque | Opaque | Opaque |

For requests, the proxy compares the HTTP method and the MCP tools with the conditions of each guard. If a guard does not accept a request, the application gets the status 403 with the names of the guards.

For opaque data, these rules apply:

* Each guard of the destination applies, as if each condition matched. A guard on `POST` thus also stops a `GET` request.
* If a guard does not accept the label, the connection fails. There is no HTTP status.
* A guard with `RedirectToDeclassifier` stops the connection, because the proxy cannot send opaque data to a declassifier.
* In `ContextLeaseScope`, the connection has the label of the pod, and not the label of a lease.

A WebSocket or `CONNECT` request is opaque in each mode. The labels of the sources join the label of the pod in each mode.

## Originate

The application connects to the TLS port with plain HTTP:

```sh
curl http://api.github.com:443/zen
```

The proxy uses the same address and the same port. The host in the request is the name for TLS, so the certificate of the server must have this name. If the server answers with a redirect to `https://`, the application starts TLS itself, and that connection is opaque.

The proxy sends the data of a TCP connection only in TLS, and refuses data that it cannot send in this way:

| Data from the application | Result |
| :--- | :--- |
| HTTP request without a host | Status 400 |
| Plain text that is not HTTP, also if a different source or guard sets `protocol` for the same address | The proxy resets the connection. |
| TLS that the application starts | The connection is opaque, as with `Passthrough`. The proxy examines only the first message of TLS. |

The mode does not apply to UDP packets and to DNS queries. They do not get TLS.

If the server is a Service, select it with `kubernetesService`. If you select only the address of an endpoint with a CIDR block, the proxy finds the rule when it connects to the endpoint. The first request on a connection can then fail with the status 403.

A rule with a DNS name applies only to the addresses in the DNS answers. If the application uses an address that is not in them, the proxy does not add TLS. See [Open connections and DNS names](../limits.md#open-connections-and-dns-names).

### Add the mode to a policy that is in use

After the change, the proxy sends no more plain text on the connections that go through it. It closes an open connection to the server at the latest when there is new data. The next HTTP request of the application goes to the server in TLS.

> [!WARNING]
> Start the pods again after you add `Originate`. A connection does not go through the proxy if no rule needed the proxy when the application opened it. Such a connection stays open after the change, and its data continues to go to the server in plain text. All guards still apply to it.

## Intercept

The proxy makes a certificate for the server name that the client sends. If the client sends no server name, the certificate has the address of the destination. It has this name only as a subject alternative name, and it is valid for 24 hours. The signer is the interception CA.

The proxy supports TLS 1.2 and TLS 1.3 on both connections. It verifies the certificate of the server for the same name before it sends data. The application does not see the certificate of the server.

### Get the interception CA

The controller makes the CA when the first policy with `Intercept` exists. It writes the certificate to the ConfigMap `rhodamine-interception-ca`, with the key `ca.crt`, in each namespace that has such a policy. The file can contain two certificates during a [rotation](#rotation-of-the-ca). An application must trust all of them.

The controller deletes the ConfigMap when no policy of the namespace has the mode. Remove the volume from the pods first, or a new pod cannot start.

Mount the ConfigMap as a directory. A mount with `subPath` does not get the new CA after a rotation.

### Trust the CA

An application usually connects also to servers that the proxy does not intercept. It must then trust the public root certificates and the interception CA. This pod makes a file with both:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: coding-agent
  namespace: agents
  labels:
    app: coding-agent
spec:
  initContainers:
    - name: trust
      image: alpine:3.23
      command:
        - sh
        - -ec
        - cat /etc/ssl/certs/ca-certificates.crt /etc/rhodamine/interception/ca.crt > /etc/rhodamine/trust/ca.crt
      volumeMounts:
        - name: interception
          mountPath: /etc/rhodamine/interception
          readOnly: true
        - name: trust
          mountPath: /etc/rhodamine/trust
  containers:
    - name: agent
      image: agent:1.0
      env:
        - name: SSL_CERT_FILE
          value: /etc/rhodamine/trust/ca.crt
        - name: CURL_CA_BUNDLE
          value: /etc/rhodamine/trust/ca.crt
        - name: NODE_EXTRA_CA_CERTS
          value: /etc/rhodamine/trust/ca.crt
      volumeMounts:
        - name: trust
          mountPath: /etc/rhodamine/trust
          readOnly: true
  volumes:
    - name: interception
      configMap:
        name: rhodamine-interception-ca
    - name: trust
      emptyDir: {}
```

The three variables are for different clients:

| Variable | Clients |
| :--- | :--- |
| `SSL_CERT_FILE` | OpenSSL, Go on Linux, and Python with `ssl`, `urllib`, or `httpx` |
| `CURL_CA_BUNDLE` | curl, and Python with `requests` |
| `NODE_EXTRA_CA_CERTS` | Node.js |

These examples operate with curl 7.88 and 8.24, OpenSSL 3.0, Go 1.26, Node.js 24, and Python 3.14 with `requests` 2.34 and `httpx` 0.29. A library with its own list of root certificates can need a different setting.

If an application connects only to servers that the proxy intercepts, you can remove the init container and use the file of the ConfigMap directly.

### Trust the CA in Java

Java reads a trust store and not a PEM file. `keytool` imports only the first certificate of a file, so this init container divides the file:

```yaml
initContainers:
  - name: trust
    image: eclipse-temurin:25-jre
    command:
      - sh
      - -ec
      - |
        cd /etc/rhodamine/trust
        cp "$JAVA_HOME/lib/security/cacerts" cacerts
        csplit -s -z -f interception- /etc/rhodamine/interception/ca.crt '/BEGIN CERTIFICATE/' '{*}'
        for file in interception-*; do
          keytool -importcert -noprompt -keystore cacerts -storepass changeit -alias "$file" -file "$file"
        done
    volumeMounts:
      - name: interception
        mountPath: /etc/rhodamine/interception
        readOnly: true
      - name: trust
        mountPath: /etc/rhodamine/trust
```

Use the same volumes as in the first example. Set this variable in the container of the application:

```yaml
env:
  - name: JAVA_TOOL_OPTIONS
    value: -Djavax.net.ssl.trustStore=/etc/rhodamine/trust/cacerts -Djavax.net.ssl.trustStorePassword=changeit
```

This example operates with Eclipse Temurin 25. The trust store contains only public certificates, so its password is not a secret.

### Examine the result

Run this command in the container of the application:

```sh
curl -sv -o /dev/null https://api.github.com/ 2>&1 | grep issuer
```

If the proxy intercepts the connection and curl trusts the CA, the output shows this issuer:

```text
*   issuer: O=Rhodamine; CN=Rhodamine interception CA
```

## Certificates of the servers

With `Originate` and `Intercept`, the wire proxy verifies the server and not the application. It trusts the public root certificates of its image, which are in `/etc/ssl/certs/ca-certificates.crt`. The settings of the application have no effect on this.

If the proxy does not accept the certificate, an HTTP client gets the status 502 with the detail `the upstream is not available`. A different client gets a closed connection. The log of the proxy has the warning `the certificate of the server is not trusted` with the name of the pod and the address of the server. The field `reason` is `unknown_issuer`, `expired`, `different_name`, or `other`.

### Add a private CA

If a server has a certificate from a private CA, give this CA to the wire proxy:

1. Make a ConfigMap with the PEM certificates in the namespace of Rhodamine:

   ```sh
   kubectl create configmap private-roots --namespace rhodamine-system --from-file=company.crt
   ```

2. Set the name of the ConfigMap in your Helm values, and [upgrade](../operations/upgrade.md#do-the-upgrade) the release:

   ```yaml
   wire:
     rootsConfigMap: private-roots
   ```

The proxy trusts these certificates in addition to the public root certificates. It reads each key of the ConfigMap as a file.

The proxy reads the files only at its start. After a change of the ConfigMap, start the DaemonSet again. This ends the connections through the proxy on each node, after `wire.drainSeconds` at most:

```sh
kubectl rollout restart daemonset/node --namespace rhodamine-system
```

If the proxy cannot read a file or the directory, it writes the warning `root certificates not loaded` and continues with the other certificates.

> [!IMPORTANT]
> The proxy trusts a private CA for each server name and for all pods of the node. Add only a CA whose key has the same protection as your public certificates.

## Traffic that does not operate

| Traffic | Result | What to do |
| :--- | :--- | :--- |
| An application that pins the certificate or the key of the server | With `Intercept`, the application rejects the certificate of the proxy. | Use `Passthrough`, or remove the pin. |
| Client certificates (mTLS) | The proxy does not ask the application for a certificate, and it sends none to the server. A server that requires one rejects the connection. | Use `Passthrough`. |
| A client that offers only ALPN values other than `h2` and `http/1.1`, for example `mqtt` | With `Intercept`, the TLS handshake fails with the alert `no_application_protocol`. A client without ALPN operates. | Use `Passthrough`. |
| TLS that starts after plain text (STARTTLS), for example in PostgreSQL and SMTP | `Intercept` has no effect, and the connection is opaque. | Give the guards bounds that are correct for all data to this server. |
| QUIC and HTTP/3 | They use UDP, which does not go through the proxy. The kernel applies all guards of the destination to the packets. | Disable HTTP/3 in the client. |
| TLS 1.1 and earlier | With `Intercept`, the handshake fails. | Use a client with TLS 1.2 or later. |
| A server certificate without a subject alternative name | With `Originate` and `Intercept`, the proxy rejects the server. | Make a new certificate. |

## Rotation of the CA

The controller replaces the CA without your action:

| Time after the creation of a CA | Event |
| ---: | :--- |
| 243 days | The controller makes the next CA and adds it to the ConfigMap. The old CA continues to sign. |
| 304 days | The wire proxies sign with the next CA. |
| 365 days | The old CA ends, and the controller removes it from the ConfigMap. |

The kubelet updates a mounted ConfigMap in a running pod. Many clients do not read the file again: Go, Node.js, and `urllib` and the `httpx` client in Python keep the certificates that they read first. The file that an init container makes also stays the same until you replace the pod. Such an application rejects the certificates of the proxy when the next CA starts to sign.

A new CA is in the ConfigMap for about 61 days before it signs. Start the application again at least one time in each 60 days:

```sh
kubectl rollout restart deployment/coding-agent --namespace agents
```

A restart of only the container is not sufficient for the init containers in this guide, because Kubernetes does not run them again.

If you delete the Secret `interception-ca` after a disclosure of the key, the new CA signs immediately. All applications that have only the old CA then fail until you start them again. See [Replace a key after a disclosure](../operations/security.md#replace-a-key-after-a-disclosure).

## Risk of the CA key

A person who has the key of the interception CA can make a certificate for each server name. Each application that trusts the CA accepts it. With access to the network path, this person can read and change the traffic of the application, also to servers that no policy selects.

The cluster has one interception CA. Its key is in these locations:

* the Secret `interception-ca` in the namespace of Rhodamine
* each node that has a pod with the mode `Intercept` in one of its policies

Root on one of these nodes is thus sufficient to get the key for the full cluster. The proxy on the node also has the decrypted data in its memory.

These steps decrease the risk:

* Use `Originate` or `Passthrough` where it is possible. These modes do not send the key to a node.
* Put the CA only in the pods that need it. Do not add it to an image or to the trust store of a node.
* Run the pods with this mode on their own nodes, and do not run code that you do not trust there.
* Limit the access to Secrets in the namespace of Rhodamine.

[Security](../operations/security.md#root-on-a-node) has the other effects of an attack on a node.

## Related documents

* [Policies](../concepts/policies.md)
* [Context leases](context-leases.md)
* [APIs of language models](model-apis.md)
* [Events and storage](events-and-storage.md)
* [Declassification](declassification.md)
* [Security](../operations/security.md)
* [Limits](../limits.md)
