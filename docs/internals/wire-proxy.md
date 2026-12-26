# Wire proxy

This document is for contributors who change the wire proxy, and for security reviewers. It describes the connections, the tunnel, the leases, DNS, and the behavior at a limit or a restart.

These documents continue it:

* [Wire proxy: protocols and declassifiers](wire-proxy-protocols.md) has the TLS modes, the adapter for each protocol, and the exchange with a declassifier.
* [Wire formats](wire-formats.md) and [Envelope](envelope.md) have the bytes.
* [Gateways](gateways.md) has the enforcer and the Envoy filter.

[Architecture](../concepts/architecture.md#path-of-an-http-request) has the overview with sequence diagrams. The code is in `crates/wire`.

## Invariants

The kernel sees packets. It cannot see requests, and it cannot add a label to TCP data. The wire proxy does both. A change of the wire proxy must keep these invariants:

1. The label of data is in the label of the subject before the subject can read the data.
2. The proxy reads the label of a subject after it has the data, and before it sends the data.
3. It finds the pod and the destination of a connection through the socket, and never through an address. DNS over UDP is the only exception.
4. A label does not leave the cluster. The only exception is a broker for which a rule declares the protocol.
5. If a rule, a label, or a key is absent, the proxy denies the request or closes the connection.
6. A pod cannot use the memory, the replay cache, or the event queue of a different pod.

## Placement

One process runs on each node, in the DaemonSet `node`. It is not a part of a pod, but it opens its sockets inside the network namespace of each pod:

```text
node
+------------------------------------------------------------------+
|  wire (one process, network namespace of the node)               |
|    |              |                                              |
|    | setns        | setns                                        |
|    v              v                                              |
|  +-------------------------+   +-------------------------+       |
|  | network namespace, pod A|   | network namespace, pod B|       |
|  |  127.0.0.1:15480  TCP   |   |  127.0.0.1:15480  TCP   |       |
|  |  127.0.0.1:15481  DNS   |   |  127.0.0.1:15481  DNS   |       |
|  |  [::1]:15480, 15481     |   |  [::1]:15480, 15481     |       |
|  |  inbound listeners      |   |  inbound listeners      |       |
|  +-------------------------+   +-------------------------+       |
+------------------------------------------------------------------+
```

A socket stays in the namespace where a process made it. A thread of the proxy enters the namespace, makes the socket, and goes back. If it cannot go back, the process stops, because its next socket would be in the wrong pod.

This is the model of the ambient mode of [Istio](https://istio.io/latest/docs/ambient/architecture/traffic-redirection/). It has these properties:

* A connection to a server has the source address of the pod. NetworkPolicies and the logs of the server do not change.
* The node has no open port for the proxy. A different machine cannot connect to it.
* The programs of the kernel can redirect a connection to a loopback address, because this address is in the namespace of the pod.

The inbound listeners have a random port on loopback. The kernel gives them connections with `sk_lookup`, so the port has no function for a client. See [Inbound connections](datapath-flows.md#inbound-connections). Pods with `hostNetwork` share the listeners in the namespace of the node.

In a [sandbox](datapath-flows.md#border-of-a-sandbox), the listeners have the option `IP_TRANSPARENT`, and their local address is the original destination of the guest. The proxy connects to a guest from `169.254.77.1` or `fd77:6972::1`, and answers a DNS query from the address of the server that the guest selected.

A DNS answer over UDP to a sandbox has at most 1,232 bytes. The proxy sets the flag for a truncated answer in place of a longer one, and the client asks again over TCP. A guest does not get a [fragment](datapath-flows.md#protocols-and-addresses), and some virtual machines drop a frame that is larger than their MTU.

The proxy needs `CAP_SYS_ADMIN` to enter a namespace. This capability also permits access to the pinned maps. [Wire proxy](../operations/security.md#wire-proxy) has the other privileges.

The process has the node keys and the data of all governed pods of the node. An attacker who controls it controls the labels of these pods. The [threat model](threat-model.md) describes this case.

| Alternative | Reason against it |
| :--- | :--- |
| A proxy in each pod | It uses memory in each pod. The application and the proxy also share a namespace and can share volumes, so the keys are nearer to the application. |
| A proxy with sockets in the namespace of the node | Connections have the address of the node, and the proxy has a port that other machines can reach. |

## Identity of a connection

Processes without a policy can be in the same network namespace, for example with `hostNetwork`. An address and a port thus do not show who the client is. The proxy uses the entry that the kernel copied to the accepted socket:

```text
accept(socket):
    entry = proxied[socket]
    if there is no entry: reset the connection
    pod         = the registered pod with entry.cgroup
    destination = entry.address, entry.port       before the redirection
    rules       = entry.rules                     that the kernel used
    process     = entry.cookie                    only in TaskScope
```

Only the programs of the kernel write such an entry, from the socket of the client. A later connection with the same address and port has its own socket, so it cannot get the identity of an earlier one.

For DNS over UDP, one socket of the proxy serves all clients of a pod. The proxy finds the entry with the address and the port of the query. The kernel deletes the entry when the client closes its socket.

An address in the namespace proves nothing in the other direction too. A process can take the port 15480 while the proxy does not run. The [stamp of a packet](datapath-flows.md#stamp-of-a-packet) prevents that this process gets data or gives an answer.

In `TaskScope`, the kernel writes the label of the process for the socket cookie before the proxy can read the data. The kernel gives each cookie to one socket only, so an old label never belongs to a new connection. When a pod ends, the agent deletes its labels. The proxy writes the label of the answer for the same cookie. The reader checks that the label is there. If it is absent, the proxy closes the connection, and the kernel drops the packet. See [TaskScope](datapath-flows.md#taskscope).

## Rules of a connection

The proxy uses the maps of the kernel, so both apply the same rules. It has more information than the kernel, thus more rules can apply:

```text
rules(connection) = rules[policy set, destination]
                  + rules[policy set, selected endpoint]
                  + rules of each DNS name through which the pod found one of these addresses
```

All source labels are joined, and all guards apply. A guard with a condition, for example `httpMethods`, applies only if the request matches it. If the proxy cannot see the request, each condition matches.

The proxy keeps the rules of DNS names for the life of a connection, also after the TTL of the answer. It finds the other rules again when the policy set of the pod or the names of an address change.

### Change of the policy or of an address

A connection can be open for days. For each open connection, a task waits for a new policy set, finds the rules again, and compares them with the present label. A stricter policy thus closes an open connection, also if no data moves. This is the same as in the kernel.

The address of a new pod can arrive at the other nodes after its first connection. If an address becomes the address of a governed pod, the proxy closes its connections without a tunnel. The label of their data is unknown. The application must connect again. A Service has a governed address when it selects a governed pod, also before an endpoint is ready.

## Checks for data

Two objects do the checks for each message and for each opaque connection:

```text
send(data from the subject):                     receive(data for the subject):
    label = present label of the subject             s = source label of the rules
    if a guard does not permit label:                t = last label in the tunnel
        report; if the guard blocks: reset           if s or t changed: subject = subject join s join t
    if label is higher than the label sent:          deliver data
        in a tunnel: send LABEL before the data
        without a tunnel: reset
    send data
```

The sequence on the left is necessary. If the proxy reads the label before the data, a process can read a secret and write it to the connection between the two steps. The data then goes out with a label that is too low.

A pod can have a file open for write in a [volume with a guard](datapath-flows.md#guards-of-volumes). The proxy then also compares the label of the data with the limits of the pod, before and after the join. If the label is over a limit, the proxy does not deliver the data. An HTTP request gets the status 403, a DNS query gets `REFUSED`, and an opaque connection ends.

A message without a tunnel has its label in the header, and the header is gone when a later part of the body arrives. If the label of the subject rises during such a transfer, the proxy cannot correct the header. It resets the message.

Example: an agent uploads a file to `reports.internal`, whose guard has `maxSecrecyTier: 64`. After 10 MiB, a different process of the agent opens a Secret with secrecy 192. The next part of the body, 64 KiB at most, does not satisfy the guard. The proxy resets the connection, and the server gets an incomplete body.

The proxy compares the label again only if the label, the rules, or the policy set changed. A comparison with the last values is sufficient for all other parts.

## Outbound connections

### Protocol

The proxy finds the protocol from the first bytes of the client:

| First bytes | Protocol |
| :--- | :--- |
| Preface of HTTP/2 | HTTP/2 without TLS |
| Request line of HTTP: a method, a target, and `HTTP/` with a version. Empty lines can come before it. | HTTP/1.1 |
| TLS ClientHello | TLS |
| Other bytes, or no result in 64 KiB or in 10 seconds | Opaque |

HTTP servers do not agree about the form of a request line. The proxy thus also finds a line with different spaces, with a space in the target, or with the version in lowercase. It answers with 400 if its own HTTP parser does not accept the line.

If a rule declares `protocol: NATS`, the server speaks first, and the proxy does not wait for the client. If a rule declares `protocol: Kafka`, data that is not TLS goes to the Kafka adapter.

A server can speak first in other protocols too, for example in SMTP. The proxy thus opens the connection to the server before it knows the protocol:

| Server | Start of the connection |
| :--- | :--- |
| Not a governed pod | Immediately |
| Governed pod | After 10 ms without data from the client, because `HELLO` tells if the data is opaque |
| Rule with the TLS mode `Originate` | After the first bytes of the client, because the client speaks HTTP |

This also decreases the time for a client that speaks first. An inbound connection without a tunnel has the same limit of 10 ms before the proxy connects the application.

* A connection is visible to the server and can thus carry information. The proxy opens it early only if the rules for opaque data permit the label. All guards apply to opaque data, so the rules for a request are never stricter. If they do not permit it, the proxy waits for the client.
* An HTTP client can be slow, and a server can fail or send the `SETTINGS` of HTTP/2 before the client speaks. The proxy then waits for the client until 500 ms after the start. Only then does it use the result of the server.
* If the client sends HTTP, the first request can use the early connection to a server that is not a governed pod. In a tunnel, the proxy ends the early connection without data, and the tunnel stays for the next one.

[Wire proxy](../limits.md#wire-proxy) has the effect on a protocol in which the server speaks first.

### Endpoint

The application connects to a Service, and the proxy selects an endpoint of it. If `kube-proxy` did this, the wire proxy could not know which node and which rules the endpoint has.

```text
connect(destination):
    endpoints = ready endpoints of the Service, or the destination itself
    for the first 3 endpoints from a random start:
        check the guards with the rules of this endpoint added
        if the endpoint is a governed pod:  use a tunnel to its node
        else:                               use a plain connection
        if this succeeds in 10 seconds: return the connection
    fail
```

The check comes before the connection, because the server name in a TLS handshake is data too. The added rules stay for the life of the connection. [Addresses of a Service](../limits.md#addresses-of-a-service) has the fields of a Service that thus have no effect.

### Opaque data

The proxy copies the bytes in both directions and does the [checks for data](#checks-for-data) for each part. If one side ends its data, the proxy ends this direction at the other side and continues with the other direction. If an error occurs, it resets both sides, so that no side accepts incomplete data as complete.

### HTTP requests

Each request has its own check, also on a connection with many requests:

```text
request(r from the application):
    lease = lease of the header x-rhodamine-lease, if it is active
    remove all headers x-rhodamine-* and ce-rhodamineflow
    if a guard has a credential for the host:
        remove the credentials of the application      see "Credentials"
    read the body into memory, if its content is necessary for a guard or for an envelope
    label = label(lease)                               see "Leases"
    traffic = method, and the names of the MCP tools
    if a guard does not permit label for this traffic:
        send r to a declassifier, or answer with 403 or 428
    take a connection, or make one with the rules of the endpoint
    label = label(lease)                               the wait can be long
    check the guards again
    if the destination is in the cluster:
        add an envelope (LIVE, label, binding of r, destination)
    if a guard has a credential for the host:
        if the connection has no TLS and no tunnel: 503
        set the credential in the header
    send r; for each part of the body: send(part)

    a = answer of the server
    subject = subject join source label join label of the tunnel
    if a has an envelope: check it with the nonce of r, and join its label; if it is not valid: 502
    remove all headers x-rhodamine-*
    send a; for each part of the body: receive(part)
```

* The proxy reads the body of a request into memory for a CloudEvent to the cluster, and for a declassifier. It also does this for JSON in a `POST` request to the cluster or for a guard with `mcpTools`, and for each body that a guard with `jsonFields` examines. It reads the JSON answer to an MCP or A2A call, and a CloudEvent in an answer from the cluster, in the same way. The limit is 4 MiB. A larger JSON body has unknown tools, so each condition on a tool matches. The proxy compares it with `jsonFields` [while it sends the parts](wire-proxy-protocols.md#fields-of-a-json-body).
* A parser needs about 0.1 s for a body of 3 MiB. If a body has more than 64 KiB, a different thread continues with the other tasks of the thread before the parser starts. Other requests on the same connection thus do not wait. The proxy has 16 more threads for this at most, for all pods together. If more parsers run at the same time, the other tasks of their threads wait.
* The envelope has the address that the application selected, before the selection of the endpoint. The gateway behind this address thus finds its own address.
* A connection to a server belongs to one connection of a client. Two clients never share one, because in a tunnel, one label applies to all data of a connection.
* The proxy sends a request again only if a used or an early connection closed before it took the request. It does all checks again.
* If the proxy starts TLS to the server inside the tunnel, the proxy at the other end sees no headers. The frames `HELLO` and `LABEL` carry the label in this case, and the envelope for the server has a signature. The tunnel gets the label of the request before the handshake, because the application selects the server name.

[Credentials](wire-proxy-protocols.md#credentials) has the conditions for a credential.

An application can send two envelopes or two values of `Host` to confuse a receiver. The proxy removes all envelopes of the application. It permits one `Host`, which must be equal to the target of the request.

## Inbound connections

The kernel gives a connection to the listener of the wire proxy in two cases: its source is a governed pod, or the receiving pod is in `ContextLeaseScope`. In all other cases, the application gets the connection directly, with the source label of the rule. A server behind a gateway without a policy thus gets no label of a request, unless it is in `ContextLeaseScope`.

```text
accept(socket, client address):
    if the connection came directly to the listener: reset
    if the client is a governed pod:
        the first bytes must start a tunnel in 3 seconds; if not: event no_tunnel, reset
    if the first bytes start a tunnel:
        for each connection in it:
            read HELLO; check the node of the key    see "Tunnel"
            serve HTTP or opaque data, as HELLO tells
    else:
        find the protocol; serve HTTP or opaque data

serve opaque data:
    if the first line of the client is a request line of HTTP: event opaque_http, reset
    copy the bytes in both directions
```

A tunnel is mandatory for a governed client. If the proxy accepted a plain connection, the data would come without a label. A plain connection occurs in the first seconds of a new server pod. The node of the client does not know yet that this pod is governed. The client must then connect again. The opposite case is in [Client that is new](#client-that-is-new).

A client controls when its first bytes arrive, and the proxy of the client controls `HELLO`. Data can thus be opaque although it is HTTP. The application would then get a request with false `x-rhodamine-*` headers and without a lease. The proxy thus looks for a request line in opaque data too, and resets the connection before the application gets the end of this line. This has no time limit. It does not delay other data. Other protocols do not start with such a line.

For HTTP, the proxy does these steps for each request:

1. It removes the reserved headers of the request, and starts a lease in `ContextLeaseScope`.
2. It checks the envelope in the header, and joins its label. In a tunnel, an absent or an invalid envelope gives the status 403.
3. If it reads the body into memory, it joins the label of the tunnel again after the last byte. The client can read a secret while it sends the body.
4. It checks the envelopes in the body of a CloudEvent, an MCP call, or an A2A call.
5. It adds the address of the client to `x-forwarded-for`, removes other forms of this name such as `x_forwarded_for`, and sends the request to the application. The application sees the address of its own pod as the client. In a sandbox, it sees `169.254.77.1` or `fd77:6972::1`.
6. It reads the label again after the response arrives, checks the guards for the client, and adds an envelope with the usage `RESPONSE`.

The guard for a response is the guard for the client address. A server that read a secret can thus not send it to a client with a low guard.

If the application closes its connection, the proxy completes the open requests and closes the connection of the client. A pod that ends loses its network a short time later. A client that keeps its connection would then send the next request to a pod that is gone, and wait for the answer.

## Tunnel

Two wire proxies use one TLS 1.3 connection between a client pod and an endpoint. [Tunnel](wire-formats.md#tunnel) has the parameters and the frames.

### Authentication

The certificate of each side is the raw public key of its node. A side accepts it if the key ring has this key as a live key that has not ended. This is not sufficient, because each node has such a key. Both sides thus compare the node of the key with the node of the address:

```text
client:  node(key of the server) == node(address of the endpoint)
server:  node(key of the client) == node(source address of the connection)
```

An attacker with the key of one node can thus speak only for the pods of this node. No certificate authority exists, because the controller already gives each node the keys of all others.

The proxies use no session tickets and no early data. A resumed session shows that a side was authentic before, and not that it has the key now. Early data has no protection against replay.

The only group for the key exchange is X25519MLKEM768. An attacker can record a tunnel now and read it later with a quantum computer, if the group is only X25519. The proxies of all nodes have the same software, so no second group is necessary.

### One connection after the other

A TLS handshake needs one more round trip and most of the CPU time of a short connection. The client proxy thus uses a tunnel again:

```mermaid
stateDiagram-v2
    [*] --> Open: TLS handshake, HELLO
    Open --> Idle: END from both sides
    Open --> [*]: error, reset, or no END
    Idle --> Open: same pod, same endpoint, age below 60 s, new HELLO
    Idle --> [*]: 10 to 20 s without a connection
```

A tunnel carries one connection of the application at a time. Each connection has its own `HELLO`, its own label, and its own connection to the server. The labels of two connections thus do not mix. The server sees each of them as a new connection.

At each `HELLO`, both sides do the check of the key and of the address again. If it fails at the client, the client makes a new tunnel. If it fails at the server, the server closes the tunnel, and the connection fails. The client also requires these conditions:

* The key ring still has the key of the server, and the endpoint is still on this node.
* The tunnel is not older than 60 seconds. Some CNIs apply a NetworkPolicy only when a TCP connection starts. Without this limit, a new policy would then never apply to a tunnel that is always in use.
* The server sent nothing after the last `END`.
* If the tunnel was idle for more than 1 second, the server answers the `HELLO` in 1 second before data goes out. A node can stop without a message, and TCP finds this only after minutes. If there is no answer, the proxy makes a new tunnel.

The proxy never keeps a tunnel after an error, after a reset, or while it stops. Each pod has 64 idle tunnels at most, and each one uses 32 KiB of its memory. A server closes an idle tunnel after 30 seconds, which is longer than the time of the client. The server thus does not close a tunnel that the client starts to use.

[Network policies](../operations/security.md#network-policies) describes the effect on a NetworkPolicy that changes during these 60 seconds.

### Client that is new

The address of a new pod can arrive at the other nodes after its first connection. The kernel of the server node then does not know that the client is a governed pod. It gives the connection to the application, and not to the wire proxy. The application gets the first message of the TLS handshake. This message contains no data of the client.

An application that is not a wire proxy closes such a connection, or sends an answer that is not TLS. The client proxy then tries again:

```text
wait = 100 ms
repeat:
    connect to the endpoints                     see "Endpoint"
    if a tunnel starts: return it
    if the last endpoint is not a governed pod, or the error is a different one: fail
    if wait > 1.6 s: fail
    sleep(wait); wait = 2 * wait
```

The waits are 100, 200, 400, 800, and 1,600 ms, thus about 3 seconds together. The client proxy checks the guards again before each connection. A wire proxy that refuses a connection resets it or sends a TLS alert. The client proxy does not try again after such an answer. If the application sends nothing, the connection fails after 10 seconds.

The server proxy can also get a tunnel before the address arrives, for example in `ContextLeaseScope`, where the kernel gives it all connections. The proxy then cannot compare the node of the key with the node of the address. It waits for the address, 10 seconds at most together with the handshake. If the address is unknown after this time, or belongs to a different node, it denies the tunnel. It gives no data to the application before the check. The proxy waits only at the start of a tunnel. If the check fails at a later `HELLO`, it denies the connection immediately.

## Leases

In `ContextLeaseScope`, each inbound HTTP request is a subject. [Context leases](../guides/context-leases.md) describes the use, and [Label algorithms](../concepts/label-algorithms.md#high-water-mark-for-leases) has the high-water mark and its proof.

```text
request arrives:
    id = 16 random bytes, as 32 hexadecimal digits
    lease[id].label = bottom
    lease[id].high_water_mark = join of the labels of all active leases
    send the request to the application with x-rhodamine-lease: id

data with label s arrives for lease k:
    lease[k].label = lease[k].label join s
    for each other active lease j: lease[j].high_water_mark = lease[j].high_water_mark join s

label(k) for a request or a response of lease k:
    strict:  direct label of the pod join lease[k].label join lease[k].high_water_mark
    else:    direct label of the pod join lease[k].label

the response ends, or its connection closes:
    the lease ends; no new request can use it
```

* The ID is random, because it is the only proof that a request belongs to a lease. An application that sends the ID of a different active lease gets the label of that lease. [Attacks on the process](../guides/context-leases.md#attacks-on-the-process) describes the limits.
* A request without an active lease has the label of the pod, which is the join of all leases. A lost header thus gives a higher label and not a lower one.
* A lease ends for new requests with its response. An outbound request that started before keeps the lease until it ends, so its answer still raises the label.
* A label of a lease also joins the label of the pod. The kernel uses the label of the pod for traffic that the proxy does not carry.

Some input has no lease: DNS answers, files, answers to requests without a lease, and data on opaque connections. It joins the direct label of the pod, and thus each lease. See [Memory of a label](datapath.md#memory-of-a-label).

Only the proxy knows the lease. The kernel thus redirects each TCP connection with a rule to the proxy in this scope, and does not apply the guards itself.

## DNS

The kernel sends all traffic to port 53 of a governed pod to the proxy, over UDP and TCP. DNS is a channel for data: a query for `<secret>.attacker.example` arrives at the server of the attacker, also if the resolver is in the cluster.

### Query

```text
query(q from the subject):
    if q has more than one question, a class other than IN, or a type AXFR or IXFR: REFUSED
    if the operation is not QUERY: NOTIMP
    fixed = the type is A, AAAA, or HTTPS, and a guard has the exact name
    if the name is not inside the cluster domain, and not fixed:
        check the guards of 0.0.0.0/0; if not permitted: REFUSED
    check the guards of each matching DNS name and of the resolver; if not permitted: REFUSED
    if fixed: make a new query with the name in lower case, a new ID, and no other data of q
    else: make a new query message from the question only
    send it to the resolver that the pod selected
```

A new message is necessary because a client can put data into other parts of its message, for example into EDNS options. A name with a dot, a backslash, or a character that is not printable inside a label is refused. Two programs could read such a name differently.

The pod selects no bit of a `fixed` query, and its answer gets the ID and the question of `q` again. The proxy resolves the same name each 30 seconds, so the query tells the owner of the name nothing new. The [time and the number of these queries](../limits.md#dns) stay visible. A name with a wildcard is never `fixed`, because the pod could select the labels in place of the wildcard.

The reverse name of an internal address is inside the cluster domain. Each other reverse name is outside.

If the resolver is a governed pod, each query uses one connection with TCP in a tunnel. The proxy of the resolver has no place for a label in a UDP packet.

### Answer

```text
answer(a for the query q, to the subject):
    if the ID or the question of a is different from q: ignore a
    names = the queried name, and each alias of its CNAME chain (32 at most)
    keep only the addresses that belong to these names
    if a DNS rule matches one of the names:
        for each address in a: write the rule to fqdn_rules, for each policy set that has it
        if there is no space: SERVFAIL
    if the name is outside the cluster domain, and a has a data record or q asks for a control record:
        direct label = direct label join source label of 0.0.0.0/0 join source of each matching rule
    send a to the client
```

The rule is in the kernel before the application knows the address. The first packet of the application thus gets the rule. [Rules from DNS answers](datapath.md#rules-from-dns-answers) has the lookup in the kernel.

Addresses, aliases, and the control records of DNS (`SOA`, `NS`, `OPT`, and those of DNSSEC) are not data records. Each other record is one, for example `TXT`. An external party controls its content, so it has the label of external data. The records `SVCB` and `HTTPS` can contain addresses, and the proxy also writes rules for these.

An external party also controls the names in an alias and in a control record. A usual answer for an address has these records: a `CNAME` before the address, or a `SOA` if the name has no IPv6 address. A resolver uses these names only to find the address. If they were data records, each external name would lower the integrity of the pod. A query for the type of an alias or a control record, or for `ANY`, asks for the content of these records. All records of its answer are thus data.

### Life of a rule

* A rule stays for the TTL of the answer, 1 hour at most, and 60 seconds more. The proxy looks for old rules each 10 seconds.
* An open connection keeps its rules after that time, in the kernel and in the proxy.
* If two names have the same address, both rules apply to it. The source labels are joined, and both guards must permit the data. An attacker who points a permitted name to the address of a denied one thus gets the rules of both.
* Before a new policy set becomes active, the proxy copies the names of the old set to it. A pod does not have to ask again.

Each policy set can have 16,384 rules from DNS answers. An address uses one rule for each port and protocol. The queries of pods use half of this number at most. A pod that asks for many names thus cannot stop the names of the policy.

An application can also connect to an address without a query. The proxy thus resolves each exact name in a policy each 30 seconds. This is not possible for a pattern with a wildcard, because no query gives all names. [DNS names and CIDR blocks](../concepts/policies.md#dns-names-and-cidr-blocks) tells which one to use for a source of secrets.

[DNS](../limits.md#dns) has the limits, for example DNS over HTTPS.

## Memory and backpressure

The proxy has no buffer that increases with the amount of data. If the receiver of a stream is slow, the proxy stops to read from the sender, and TCP or HTTP/2 slows it.

Each pod has a memory limit (`wire.podMemoryMiB`, 512 MiB by default). The proxy reserves a fixed value for each object before it makes it:

| Object | Reserved memory |
| :--- | :--- |
| Connection | 128 KiB |
| Stream of HTTP/2 | 384 KiB |
| Body in memory | Two times its size |
| Idle tunnel | 32 KiB |
| Batch of Kafka records, message of NATS | Its size without compression |

If the reservation fails, the proxy refuses the connection, or answers with the status 503. The other pods of the node have their own limits. A fixed value is not exact, and [Wire proxy](../limits.md#wire-proxy) has the measured difference.

These limits prevent that one message uses all resources:

| Limit | Value |
| :--- | :--- |
| Headers of an HTTP message | 64 KiB, in 60 seconds |
| Body that the proxy reads into memory | 4 MiB |
| Requests at the same time on one HTTP/2 connection | 1,024 |
| Envelopes in one body | 4,096 |
| More threads because of large bodies, for all pods together | 16 |
| DNS queries at the same time, for each pod | 512 |
| Nonces of one source workload in the replay cache | 131,072 in 10 to 20 seconds |

The replay cache has one part for each source workload. A workload that sends many requests through a gateway thus cannot stop the requests of a different one.

## Violations and events

A guard has the mode `Audit` or `Enforce`. A violation of an audit guard gives an event, and the data continues. If more than one guard has a violation, one guard with `Enforce` is sufficient to stop the data.

An application gets an error that it can read, if the protocol permits one:

| Protocol | Result of a violation |
| :--- | :--- |
| HTTP, before the response starts | Status 403, or 428 with the URI of a declassifier, and a body `application/problem+json` ([RFC 9457](https://www.rfc-editor.org/rfc/rfc9457)) |
| HTTP, during a body | Reset of the stream |
| DNS | `REFUSED` |
| Kafka, NATS, opaque data | Reset of the connection |

The body of the answer has the name of the guard and not the label. The event for the operator has both.

The agent gets the events through a queue with space for 8,192 events, and for 1,024 events of one pod. If there is no space, the proxy counts the lost event and continues. An event thus never stops the traffic. A receipt is different: without space for it, the declassification fails. [Events](../reference/events.md) has the kinds, and [Events and receipts](control-plane.md#events-and-receipts) has the path to the operator.

An event contains no part of a body and no value of a header. A name or a path in it has 1 KiB at most.

## Restart

The process stores nothing on a disk. A restart has these effects:

| State | After the restart |
| :--- | :--- |
| Connections | The old process completes the open requests while it accepts new connections. It then closes its listeners and completes the new requests. After 25 seconds (`wire.drainSeconds`), it resets the rest. |
| Leases | They are gone. A request with an old ID has the label of the pod. |
| Labels of the pods | They are in the maps of the kernel, so no label is lost. |
| Node keys | The process makes new keys. It uses them when the other nodes can know them. |
| Rules from DNS | They are in the map `fqdn_rules`, and the new process continues with them. |
| Replay cache | It is empty. If the new process gets a copy of an envelope from a gateway in the 5 seconds of its validity, it accepts it. |

The proxy writes the present time to the map `heartbeat` each second. If the value is old, the kernel denies the connections that need the proxy, or permits them with `FailOpenWithAlert`. See [Failure mode](../concepts/policies.md#failure-mode). The process writes this value until it closes its listeners.

Each connection belongs to a generation, which has a token that asks the connection to end and a counter. At `SIGTERM`, `Node::shutdown` replaces the generation, cancels the token of the old one, and waits until its counter is 0. New connections belong to the new generation, so they keep their tunnels and their HTTP connections. A connection gets the token and increases the counter under one lock. The drain thus waits for each connection that has the old token. The object `Remote` holds both, and it exists as long as the connection. A tunnel that waits for a connection thus does not delay the drain.

Each DNS query also has a `Remote`. When the listeners stop, the UDP socket connects to its own address. The kernel then refuses new queries, but keeps the queries that wait in the socket. The proxy answers these and all open queries before it closes the socket. Many clients wait 5 seconds before they send a lost query again, so a lost query costs more than a refused one.

The process is ready when it has the complete configuration and the key ring has its own keys. [Life of a node key](control-plane.md#life-of-a-node-key) describes the wait. [Drain of the wire proxy](../operations/upgrade.md#drain-of-the-wire-proxy) describes an update.

If the agent makes a map again with a new layout, the proxy sees the mark in slot 0 of `labels`. It opens the new maps, marks its listeners again, and closes all connections, because their labels are in the old map.

## Related documents

* [Kernel datapath: programs and flows](datapath-flows.md): the redirection of a connection.
* [Interface to the wire proxy](control-plane.md#interface-to-the-wire-proxy): the configuration from the agent.
* [Limits](../limits.md): what the proxy does not protect.
* [Design decisions](design-decisions.md): the reasons for the structure of the system.
