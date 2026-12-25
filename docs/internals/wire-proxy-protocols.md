# Wire proxy: protocols and declassifiers

This document continues [Wire proxy](wire-proxy.md). It describes the TLS modes, what the proxy reads in each protocol, and the exchange with a declassifier. It is for contributors who add or change an adapter, and for security reviewers.

[Envelope](envelope.md#place-in-each-protocol) has the bytes of an envelope in each protocol.

## Properties of an adapter

An adapter reads a protocol for two reasons: a label can belong to one message in place of a connection, and a guard can use the content of a message. These rules apply to each adapter:

* If it cannot read a message, it must not deliver the message as if it had no label. It drops the message, resets the connection, or treats the data as opaque.
* It removes each envelope that an application wrote, also in a place where only a careless parser would find it.
* It does not change the other bytes of a message, or it changes them only in a form that the protocol permits.
* It has a limit for each value that the sender selects, before it reserves memory.
* If two parsers can read a message in different ways, it refuses the message.

This table shows the precision of a label in each protocol:

| Protocol | Selected by | Label belongs to | Guards can use |
| :--- | :--- | :--- | :--- |
| HTTP/1.1, HTTP/2, gRPC | First bytes | One request, one response | Method, MCP tools |
| MCP, A2A | JSON-RPC in an HTTP body | One call, one result | Method, MCP tools |
| CloudEvents over HTTP | Headers of the request or the response | One event | Method |
| Kafka | `protocol: Kafka` in the rule | One record | Topic only in events |
| NATS | `protocol: NATS` in the rule | One message | Subject only in events |
| All other TCP | No other result | One connection | None. Each condition matches. |

Kafka and NATS need a declaration for two reasons. The first bytes of Kafka have no fixed text. In NATS, the server speaks first. A wrong result would also be a security fault, because an application selects its first bytes.

## TLS modes

The proxy cannot read TLS that the application starts. A program at a TLS library in the process of the application could read the data. It does not help here, because an attacker who controls the process can use a different TLS library. `tls.mode` in a rule thus selects one of three behaviors:

| Mode | Client side | Server side | Guards see |
| :--- | :--- | :--- | :--- |
| `Passthrough` (default) | TLS of the application | The same bytes | Nothing. Each condition matches. |
| `Originate` | Plain HTTP | TLS of the proxy | The request |
| `Intercept` | TLS with a certificate of the interception CA | TLS of the proxy | The request |

In `Originate` and `Intercept`, the proxy checks the certificate of the server with the root certificates in its image. The application thus cannot disable this check. In `Passthrough`, the application makes the check.

If the server is a governed pod, this TLS goes through the [tunnel](wire-proxy.md#tunnel). The label of the request goes before the TLS handshake. A server that reads the server name and then closes the connection thus has the label too.

`Originate` has these properties:

* The proxy never makes a connection without TLS to the server. If the handshake fails, the request fails.
* It refuses plain data that is not HTTP.
* If the application starts TLS itself, the data is opaque.
* A connection that was open before the policy, and that did not go through the proxy, stays plain. The kernel applies the guards to it, but it cannot add TLS.

`Intercept` needs the private key of the interception CA on the node. The controller gives this key only to nodes with a pod that uses the mode. The proxy makes a certificate for the server name of the client, or for the address if there is no name. A certificate is valid for 24 hours, and the proxy makes a new one after 12 hours. It keeps 1,024 certificates. After the handshake, the proxy looks for the protocol again. Kafka in TLS is thus possible.

[TLS interception](../guides/tls-interception.md) has the configuration and the limits.

## HTTP

The proxy reads each request and writes a new one. It thus controls the framing of the message, and the server cannot read a second request where the proxy saw a body.

| Part of the request | What the proxy does |
| :--- | :--- |
| `Host` and target | Permits one `Host`, and makes it equal to the target. Refuses a target with user information, or with a scheme other than HTTP. |
| Headers for one connection, and the headers that `Connection` names | Removes them. `te: trailers` stays for gRPC. |
| `Upgrade` with `h2c` | Removes it, because the proxy could not read the connection after it. |
| Other `Upgrade`, `CONNECT` | Applies the guards for opaque data. After status 101 or 200, it copies the bytes with the checks for each part. |
| Headers `x-rhodamine-*`, `ce-rhodamineflow` | Removes them after it reads the lease, in each [form of the name](gateways.md#names-of-headers). |
| `x-http-method-override`, `x-http-method`, `x-method-override` | Uses each item of these values as an additional method for `httpMethods`, because many frameworks obey them. See [Conditions of a guard](gateways.md#conditions-of-a-guard). |
| Trailers | Removes the names `x-rhodamine-*` and sends the others |
| Headers with a key or a password | Removes them if a guard has a [credential](#credentials) for the host |

A server can change the protocol only if the proxy applied the guards for opaque data to the request. If a server sends the status 101 in a different case, the proxy answers with 502.

An envelope in a response is bound to the nonce of its request. A server thus cannot use the response to one request for a different one. For a body that continues for a long time, the frame `LABEL` of the tunnel carries a higher label. See [Checks for data](wire-proxy.md#checks-for-data).

gRPC is HTTP/2, and no part of the proxy is specific to it. A stream of messages in one call has one envelope and then `LABEL` frames.

[HTTP](../limits.md#http) has the limits, for example HTTP/3.

## MCP and A2A

A guard with `mcpTools` needs the names of the tools in a request. The proxy reads each POST with a JSON body:

```text
tools(headers, body):
    if headers permit an encoding other than UTF-8: return UNKNOWN
    if body is larger than 4 MiB, or not one correct JSON text: return UNKNOWN
    for each message in body (one object, or each object of an array):
        if two members of the message have the name method, or the name params: return UNKNOWN
        if params is present, and is not an object: return UNKNOWN
        if a NUL is in method, in one of these names, or in params.name: return UNKNOWN
        if method is "tools/call":
            if params is absent, or has no name or two names: return UNKNOWN
            add params.name

    return the names

condition(mcpTools) matches  <=>  tools is UNKNOWN, or one of the tools is in mcpTools
```

Two JSON parsers can select different values if a member exists two times. The application could thus show the proxy a harmless tool and call a different one. Some parsers ignore the case of a name, so `Name` and `name` are the same name in this comparison. This includes the four characters outside ASCII that some languages compare as equal to `i`, `k`, or `s`. Some parsers also ignore `_`, `-`, and spaces in a name. For the proxy, `meth_od` is thus the same name as `method`. A server in C reads only the part of a text before a NUL. `UNKNOWN` makes each condition match, so an attacker gets the strictest guards.

A server can also decode the bytes in a different way. Some HTTP frameworks obey the `charset` of `Content-Type`, and `+AHQ-ools/call` is `tools/call` in UTF-7. RFC 8259 permits only UTF-8 for JSON, so the proxy needs no other decoder:

```text
headers permit an encoding other than UTF-8  <=>
    Content-Encoding is present and is not one value identity
    or Content-Type is present two times
    or Content-Type has a character that is not a letter, a digit, white space, or one of "+-./:;=_
    or Content-Type contains charset two times
    or Content-Type contains charset, and no parameter is exactly charset=utf-8 or charset="utf-8"
```

The rule does not parse the parameters, because servers do not agree about unusual syntax. For the wire proxy, a body with `Content-Encoding: identity` is also `UNKNOWN`, because the proxy reads no body with this header.

Example: a guard for `payments` has `mcpTools: [issue_refund]` and `minIntegrityTier: 192`. An agent with integrity 64 sends `{"params":{"name":"list_orders","name":"issue_refund"}}`. The names are `UNKNOWN`, so the guard applies, and the proxy answers with 403.

The proxy also puts a copy of the envelope into the JSON-RPC message. A gateway removes the header of a request, and the proxy of the server behind it then reads the copy. The copy has an empty destination and its own signature. A gateway does not accept it, so a server cannot use it to send its own request. See [MCP and A2A](envelope.md#mcp-and-a2a). The proxy finds the message in the UTF-8 text of the body. With a different `charset`, it can find none, and then only the header has the envelope. The same applies to all requests that are not such a message, so the proxy does not refuse it.

The proxy of the receiver removes all envelopes from the body, and joins the label of each. The application does not see them. In a stream of server-sent events, it does this for each event before it delivers the event. An event has 16 MiB at most.

All edits change only the bytes of the member. The other bytes stay the same, also the sequence of members and the form of numbers. An application can thus calculate a digest of the other content.

## Fields of a JSON body

A guard with `jsonFields` applies to a request that has one of the members in its body, at any depth. The comparison reads the body one time from start to end:

```text
condition(jsonFields) matches  <=>
    the body is not empty, and one of these is true:
        headers permit an encoding other than UTF-8
        Content-Type is not application/json
        the body is not one correct JSON text in UTF-8, with 128 levels at most
        the name of a member has a NUL
        a member of an object has a name of jsonFields, and one of its values:
            jsonFields has no values for the name
            or value is a number, or a text with a NUL
            or value is a text, true, false, or null, and matches a pattern
            or value is an array, and one of its elements matches in the same way
```

Two servers can select different members if a name exists two times, so each member counts. The comparison decodes the escapes first, and then ignores the same differences in a name as for JSON-RPC. In a value, it ignores the case, white space, and control characters, because a server can remove them. A server in C reads only the part of a text before a NUL, so a NUL always matches. `1`, `1.0`, and `10e-1` are the same number, so a number matches each pattern.

The comparison holds the start of one name, one bit for each position in each pattern, and one item for each open array or object. Its memory thus does not depend on the size of the body, and the proxy can examine a body in parts. It has one result for each division of a body into parts, and the tests compare it with a different parser.

The proxy reads a body with 4 MiB at most before it applies the guards. For a larger one, it applies the guards for the parts that it has, and then for each new part before it sends the part. It keeps the last part until the end of the body, because only the end shows that the document is correct. If a guard denies the request, the proxy resets the stream to the server.

## Credentials

A guard with a `credential` accepts only an HTTP request to one of its hosts. For all other traffic to the destination, the guard is closed: no label satisfies it, also not the lowest one.

```text
credential(request):
    guards = guards of the destination that have a credential
    if guards is empty: no change

    host = host of the target, in lower case, without the port and the final dot
    accepted =  the method is not CONNECT or TRACE
            and an Upgrade is only websocket
            and no name in the query shows an identity
            and if the proxy starts TLS:  host is the name in the TLS handshake
                else:                     a guard without a TLS mode has host,
                                          at the address that the application selected
    named = guards that have host
    if not accepted, or named is empty: each guard is closed

    values = credentials that the controller sent for named
    if a value is absent, is not for host, or is different from the others: 503

    before the declassifier:  remove the header of the credential
                              and each header whose name shows an identity
    as the last step:         if the proxy does not start TLS, and the server has no tunnel: 503
                              remove them again, also in the trailers, and set the credential
```

The certificate of the server must be valid for the name in the TLS handshake. Many hosts can share one address, so the address alone does not show the host. For a Service without a TLS mode, the address is the only evidence. A different Service can have the same endpoint and also other endpoints, so the address of this other Service is not sufficient.

The proxy opens a connection to a server without a tunnel in the network namespace of the pod. A process with a packet socket from before the first policy can read this connection. The proxy thus never sends a credential on it without TLS. It examines this for each connection, because a second attempt can have a different endpoint.

An enforced guard is also closed for a host that only a guard in the mode `Audit` has. If all guards are in this mode, the proxy reports the request and sends it without a change. It does not add the credential to it. The status 503 is the same in both modes, because it is not a decision of a guard.

The words of a name show an identity, for example `key`, `token`, `auth`, or `cookie`. A word can also have more than one part, for example `apikey`. No list can have the header names of all servers. `idempotency-key`, `sec-websocket-key`, and a token for a page of a list are not an identity. The proxy removes such a header, because many client libraries always send one. It refuses such a name in the query, because servers do not agree about the parts of a query. The proxy also removes such an item from `Sec-WebSocket-Protocol`, because some servers accept a key there.

The header of a `credential` must have such a name, also in the validation of the API server. If not, a person who can write a policy could select `X-Request-Id` or `Origin`, and many servers return the value of these headers.

The controller sends the value and the policy set separately. The value has the hosts that it is for, so a new value never goes to the host of an old policy set.

The value has the mark of a sensitive header. HTTP/2 thus does not keep it in the table of the connection, and a debug text does not show it.

## CloudEvents over HTTP

A broker for CloudEvents, for example in Knative, stores an event and sends it later as a new request. An envelope for the first request is not valid then. The proxy of the producer thus adds a `STORED` envelope to each event as the attribute `rhodamineflow`, in all three modes. It does this only if the destination is in the cluster.

The proxy of the consumer reads the envelope, joins the label, and removes the attribute. If one event of a batch has an invalid envelope, the proxy refuses the request with the status 403. HTTP has no result for a part of a batch. A batch has 4,096 events at most, and the proxy answers a larger one with 413.

A consumer can return an event in its response, and the broker then stores this event. The proxies thus do the same with an event in a response. A response with an event that is not valid becomes the status 502. The receipt of a declassifier has the digest of its output, so the proxy does not add an attribute to that output.

A broker without a policy connects directly to the consumer, unless the consumer is in `ContextLeaseScope`. See [Inbound connections](wire-proxy.md#inbound-connections).

One function selects the mode for all these messages. Libraries for CloudEvents do not agree on the mode: some look at the content type first, and others at the headers. Each message that a library could read as an event is thus an event for the proxy. The proxy refuses the message if it cannot be sure of the same result:

| Message | Risk |
| :--- | :--- |
| Header `ce-*` together with a content type for structured events or batches | The proxy and the broker read different events. |
| Attribute `datacontenttype` with such a content type | It becomes the content type when a broker changes the event to the binary mode. The message then looks like a structured event with a different content. |
| Format other than JSON | The proxy cannot find the attribute. |
| Element of a batch that is not an object | It has no place for an attribute. |
| [Headers that permit an encoding other than UTF-8](#mcp-and-a2a) | With UTF-7, a producer can hide a second `rhodamineflow` from its proxy. A broker that obeys the `charset` can then use this value and lose the envelope. |

The binding uses the attributes `source` and `id`, which together identify an event, and the digest of its data. The digest does not depend on the mode. See [Stored messages](envelope.md#stored-messages).

## Kafka

The proxy of the producer adds an envelope to each record, and the proxy of the consumer reads it. The broker needs no change, and it does not have to be a governed pod. This is the only case, together with NATS, in which a label can leave the cluster.

```mermaid
sequenceDiagram
    participant P as Producer
    participant A as Proxy of the producer
    participant B as Broker
    participant C as Proxy of the consumer
    participant K as Consumer
    P->>A: Produce, topic claims, batch with 2 records
    Note over A: read the batch, check the guards
    A->>B: the same records, each with an envelope and a new checksum
    B-->>A: result
    A-->>P: result
    K->>C: Fetch, topic claims
    C->>B: Fetch
    B-->>C: batch
    Note over C: verify each envelope, join the labels, remove bad records
    C-->>K: batch
```

### Requests

The proxy reads the header of each request. It lets most requests pass without a change, and it handles these requests:

| Request | Handling |
| :--- | :--- |
| `ApiVersions` | The answer of the broker with only the versions that the proxy can read |
| `Produce`, versions 3 to 12 | Adds envelopes |
| `Fetch`, versions 4 to 12 | The answer has only records with a valid envelope or without one |
| `SaslHandshake`, version 1 or later | Passes. In version 0, the data after it has no Kafka frame. |
| `ShareFetch`, `FetchSnapshot`, `Envelope`, and each unknown request | Refused. The connection closes. |

Later versions of `Produce` and `Fetch` have the ID of a topic in place of its name. The proxy needs the name for the binding. It could learn the name from other answers, but a client can also learn an ID on a connection that the proxy does not see. The proxy thus offers only the versions with a name.

A frame has 100 MiB at most, and a batch has 32 MiB without compression. The proxy reads the compressions of Kafka: gzip, snappy, lz4, and zstd. It reads only record batches with the format 2, because older formats have no headers. It verifies the checksum of a batch before it changes it, and calculates a new one after it.

### Records

```text
produce(record, topic):
    remove each header with the name x-rhodamine-flow-bin, in each case of the letters
    label = present label of the subject
    if a guard does not permit label: reset the connection
    add the header with a STORED envelope at the end

fetch(record, topic):
    join the source label of the broker
    envelopes = headers with this name
    if there is none: deliver
    if there are two, or the envelope is not valid: remove the record, send an event
    join the label of the envelope; deliver
```

The proxy removes only the bad record. If it stopped the connection, one producer could stop all consumers of a topic with one bad record. The consumer sees a gap in the offsets, the same as after a compaction of the topic. If the proxy cannot read a batch, it keeps the header of the batch and removes all its records. The offsets thus continue.

There is one exception. If the receiver has no present key ring, an unknown key can be a new key. The proxy then closes the connection, and the consumer reads the same offset again later. It thus loses no good record.

A record is readable for as long as the public storage key exists, 7 days by default. [Retention](../guides/events-and-storage.md#retention) describes the relation to the retention of the topic.

## NATS

NATS has text lines. The proxy reads the line, the headers, and the payload of each message:

| Direction | Message | Handling |
| :--- | :--- | :--- |
| Client to server | `PUB`, `HPUB` | Changes `PUB` to `HPUB`, removes all envelopes, and adds one. Closes the connection if the message asks JetStream for data without headers, or asks for a trace. |
| Server to client | `MSG`, `HMSG` | Verifies the envelope, and joins its label. The envelope stays in the message. Drops the message if the envelope is not valid. |
| Server to client | `INFO` | Reduces `max_payload` by 2,048 bytes, so that the envelope has space |
| Client to server | `CONNECT` | Requires headers |
| Both | An operation that the proxy does not know | Closes the connection |

A server or a client without headers cannot carry a label, so the proxy closes the connection.

If the server requires TLS, or the client starts it, the proxy cannot read the messages. It then applies the guards for opaque data, and the data has the label of the connection.

The line has 64 KiB at most, and the payload has 64 MiB.

JetStream can give a stored message inside a JSON answer, with its headers in base64. The proxy reads this form too. A stream can store such an answer, and JetStream can then put it into a second answer. The proxy drops an answer with a second layer.

Some requests give stored messages without their headers, and the proxy cannot see this in the answer. After a read with `no_hdr`, the message is the same as one from a pod without a policy. The parts of a snapshot can go to a different subject or into a stream. The proxy thus examines the request and not the answer, in two steps:

1. For a subject in `$JS.`, only the [operations that keep the headers](../guides/events-and-storage.md#operations-of-jetstream) can continue. A new operation of a later server is not in the list.
2. For each subject, a JSON payload with `no_hdr` or `deliver_subject` at its top level cannot continue. A mapping or an import in the server can change the subject of a request, but not its payload.

The second step does not use a JSON parser. The server reads more than one value from a payload, ignores the case of names, and accepts text that is not valid Unicode. If the proxy had a stricter parser, a request with such a text would continue.

[Kafka and NATS](../limits.md#kafka-and-nats) has the limits of both adapters.

## Declassifier

A guard with `onViolation: RedirectToDeclassifier` permits a second path for a request that it stops. The proxy sends the request to a declassifier, and then sends the result to the sink. [Declassification](../guides/declassification.md#sequence) has the sequence diagram and the interface of a declassifier. This section has the checks.

The invariant is: the declassifier gets all data that the sink gets. If the sink could get one header that the declassifier did not see, an application could send its secret in this header.

```text
redirect(r, violated guards):
    if a violated guard with Enforce has no declassifier, or r is opaque: deny
    if the binding has no endpoint: answer 428 with the URI of the declassifier
    read the complete body of r (4 MiB at most; if larger: deny)
    label = present label of the subject
    d = POST to the endpoint of the binding, with
            the body and all headers of r
            x-forwarded-method, x-forwarded-host, x-forwarded-uri
            an envelope with label
    a = answer of the declassifier in 30 seconds
    require: a tunnel to a governed pod whose workload is the one in the binding
             a success status, a body of 4 MiB at most
             a valid RESPONSE envelope with the flag DECLASSIFIED and this workload
    out = label in the envelope of a  join  transform(label, binding)
    r2 = r with the body of a
         remove the headers that the declassifier did not get
         take content-type and content-encoding from a
         sort the headers by name
    check all guards again for r2 with the label out
    send r2 to the sink with an envelope for out
```

* If a step fails, the proxy denies the request. It never sends the original request.
* The proxy of the source calculates `transform` itself. The label of the result is thus not lower than the binding permits, also if an attacker controls the node of the declassifier. [Label algorithms](../concepts/label-algorithms.md#transform-and-clamp) has the transform.
* The headers are in alphabetical sequence, because their sequence can carry data and a declassifier can ignore it.
* A new body can call different MCP tools. The guards thus use the tools of `r2`.
* No sink guard applies to the address of the declassifier. The binding is the permission to send the data there. The check of the workload replaces the guard, because a Service address does not prove which pod answers.

### Node of the declassifier

The label of the response comes from the proxy of the declassifier, and not from its application. This proxy sets the flag `DECLASSIFIED` only if the agent attested the pod: the ServiceAccount and the digests of its images are the ones in the binding. The proxy does not use an attestation without a connection to the agent, because the pod can get a different image at that time.

```text
answer(a from the application of the declassifier):
    label = label of the pod, without the flag DECLASSIFIED
    if the pod is attested, the agent is connected, the binding exists, and a has a success status:
        out = transform(label of the request, binding)
        if a has x-rhodamine-declassify: use the smaller change that it asks for
        if this header is valid, and a receipt for out fits into the queue: label = out
    sign the envelope with label
```

If one condition is false, the answer keeps the label of the pod. The proxy of the source then refuses it, because the flag is absent.

The receipt is in the queue before the data leaves the pod. A declassification thus never occurs without a record in the queue. The proxy signs the receipt with the storage key, because a person can verify it a long time later. [Receipt](wire-formats.md#receipt) has the format, and [Lost receipts](../reference/events.md#lost-receipts) describes what can occur after the queue.

## New adapter

A new adapter needs these parts:

1. A value of `protocol` in the API, if the first bytes do not identify the protocol.
2. The place of the envelope, the topic, the event ID, and the digest. Add them to [Envelope](envelope.md).
3. A limit for each length, and a reservation in the memory of the pod before a buffer.
4. The behavior for each operation that the adapter does not know. It must refuse the operation if it can carry data of a message.
5. Property tests with messages that two parsers can read differently.

## Related documents

* [Wire proxy](wire-proxy.md): connections, tunnel, leases, and DNS.
* [Events and storage](../guides/events-and-storage.md): the configuration for Kafka, NATS, and CloudEvents.
* [Context leases](../guides/context-leases.md): the label of a request.
