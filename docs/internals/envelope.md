# Envelope

An envelope carries a label through a component that is not a wire proxy, for example a gateway or a message broker. It binds the label to one message. This document is the reference for a different implementation. The conventions for integers, addresses, and text are in [Wire formats](wire-formats.md), which also has the bytes of a label.

## Fields

An envelope is the protobuf message `FlowEnvelope` in `api/proto/v1alpha1/flow.proto`:

| Field | Name | Type | Content |
| :--- | :--- | :--- | :--- |
| 1 | `version` | `uint32` | 1 |
| 2 | `usage` | Enum | 0 `LIVE`, 1 `RESPONSE`, 2 `STORED` |
| 3 | `key_epoch` | `uint32` | Epoch of the node key |
| 4 | `label` | 16 bytes | Label with the epoch of the dictionary |
| 5 | `issued_at_unix_ms` | `int64` | Time of the envelope in Unix milliseconds |
| 6 | `nonce` | 16 bytes | Random value |
| 7 | `binding_sha256` | 32 bytes | The [binding](#bindings) |
| 8 | `source_workload_id` | String | SPIFFE ID of the workload that sent the message |
| 9 | `attesting_node_id` | String | Name of the node whose proxy made the envelope |
| 10 | `signature` | 64 or 32 bytes | Ed25519 signature, or the MAC of a tunnel |
| 11 | `destination` | 0 or 18 bytes | Address and port (`u16`), only for `LIVE` |

The workload ID has the form `spiffe://<trust domain>/ns/<namespace>/sa/<ServiceAccount>`. The IDs of the workload and of the node contain only ASCII characters from `!` to `~`, because they go into headers and logs.

The destination is the server that the application selected, before the proxy selects an endpoint. For a Service, it is the address of the Service. A gateway compares it with its own address. The authority of the request cannot show for which server an envelope is, because an application can write each authority. The value is empty in the [copy for a body](#mcp-and-a2a) and in the other usages.

A receiver ignores a protobuf field that it does not know. The authentication does not cover such a field.

## Authenticated bytes

A protobuf message has more than one correct encoding. The authentication thus covers a separate byte string, which has exactly one form:

```text
"rhodamine/flow/v1" | 0x00                   16 bytes
usage                                       1    u8
key_epoch                                   4    u32
label                                      16
issued_at_unix_ms                           8    i64
nonce                                      16
binding_sha256                             32
length | source_workload_id                 2 + n    u16, text
length | attesting_node_id                  2 + m    u16, text
length | destination                        2 + 0 or 18    u16, bytes
```

The first line separates these bytes from all other data that a node key signs. The lengths prevent that a character moves from one name to the other. The two empty forms of a value are equal, because the length of an absent destination is 0.

## Signature and MAC

| The envelope comes | `signature` has |
| :--- | :--- |
| In the header of an HTTP message in a tunnel, or in the body of a response there | HMAC-SHA256 with the [key of the tunnel](wire-formats.md#keys-of-a-tunnel) |
| On each other path | Ed25519 signature with the node key for this usage and epoch |

A receiver knows from its own connection which of the two it must check. No field selects it. In a tunnel, it rejects a signature in these places. On each other path, it rejects a MAC.

TLS protects the data in a tunnel against the network, but an application writes a part of this data. If the two proxies read an HTTP message differently, an application could put its own envelope into the message. The MAC prevents this.

A MAC is sufficient there, because only the two proxies have the key. An Ed25519 operation needs more than 50 times its CPU time. The MAC proves nothing to a third component, because both proxies can make it. A receiver must not send such an envelope to a different component.

These envelopes always have a signature:

* An envelope for a component outside a tunnel, for example a gateway.
* An envelope inside a TLS connection that the proxy starts in a tunnel. The proxy at the other end cannot read this request, so the server or a component behind it reads the envelope.
* The [copy in the body](#mcp-and-a2a) of an MCP or A2A request.
* Each `STORED` envelope.

A receiver uses strict rules for Ed25519 ([RFC 8032](https://www.rfc-editor.org/rfc/rfc8032)). It rejects a scalar or a point that is not in its canonical form, and a public key or a point `R` of small order. It uses the equation without the cofactor. With weaker rules, one signature can be valid for more than one message or key, and two implementations can give different results.

## Bindings

The binding is the SHA-256 digest of these bytes. `\n` is one byte with the value 10.

| Usage | Input of SHA-256 |
| :--- | :--- |
| `LIVE` | `http\n` method `\n` authority `\n` path |
| `RESPONSE` | `response\n` and the 16 bytes of the nonce of the request |
| `STORED` | `message\n`, `length` \| topic \| `length` \| event ID, and the 32 bytes of the payload digest. Each length is a `u32`. |

* The method and the authority are the ones in the message, with no change of case. The authority is `:authority` in HTTP/2, or the target or `Host` in HTTP/1.1. The port is a part of it only if the message has it.
* The path includes the query: `/v1/payouts?dry=1`.
* The topic, the event ID, and the payload digest are different for each protocol. See [Stored messages](#stored-messages). The lengths are necessary, because the source and the ID of a CloudEvent can contain each character, also a newline.

The binding does not contain the header `traceparent`, because each proxy on the path can change it.

A live binding does not cover the body and the other headers. If a component between the source and the gateway can change them, use TLS on that path. See [Protect the path to the sink](../guides/gateways.md#protect-the-path-to-the-sink).

## Validity

| Usage | Key | Time | Uses |
| :--- | :--- | :--- | :--- |
| `LIVE` | Live key | 5 seconds before or after `issued_at_unix_ms` | One. In a tunnel, TLS prevents a second use. |
| `RESPONSE` | Live key | The same | One, because the nonce belongs to one request |
| `STORED` | Storage key | Until the end of the key, 7 days after the last use of the key by default | No limit |

A broker can deliver a message hours after its production, and to more than one consumer. The two limits for live traffic thus cannot apply to a stored message. The binding prevents its use for a different message.

## Checks of a receiver

A receiver does the checks in this sequence. The first failure gives the reason, which has the same name in all components.

| Check | Reason of a failure |
| :--- | :--- |
| 1. The encoding is correct. In an HTTP header, the text has 8 KiB at most. | `malformed` |
| 2. The usage is the one that this place permits. | `binding` |
| 3. The version is 1, and each field has its correct length and characters. | `malformed` |
| 4. The key ring has a key for the node, the type of key, and the epoch. | `unknown_key` |
| 5. The end of the key is not in the past. | `key_expired` |
| 6. The binding is equal to the one that the receiver calculates from the message. | `binding` |
| 7. The signature is correct. In a tunnel, the MAC is correct, and the attesting node is the node at the other end. | `signature` |
| 8. The time is 5 seconds in the future at most, and 5 seconds before the start of the key at the earliest. For `LIVE` and `RESPONSE`, it is also 5 seconds in the past at most. | `clock` |
| 9. The receiver knows the dictionary epoch. | `dictionary_epoch` |
| 10. For `LIVE` with a signature, the replay cache does not have the ID of the envelope. | `replay` |
| 11. The replay cache has space. | `replay_cache_full` |

A gateway also compares the destination with the addresses of its own guards. The wire proxy does not. It joins the label of the envelope with the label of its rule for the client, and the join can only give a higher label.

The replay cache is the last check, so a message that is not authentic uses no space in it. [Reasons of a rejected envelope](../operations/troubleshooting.md#reasons-of-a-rejected-envelope) tells an operator what to do for each reason.

If a message has no envelope, the receiver uses the label from its rules for the peer. There is one exception: between two governed pods, each HTTP request has an envelope, so its absence is `malformed`.

### Replay ID

The replay ID is the first 16 bytes of this digest:

```math
\mathrm{SHA256}(\texttt{attesting\_node\_id} \parallel \texttt{nonce})
```

The ID contains the node. A node thus cannot use the nonces of a different node.

A `LIVE` envelope is valid from 5 seconds before its time until 5 seconds after it. A receiver thus keeps each ID for $2 \cdot 5000 + 1 = 10{,}001$ milliseconds at least. The value 1 is there because both limits are inclusive.

The libraries keep two sets of IDs. After each window, the present set becomes the previous set, and the old previous set goes away. An ID is thus in the cache for one to two windows, and no timer is necessary for each ID. If the clock moves to an earlier time, the entries stay for a new window.

If the cache is full, the receiver rejects the message. It does not remove an old ID, because an attacker could fill the cache and then use an old envelope again.

## Place in each protocol

| Protocol | Place | Encoding of the envelope |
| :--- | :--- | :--- |
| HTTP/1.1, HTTP/2 | Header `x-rhodamine-flow-bin` | Base64 without padding |
| gRPC | Metadata `x-rhodamine-flow-bin`, which is the same header | Base64 without padding |
| MCP, A2A in the body | Member `io.github.isochore.rhodamine/flow` | Base64 without padding |
| CloudEvents over HTTP, binary mode | Header `ce-rhodamineflow` | Base64 with padding |
| CloudEvents over HTTP, structured and batch mode | Attribute `rhodamineflow` | Base64 with padding |
| Kafka | Record header `x-rhodamine-flow-bin` | Protobuf bytes |
| NATS | Message header `x-rhodamine-flow-bin` | Base64 with padding |

Base64 has the standard alphabet with `+` and `/`. A receiver of the first three rows also accepts padding. gRPC uses the suffix `-bin` for binary metadata, so a gRPC library decodes the header itself.

A message with two envelopes in one place is not valid. A sender removes all earlier envelopes of the message before it writes its own.

### Other headers

| Header | Direction | Meaning |
| :--- | :--- | :--- |
| `x-rhodamine-lease` | Wire proxy to the application, and back in outbound requests | ID of the lease: 32 hexadecimal digits |
| `x-rhodamine-declassify` | Declassifier to its proxy | Request for a smaller change of the label |
| `x-rhodamine-declassifier-uri` | Gateway or proxy to the client, with status 428 | URI of the declassifier |
| `x-rhodamine-label-secrecy`, `x-rhodamine-label-integrity` | Enforcer to the upstream | Tier as a decimal number |
| `x-rhodamine-label-compartments` | Enforcer to the upstream | Names of the compartments, with a comma between them |
| `x-rhodamine-label-workload` | Enforcer to the upstream | Workload ID of the source |
| `x-rhodamine-label-declassified` | Enforcer to the upstream | `true` or `false` |

Each proxy, the enforcer, and the Envoy filter remove all headers with the prefix `x-rhodamine-` that come from outside, after they read them. An application thus cannot send its own value to a different workload.

### Stored messages

| Protocol | Topic | Event ID | Payload digest |
| :--- | :--- | :--- | :--- |
| Kafka | Name of the topic | Value of the record header `ce_id`, or empty | SHA-256 of `length` \| key \| `length` \| value. Each length is a `u32`. A null field has the length `0xffffffff` and no bytes. |
| NATS | Value of the header `Nats-Subject`, or the subject of the message | Value of the header `ce-id`, or empty | SHA-256 of the payload |
| CloudEvents | Attribute `source` | Attribute `id` | SHA-256 of the data, see below |

For Kafka, a null value is different from an empty value: it is a tombstone, which deletes the key.

The answer to a direct read from JetStream has a different subject, and the header `Nats-Subject` has the one of the stored message.

A CloudEvents broker can change an event from one mode to a different one. The digest must stay the same, so it covers a normal form of the data:

```text
data_digest(event):
    is_json = the media type ends with "/json" or "+json"
    data    = the body in binary mode, the member "data", or the decoded "data_base64"
    if data is the member "data":
        if is_json is false and data is a JSON string:
            return SHA256(the text of the string)
        is_json = true
    if is_json is false, or data is not a correct JSON text:
        return SHA256(data)
    remove the whitespace between the tokens
    write each string again with the shortest escapes
    return SHA256(data)
```

An absent media type is JSON in structured mode, and is not JSON in binary mode. The shortest escapes are a backslash before `"` and before a backslash, and `\b`, `\t`, `\n`, `\f`, and `\r`. Other control characters have the form `\u001f` with lowercase digits, and all other characters are UTF-8. The sequence of the members and the form of the numbers do not change.

In binary mode, the values of `ce-source` and `ce-id` are percent-encoded. The binding has the decoded values.

### MCP and A2A

An MCP or A2A request between two pods has its envelope in the HTTP header. The proxy also puts a copy into the JSON-RPC body, for the proxy of a server behind a gateway. A gateway removes the header. The copy has the same nonce and time, an empty destination, and a signature. A gateway can send the body to its server without a change. The server cannot use the copy at the gateway, because the gateway rejects an empty destination. In a response, the body has the same envelope as the header.

| Method or result | Object that contains the member |
| :--- | :--- |
| `tools/call`, `prompts/get`, `resources/read` | `params._meta` |
| `message/send`, `message/stream`, `SendMessage`, `SendStreamingMessage` | `params.metadata` |
| Result with the member `task`, `message`, `statusUpdate`, or `artifactUpdate` | `metadata` of this member |
| Result with the `kind` `task`, `message`, `status-update`, or `artifact-update` | `result.metadata` |
| Each other result | `result._meta` |

A batch has the envelope in each of its messages. The proxy changes only the bytes of the member and keeps all other bytes of the body.

## Example

The pod `claims-prod/triage` runs on the node `node-a`. It sends `POST /v1/payouts?dry=1` to `ledger.finance:8080`, where the Service has the address `10.96.0.10`. Its label has these values:

| Field | Value | Bytes |
| :--- | :--- | :--- |
| Secrecy | 192 | `c0` |
| Integrity | 64 | `40` |
| Flags | Dictionary epoch 2, `HWM_CLAMPED` | `02 04` |
| Lineage | Bits 0 and 31 | `80 00 00 01` |
| Compartments | Bits 0, 5, and 63 | `80 00 00 00 00 00 00 21` |

The input of the binding has no newline at its end:

```bash
printf 'http\nPOST\nledger.finance:8080\n/v1/payouts?dry=1' | openssl dgst -sha256
```

```text
2ed26b11164aa352e4d6516a69ed690fd3cf4802a7c9906a728437fd820a97cb
```

The time is 1,800,000,000,000 ms, and the key epoch is 7. The authenticated byte string has 170 bytes:

| Offset | Bytes | Value |
| :--- | :--- | :--- |
| 0 | `6c616d696e61722f666c6f772f7631 00` | `rhodamine/flow/v1` and a zero |
| 16 | `00` | Usage `LIVE` |
| 17 | `00000007` | Key epoch |
| 21 | `c0400204800000018000000000000021` | Label |
| 37 | `000001a3185c5000` | Time |
| 45 | `101112131415161718191a1b1c1d1e1f` | Nonce |
| 61 | `2ed26b11 ... 820a97cb` | Binding, 32 bytes |
| 93 | `002f` | Length 47 |
| 95 | `7370696666653a2f2f ... 747269616765` | `spiffe://cluster.local/ns/claims-prod/sa/triage` |
| 142 | `0006` | Length 6 |
| 144 | `6e6f64652d61` | `node-a` |
| 150 | `0012` | Length 18 |
| 152 | `00000000000000000000ffff0a60000a 1f90` | `10.96.0.10`, port 8080 |

The file `test/vectors/envelope.json` has this string, the public key of the node, and a key of a tunnel. These commands check the signature and calculate the MAC. They need OpenSSL 3, `jq`, and `xxd`.

```bash
vectors=test/vectors/envelope.json
jq -r .signed_bytes "$vectors" | xxd -r -p > message
jq -r '"302a300506032b6570032100" + .keys[0].public_key' "$vectors" | xxd -r -p > key.der
echo c881dbbb34fe77f553ae9a37d82694afaf7eee9a202090fbac864e15d959965f\
c8fd0f78ef00baf2812f0a64dc1108207c1481b0cc6e95a4d4ea159986f85c09 | xxd -r -p > signature

openssl pkeyutl -verify -pubin -keyform DER -inkey key.der -rawin -in message -sigfile signature
openssl dgst -sha256 -mac HMAC -macopt "hexkey:$(jq -r .tunnel.key "$vectors")" message
```

```text
Signature Verified Successfully
HMAC-SHA2-256(message)= 606152b5a6e5971f54aad96f899202c309a1260ad6fa4e0443f7b992c7b5037e
```

The envelope with the signature has 224 bytes in protobuf, and starts with `08 01 18 07 22 10 c0 40`. The usage is 0, so the protobuf encoding does not contain field 2. The header is thus:

```text
x-rhodamine-flow-bin: CAEYByIQwEACBIAAAAGAAAAAAAAAISiAoPHCsTQyEBAREhMUFRYXGBkaGxwdHh86IC7S...
```

The first live envelope in the list `verify` of the file has the full value. With the MAC in place of the signature, the envelope has 192 bytes.

## Test vectors

The files in `test/vectors` have the values for a different implementation. The program `test/vectors/main.go` makes `envelope.json`, `ed25519.json`, and `node_key.json`.

| File | Content |
| :--- | :--- |
| `label.json` | Bytes, joins, guards, guard meets, lineage bits, and transforms of a declassifier |
| `envelope.json` | Bindings, authenticated bytes, the MAC, and 49 sequences of checks with their reasons |
| `ed25519.json` | 33 signatures and keys, for the strict rules |
| `node_key.json` | Proofs of node keys |
| `receipt.json` | A signed receipt with its input and output |
| `sink.json` | MCP tools of a body, methods of a request, names of reserved headers, conditions of guards, and URIs of declassifiers |

## Related documents

* [Wire formats](wire-formats.md): the label, the tunnel, the node keys, and the versions of all formats.
* [Wire proxy](wire-proxy.md): when a proxy makes and checks an envelope.
* [Gateways](../guides/gateways.md): the configuration of the checks at a gateway.
* [Events](../reference/events.md): the events about rejected envelopes.
