# Wire formats

This document is the reference for a program that reads or writes the labels of Rhodamine without its libraries. It is also for reviewers of these formats. [Wire proxy](wire-proxy.md) describes when a component sends each of them.

| Format | Function | Reference |
| :--- | :--- | :--- |
| Label | The label itself, in all other formats | [Label](#label) |
| Envelope | Label of one message, through components that are not a wire proxy | [Envelope](envelope.md) |
| Tunnel | Labels and data between two wire proxies | [Tunnel](#tunnel) |
| Geneve option | Label of a packet that is not TCP | [Geneve option](#geneve-option) |
| Receipt | Proof of a declassification | [Receipt](#receipt) |

The Rust crate `crates/lattice` and the Go package `pkg/lattice` implement the label, the envelope, and its checks. Both read the same [test vectors](envelope.md#test-vectors).

These conventions apply to all formats:

* Each integer is big-endian and has a fixed size: `u8`, `u16`, `u32`, `u64`, or `i64`.
* An address has 16 bytes. IPv4 has the mapped form `::ffff:a.b.c.d`.
* `|` puts one value after the other.
* Text is ASCII, and its quotation marks are not a part of it. `0x00` is one byte with the value 0.
* SHA-256 and HMAC-SHA256 give 32 bytes. An Ed25519 signature has 64 bytes.

## Label

A label has 16 bytes:

```text
 0               1               2               3
+---------------+---------------+-------------------------------+
| secrecy (u8)  | integrity (u8)|          flags (u16)          |
+---------------+---------------+-------------------------------+
|                         lineage (u32)                         |
+---------------------------------------------------------------+
|                      compartments (u64)                       |
|                                                               |
+---------------------------------------------------------------+
```

Bit 0 of `compartments` is the lowest bit of the integer, thus the lowest bit of the last byte. In kernel maps, the same fields are in the same sequence, and each integer has the byte order of the machine.

[The label lattice](../concepts/lattice.md) defines the join of these fields, and [Label algorithms](../concepts/label-algorithms.md#lineage) defines the bits of `lineage`. The label of a subject without input is $\bot$: secrecy 0, integrity 255, and zero in all other fields.

### Flags

The flags describe one emission of a label. They are not a part of the lattice, and no guard reads them.

| Bits | Name | Sender | Receiver | Join |
| :--- | :--- | :--- | :--- | :--- |
| 0 | Reserved | Writes 0 | Ignores it | 0 |
| 1 | `DECLASSIFIED` | 1 if an attested declassifier made the label | Uses it only for the response of a declassifier | 0 |
| 2 | `HWM_CLAMPED` | 1 if the high-water mark of a lease raised the label | Keeps it | OR |
| 3 to 7 | Not used | Writes 0 | Ignores them | 0 |
| 8 to 15 | `EPOCH` | The low 8 bits of the dictionary epoch | Translates the compartments with it, then writes its own epoch | 0 |

A label has no bit for the audit mode. The audit mode is a property of a guard. As a bit of a label, one message could set the guards of its receiver to audit.

### Dictionary epoch in a label

The compartments of a label are bits, and the dictionary of the sender gives them their names. A receiver knows its present dictionary and the one before it. It compares `EPOCH` with the low 8 bits of both epochs:

| `EPOCH` is equal to | The receiver |
| :--- | :--- |
| The present epoch | Uses the bits without a change |
| The previous epoch | Changes each bit to the present bit of the same name. A bit without a present name stays. |
| Both | Uses the result of both, joined with OR |
| None | Rejects the label with `dictionary_epoch` |

Both can be equal because a label has only 8 bits of the epoch. The controller also limits the increase of an epoch to 255. [Epochs of the dictionary](control-plane.md#epochs-of-the-dictionary) has the sequence of a change.

## Tunnel

Two wire proxies use TLS 1.3 ([RFC 9846](https://www.rfc-editor.org/rfc/rfc9846), which replaces RFC 8446) between two governed pods, on the port that the application selected:

| Parameter | Value |
| :--- | :--- |
| ALPN | `rhodamine/1` |
| Certificates of both sides | Raw public keys ([RFC 7250](https://www.rfc-editor.org/rfc/rfc7250)) |
| Signature | Ed25519, with the live key of the node |
| Key exchange | X25519MLKEM768 |
| Session tickets, resumption, early data | None |

The certificate is a `SubjectPublicKeyInfo`: the 12 bytes `302a300506032b6570032100` and the 32 bytes of the key.

### Keys of a tunnel

Each side calculates two keys with the TLS exporter ([RFC 9846](https://www.rfc-editor.org/rfc/rfc9846) section 7.5):

| Envelopes from | Label of the exporter | Context | Length |
| :--- | :--- | :--- | :--- |
| The TLS client | `EXPERIMENTAL rhodamine/flow/v1` | `client` | 32 bytes |
| The TLS server | `EXPERIMENTAL rhodamine/flow/v1` | `server` | 32 bytes |

The keys belong to the TLS connection. They stay the same for all connections of applications in it. A different TLS connection and the other direction have different keys, so an envelope is not valid there. The prefix `EXPERIMENTAL` is the one that [RFC 5705](https://www.rfc-editor.org/rfc/rfc5705) section 4 permits without a registration.

### Frames

All data in the TLS connection is in frames:

```text
+-----------+-----------------------+--------------------- - -
| type (u8) |     length (u32)      |  payload
+-----------+-----------------------+--------------------- - -
```

| Type | Name | Payload | Maximum length |
| :--- | :--- | :--- | :--- |
| 1 | `HELLO` | Protobuf message `TunnelHello` | 4,091 bytes |
| 2 | `LABEL` | Label, 16 bytes | 16 bytes |
| 3 | `DATA` | Bytes of the application | 65,536 bytes |
| 4 | `END` | None | 0 |

| Field of `TunnelHello` | Name | Type | Content |
| :--- | :--- | :--- | :--- |
| 1 | `source_workload_id` | String | SPIFFE ID of the pod on this side |
| 2 | `label` | 16 bytes | Label of the data from this side |
| 3 | `opaque` | Bool | The client side did not find HTTP |

`opaque` tells the receiver not to look for a protocol. Both sides thus treat the data in the same way.

One TLS connection carries one connection of an application after the other. In each direction, each connection has this form:

```text
HELLO  ( LABEL | DATA )*  END
```

These rules apply:

1. The first frame of a connection is `HELLO`. A different first frame, or a second `HELLO` before `END`, is an error.
2. If the label of a side changed after its last `HELLO` or `LABEL`, it sends `LABEL` before the next `DATA`.
3. A receiver translates the dictionary epoch of a label and joins the label into its subject. Only then can it deliver the data that follows. If it does not know the epoch, it closes the connection.
4. `END` tells that the data of this direction is complete. The TLS alert `close_notify` between two frames has the same meaning. The end of the TCP stream without this alert, or inside a frame, is an error.
5. After a side sent and received `END`, the client can send the next `HELLO`. The server can start no connection.
6. On an error, a side closes or resets the TCP connection, without `END` and without `close_notify`. The peer then knows that the data is not complete.
7. A frame of an unknown type is an error.

`HELLO` and the first `DATA` can be in one TLS record. A side that must know its peer first sends `HELLO` alone and waits for the answer. A server that gets no data after `HELLO` thus answers with its own `HELLO` immediately.

[Tunnel](wire-proxy.md#tunnel) describes the checks at each `HELLO`, and how long a proxy keeps a TLS connection.

## Geneve option

A direct UDP, SCTP, or ICMP packet between two nodes has its label in an option of the Geneve header ([RFC 8926](https://www.rfc-editor.org/rfc/rfc8926) section 3.5). The option has 32 bytes:

```text
 0               1               2               3
+-------------------------------+---------------+-----+---------+
|     option class = 0xff4c     |  type = 0x4c  |  0  |   7     |
+-------------------------------+---------------+-----+---------+
|                        key epoch (u32)                        |
+---------------------------------------------------------------+
|                                                               |
|                       label (16 bytes)                        |
|                                                               |
|                                                               |
+---------------------------------------------------------------+
|                           tag (u64)                           |
|                                                               |
+---------------------------------------------------------------+
```

* The class is in the range for experiments. The highest bit of the type is 0, so an endpoint that does not know the option ignores it.
* The length is 7 words of 4 bytes. It does not include the first word.
* All options of a packet together have 252 bytes at most. A packet with no space for the label does not leave the node.

The tag is SipHash-2-4 with the 16 bytes of the Geneve key over 56 bytes:

```text
key epoch (u32) | VNI (u32) | label (16) | inner source (16) | inner destination (16)
```

SipHash reads its key and its input as little-endian words. The option contains its 64-bit result in big-endian form.

A receiver takes the key with the epoch of the option, and rejects a key after its end. [Tag, keys, and replay](datapath-flows.md#tag-keys-and-replay) describes what the tag proves.

## Node keys

A node has two Ed25519 keys:

| Key | Signs | New key each | A verifier accepts it for |
| :--- | :--- | :--- | :--- |
| `LIVE` | `LIVE` and `RESPONSE` envelopes, and the TLS handshake of a tunnel | 30 minutes | 10 minutes after its last use |
| `STORED` | `STORED` envelopes and receipts | 24 hours | 7 days after its last use by default |

A verifier finds a key with the node, the type of key, and the epoch. The epoch is the Unix time in seconds at the creation of the key.

A proof prevents that a node publishes the key of a different node. It is a signature of the new key over these bytes:

```text
"rhodamine/node-key/v1" | 0x00 | usage (u8) | epoch (u32) | node name
```

The usage is 0 for `LIVE` and 2 for `STORED`. The node name has no length, because it is the last value. The `FlowNode` object has the public keys, and [Life of a node key](control-plane.md#life-of-a-node-key) describes their times.

## Receipt

A receipt is a statement of [in-toto](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md) version 1 in an envelope of [DSSE](https://github.com/secure-systems-lab/dsse/blob/master/envelope.md). It is the only format here that is JSON, so that existing tools can store it.

```json
{
  "payloadType": "application/vnd.in-toto+json",
  "payload": "<base64 of the statement>",
  "signatures": [
    {"keyid": "node-a/stored/7", "sig": "<base64 of the signature>"}
  ]
}
```

The signature is Ed25519 with the storage key of the node. It covers the pre-authentication encoding of DSSE, where each length is a decimal number:

```text
"DSSEv1 " | length of payloadType | " " | payloadType | " " | length of statement | " " | statement
```

The statement has this form:

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [{"name": "output", "digest": {"sha256": "<hexadecimal>"}}],
  "predicateType": "https://rhodamine.isochore.github.io/attestation/declassification/v1",
  "predicate": {
    "time": "2026-01-02T03:04:05Z",
    "node": "node-a",
    "keyEpoch": 7,
    "sourceWorkloadId": "spiffe://cluster.local/ns/claims-prod/sa/claims-triage-agent",
    "binding": "claims-prod/settlement-webhook-validator",
    "imageDigests": ["sha256:<hexadecimal>"],
    "input": {"digest": {"sha256": "<hexadecimal>"}},
    "inputLabel": {"secrecy": 192, "integrity": 0, "flags": 0, "lineage": 2147483649, "compartments": "9223372036854775809"},
    "outputLabel": {"secrecy": 64, "integrity": 128, "flags": 2, "lineage": 2147483649, "compartments": "9223372036854775808"}
  }
}
```

| Member | Content |
| :--- | :--- |
| `subject` | Digest of the output body |
| `predicate.time` | Time of the operation (RFC 3339) |
| `predicate.node`, `predicate.keyEpoch` | Node and epoch of the key. The signature does not cover `keyid`, so a verifier uses these two. |
| `predicate.sourceWorkloadId` | Workload that sent the input |
| `predicate.binding` | Namespace and name of the `DeclassifierBinding` |
| `predicate.imageDigests` | Digests of the images that ran in the pod of the declassifier |
| `predicate.input` | Digest of the input body |
| `predicate.inputLabel`, `predicate.outputLabel` | Label before the operation, and the label after the clamp |

`compartments` is a decimal string, because many JSON parsers cannot read each 64-bit number. A receipt contains no data of the input. [Verify a receipt](../guides/declassification.md#verify-a-receipt) has the procedure with the command `rhodaminectl`.

## Versions

| Format | Version is in | A receiver that does not know the version |
| :--- | :--- | :--- |
| Envelope | Field `version`, and the first text of the authenticated bytes | Rejects the message with `malformed` |
| Tunnel | ALPN value | Ends the TLS handshake |
| MAC in a tunnel | Label of the exporter | Rejects the message with `signature` |
| Geneve option | Type | Sees a packet without the option, and drops it if the peer must send one |
| Proof of a node key | First text of the signed bytes | Does not publish the key |
| Receipt | `predicateType` | Does not accept the receipt |
| Meaning of the compartments | `EPOCH` in the label | Rejects the label with `dictionary_epoch` |
| Maps of the kernel | Size of the key and of the value | See [Change of a memory layout](datapath-flows.md#change-of-a-memory-layout) |

To add a version of the tunnel, a new proxy offers both ALPN values, and a server selects the newest one that it knows. Old and new nodes can then operate together during an update.

No such selection exists for an envelope, a Geneve option, or a receipt, because the sender does not know all receivers. These changes need two releases:

1. The first release reads both versions and writes the old one.
2. The second release writes the new one. Install it only after all nodes, enforcers, and gateways have the first release.
3. For `STORED` envelopes and receipts, a receiver must read the old version until the end of the storage retention.

A new version of the authenticated bytes needs a new first text. A signature for one version is then never valid for a different one.

You can add a protobuf field without a new version only if a receiver can safely ignore it. A field that changes a decision must be in the authenticated bytes, and thus needs a new version.

## Related documents

* [Envelope](envelope.md): its fields, its checks, its place in each protocol, and an example with all bytes.
* [Wire proxy](wire-proxy.md): when a proxy makes and checks these values.
* [Threat model](threat-model.md): what an attacker with a node key can do.
