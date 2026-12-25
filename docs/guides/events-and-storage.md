# Events and storage

A broker stores a message, and a consumer can read it hours later. The connection between the producer and the consumer does not exist, so the wire proxy puts the [label](../concepts/labels.md) in the message. This guide describes the labels in Kafka records, NATS messages, CloudEvents, and MCP and A2A messages.

The wire proxy of the producer signs an envelope and adds it to each message. The envelope has the label of the producer. The wire proxy of the consumer verifies the envelope and joins its label before the consumer receives the message.

| Protocol | Location of the envelope | Selected by |
| :--- | :--- | :--- |
| Kafka | Record header `x-rhodamine-flow-bin` | `protocol: Kafka` |
| NATS core, JetStream, and KV | Message header `x-rhodamine-flow-bin` | `protocol: NATS` |
| CloudEvents over HTTP | Attribute `rhodamineflow` in the binary, structured, and batch modes | Detection |
| MCP | `_meta["io.github.isochore.rhodamine/flow"]` in `params` or `result` | Detection |
| A2A | `metadata["io.github.isochore.rhodamine/flow"]` in `params` or `result` | Detection |

The first three locations have a `STORED` envelope, which stays valid for days. An MCP or A2A message has the envelope of its HTTP request or response, which is valid for seconds.

## Select the protocol

Set `protocol` in the target of a guard, or in the match of a source:

```yaml
apiVersion: rhodamine.isochore.github.io/v1alpha1
kind: FlowLatticePolicy
metadata:
  name: events
  namespace: events-demo
spec:
  workloadSelector:
    matchExpressions:
      - key: app
        operator: In
        values: [producer, consumer]
  sources:
    - name: broker
      match:
        kubernetesService:
          name: broker
        protocol: Kafka
      applyLabel:
        secrecyTier: 64
        integrityTier: 128
  sinkGuards:
    - name: broker
      target:
        kubernetesService:
          name: broker
        protocol: Kafka
      bounds:
        maxSecrecyTier: 128
        allowedCompartments: [CustomerPII]
        minIntegrityTier: 0
```

These rules apply:

* If more than one source or guard selects the same address, one `protocol` is sufficient. If they have different values, the proxy handles the connection as opaque data and adds no envelopes.
* If no source and no guard has `protocol`, the connection to the broker is also opaque.
* `protocol` applies to all connections to the selected addresses and ports. Use `ports` if the same address also serves a different protocol.
* `protocol` is not valid together with `httpMethods`, `mcpTools`, `mcpServers`, or `tls.mode: Originate`.
* A Kafka client connects to the advertised address of each broker, and not only to the bootstrap address. The policy must select all advertised addresses.

The guard limits the labels that a producer can write to the broker. The proxy compares the label when the connection starts, and again for each message. If the label of the producer rises above the bounds, the proxy closes the connection.

The source gives a label to all data from the broker. It applies to a producer also, because a producer receives responses from the broker. In the example, each pod that connects to the broker thus gets a secrecy of 64 or higher.

> [!IMPORTANT]
> Do not select the pods of a broker with a policy. The broker would get the join of the labels of all producers, and each governed consumer would get that label from the broker.

## Label of a stored message

The proxy does not know which data a message contains. The label of a message is thus the full label of the producer at the time of the transmission. In `TaskScope`, it is the label of the process that uses the connection. In `ContextLeaseScope`, it is the label of the pod, because a broker connection has no lease.

The envelope is valid only for its message. The signature includes these values:

| Protocol | Topic | Event ID | Payload |
| :--- | :--- | :--- | :--- |
| Kafka | Name of the topic | Record header `ce_id`, if it exists | Key and value |
| NATS | Subject | Message header `ce-id`, if it exists | Payload |
| CloudEvents over HTTP | Attribute `source` | Attribute `id` | Data |

A pod can thus not copy the envelope of a public message to a different message with secret data. If the topic, the event ID, and the payload are the same, a copy of the envelope is valid. The envelope does not protect the timestamp and the other headers of a message.

The proxy replaces an envelope that the application sets.

The proxy of a consumer verifies the envelope of a Kafka record or a NATS message, but it does not remove it. The application gets the header `x-rhodamine-flow-bin` without a change, and must not use its value as a proof.

Only messages have an envelope. The broker also stores other data from its clients. Examples are the metadata of a committed offset, the names of topics and groups, and the description of a JetStream stream. A pod that reads this data gets only the label of the source. If the pods run code that you do not trust, give the source the highest label that the guards of the producers permit.

A consumer gets the label when its client receives the message, and not when the application processes it. A Kafka client can fetch many records before the application asks for them, and the labels of all these records join. The label does not go down after that. Use different topics, and different consumer pods, for data with different labels.

## Messages without a valid envelope

| Protocol | No envelope | Valid envelope | Envelope that is not valid |
| :--- | :--- | :--- | :--- |
| Kafka | The consumer gets the record and the label of the source | The label of the envelope joins also | The proxy removes the record from the batch |
| NATS | The consumer gets the message and the label of the source | The label of the envelope joins also | The proxy does not deliver the message |
| CloudEvents over HTTP | The application gets the event and the label of the request | The label of the envelope joins also | The proxy rejects a request with the status 403 and a response with the status 502. This applies to the full batch. |
| MCP and A2A | The application gets the message and the label of the request or the response | The label of the envelope joins also | The proxy rejects a request with the status 403 and a JSON response with the status 502. It ends a stream of server-sent events. |

A message has no envelope if a pod without a policy sent it, or if the producer used a connection that the proxy cannot read. If such producers exist, give the source of the broker the highest label of their data.

An envelope is not valid if its message changed, if its signature is wrong, or if its key ended. A Kafka record or a NATS message with more than one envelope is also not valid. For each envelope that it rejects, Rhodamine reports the event `ENVELOPE_REJECTED` with the reason, and increases the metric `rhodamine_wire_envelopes_rejected_total`.

One message that is not valid does not stop a consumer. Otherwise each producer could stop all consumers of a topic.

### Gaps in the offsets of Kafka

A removed record leaves a gap in the offsets, the same as after the compaction of a topic. The consumer continues with the next record. The wire proxy writes the warning `Kafka records rejected` with these fields:

| Field | Content |
| :--- | :--- |
| `topic` | Name of the topic |
| `reason` | `envelope`: some records have an envelope that is not valid. `unreadable`: the proxy cannot read the batch. `too large`: the batch is larger than the limit. |
| `kept` | Number of records that the consumer gets |
| `total` | Number of records in the batch |

For `unreadable` and `too large`, the consumer gets no record of the batch, because the proxy cannot find the labels.

### Missing public keys

After a start, a wire proxy can receive a message before it has the public keys of the other nodes. For Kafka, the proxy closes the connection, and the consumer reads the same offset again later. For NATS, the proxy does not deliver the message. A JetStream consumer with acknowledgment gets the message again, but a core NATS subscriber does not.

## Retention

A wire proxy signs the envelopes with the storage key of its node. It makes a new key each 24 hours and at each start. The other nodes accept the old key for 7 days after that.

A governed consumer cannot get a message after the key of its envelope ends. The message is still in the broker, and a consumer without a policy can read it.

Set the retention of the storage key to at least the retention of the topic. The flag `-storage-key-retention` of the controller has the default `168h`.

The controller keeps 512 keys at most for each node. A node adds one storage key each day and one at each start of its wire proxy, so the limit applies after about 500 days. If the wire proxy starts frequently, it applies earlier. The controller then removes the oldest storage keys and writes the warning `the node has too many keys` with the name of the node. Governed consumers cannot get the messages of these keys.

This has an effect on data that has no retention time, for example compacted topics and NATS KV buckets. Write each value again before its key ends.

## Kafka

| Item | Limit |
| :--- | :--- |
| `Produce` | Versions 3 to 12 |
| `Fetch` | Versions 4 to 12 |
| Share groups | Not available |
| `SaslHandshake` | Version 1 or later |
| Records of a batch without compression | 32 MiB |
| Frame of a request or a response | 100 MiB |
| Record header `ce_id` | 64 KiB |
| Requests in flight on a connection | 1024 |

The proxy removes the other versions from the `ApiVersions` response of the broker, so a client selects a version that the proxy can read. Later versions of `Produce` and `Fetch` have an ID in place of the name of the topic.

If a producer sends a batch above the limit, the proxy closes the connection. If the batch is already in the topic, a governed consumer does not get it.

The proxy supports the compression types `gzip`, `snappy`, `lz4`, and `zstd`, transactions, and idempotent producers. The envelope increases the size of each record. A record that is near `max.message.bytes` of the topic can thus exceed it.

## NATS

| Item | Limit |
| :--- | :--- |
| Headers | The server and the client must support them |
| Payload with headers | 64 MiB |
| Line of the protocol | 64 KiB |
| `max_payload` | The proxy announces a value that is 2048 bytes lower than the value of the server |
| Connections | Only the client protocol on TCP |

The signature includes the subject. A server can deliver a message on a different subject, for example because of a subject mapping. The envelope is then not valid, and the consumer does not get the message. This does not apply if the server sends the original subject in the header `Nats-Subject`, as JetStream does for a direct read of a message.

The same applies if the server changes the payload or leaves it out. JetStream does this for scheduled messages with a different subject, for counters, and for consumers with `headers_only`. The function `Keys` of the KV clients uses such a consumer, so it does not find a key that a governed pod wrote. Use `Watch` or `WatchAll`.

If a JetStream consumer has an acknowledgment policy, the server sends a rejected message again, because the consumer does not acknowledge it. Set a maximum number of deliveries.

### Operations of JetStream

The envelope is in the headers of a stored message. A governed pod can thus use only the operations of the JetStream API that keep the headers, also with the prefix of a domain:

| Object | Operations |
| :--- | :--- |
| Account | `INFO` |
| Stream | `CREATE`, `UPDATE`, `NAMES`, `LIST`, `INFO`, `DELETE`, `PURGE` |
| Message | `STREAM.MSG.GET`, `STREAM.MSG.DELETE`, `DIRECT.GET` |
| Consumer | `CREATE`, `DURABLE.CREATE`, `NAMES`, `LIST`, `INFO`, `DELETE`, `PAUSE`, `RESET`, `UNPIN`, `MSG.NEXT` |

These are the operations of the usual clients for streams, consumers, KV, and object stores. Snapshots, restores, and the administration of servers are not permitted. Make the backup of a stream with a pod that has no policy.

The proxy also refuses a message with a JSON object that has the member `no_hdr` or `deliver_subject` at its top level. `no_hdr` asks for a stored message without its headers, and `deliver_subject` for a snapshot. This applies to each subject, because a server can map each subject to the JetStream API. The configuration of a consumer has `deliver_subject` at a lower level, so push consumers operate.

The header `Nats-Trace-Dest` is also not permitted. The server copies all headers of the message into a trace event for the subject in this header, and the event has no envelope.

After a request that is not permitted, the proxy closes the connection and writes the warning `NATS request refused`.

## CloudEvents over HTTP

The proxy adds the attribute `rhodamineflow` only to events for a destination in the cluster. A binary event has it in the header `ce-rhodamineflow`, and the proxy removes this header if the application sets it. The proxy of the receiver verifies and removes the attribute before the application receives the event. An event broker without a policy can store the event with the attribute and deliver it later. The proxies do the same with an event in a response, because an event broker can store the events that a consumer returns.

If no policy selects the event broker, each consumer needs `ContextLeaseScope`. Without it, the event broker connects directly to the consumer and not to its proxy. The consumer then gets the event with its attribute and only the label of the source for the event broker. An event that the consumer returns has no attribute. If a consumer cannot use [context leases](context-leases.md), give this source the highest label that the guards of the producers permit.

| Condition | Status |
| :--- | :--- |
| A pod sends an event or a batch above 4 MiB to a destination in the cluster | 413 |
| A pod receives an event or a batch above 4 MiB, and the request has no envelope in its HTTP header | 413 |
| A pod sends or receives a batch with more than 4096 events | 413 |
| A pod sends an event that the proxy cannot give a label | 400 |
| A pod receives such an event | 403 |
| A response has such an event, or it is above one of the limits | 502 |

The proxy cannot give a label to these events:

* an event without `source` or `id`
* an event in the binary mode whose headers have a different form of these names, for example `ce_id`
* an event in a format other than JSON, for example Protobuf
* a structured event or a batch with a `charset` other than `utf-8`, or with a content encoding
* a message with a header that starts with `ce-` and also a content type for structured events or batches
* an event with such a content type in the attribute `datacontenttype`
* a batch with an element that is not an object

The event broker can change the mode of the event, the whitespace in JSON data, and the escapes in JSON strings. The envelope stays valid.

## MCP and A2A

The proxy adds an envelope to these messages for a destination in the cluster:

* the MCP requests `tools/call`, `prompts/get`, and `resources/read`
* the A2A requests `message/send`, `message/stream`, `SendMessage`, and `SendStreamingMessage`
* the results of these requests in a JSON response

The HTTP header `x-rhodamine-flow-bin` has the same envelope. The proxy of the receiver removes both before the application receives the message.

The body must have the content type `application/json` and no content encoding, and the proxy reads it as UTF-8. Only the HTTP header has the envelope if a body is larger than 4 MiB. This is also true if the proxy finds no message in the body because of a different `charset`. A batch can have 4096 of these messages. With more, a request gets the status 413 and a response gets the status 502.

## Memory

The proxy keeps the message or the batch in memory while it verifies the envelopes. The value `wire.podMemoryMiB` limits the memory of all connections of one pod. The default is 512, and the lowest value is 256.

If a message exceeds this limit, the proxy closes the connection to the broker and increases the metric `rhodamine_wire_memory_refused_total`. A client that connects again can continue when other connections release their memory. If a consumer reaches the limit frequently, decrease `fetch.max.bytes` of the Kafka client or increase the limit.

## TLS to the broker

The proxy can add and verify envelopes only if it can read the messages.

| Connection of the client | `tls.mode` | Result |
| :--- | :--- | :--- |
| Kafka, plain text, with or without SASL | `Passthrough` (default) or `Intercept` | Envelopes operate |
| Kafka, TLS | `Passthrough` | Opaque |
| Kafka, TLS | `Intercept` | Envelopes operate |
| NATS, plain text | `Passthrough` or `Intercept` | Envelopes operate |
| NATS, TLS after the `INFO` line of the server | `Passthrough` or `Intercept` | Opaque |
| NATS, TLS before the `INFO` line of the server | `Passthrough` or `Intercept` | The connection does not operate with `protocol: NATS` |

On an opaque connection, these rules apply:

* The guards apply, also those with `httpMethods` or `mcpTools`.
* The messages of a producer get no envelope.
* A consumer gets only the label of the source. The proxy does not examine an envelope in a message.

For an opaque broker, declare the label in the policy. Give the source the highest label that the guards of the producers permit.

The proxy does not add TLS to a connection. If the client uses plain text, the proxy also sends plain text to the broker. The mode `Originate` is only for HTTP. If a different source or guard sets it for the address of the broker, the proxy resets a connection with plain text.

With `Intercept`, the client must trust the interception CA, and the wire proxy must trust the CA of the broker. The proxy has no client certificate, so a broker that requires one rejects the connection. See [TLS interception](tls-interception.md).

The proxy sends SASL messages to the broker without a change. The credentials are not in its logs.

## Test the clients and the policy

This test uses a Kafka broker in a [kind](https://kind.sigs.k8s.io) cluster without Rhodamine. It shows that the clients can use the broker, and that the API server and `rhodaminectl` accept the policy. The policy has no effect in this cluster.

1. Make a cluster and install the CRDs. Do this step in the root directory of the repository.

   ```sh
   kind create cluster --name events --image kindest/node:v1.37.0 --kubeconfig events.kubeconfig
   export KUBECONFIG=$PWD/events.kubeconfig
   kubectl apply --server-side -f deploy/helm/rhodamine/crds
   kubectl wait --for=condition=Established crd --all --timeout=60s
   ```

2. Save this configuration as `broker.yaml`:

   ```yaml
   apiVersion: v1
   kind: Namespace
   metadata:
     name: events-demo
   ---
   apiVersion: v1
   kind: Service
   metadata:
     name: broker
     namespace: events-demo
   spec:
     selector:
       app: broker
     ports:
       - port: 9092
   ---
   apiVersion: v1
   kind: Pod
   metadata:
     name: broker
     namespace: events-demo
     labels:
       app: broker
   spec:
     containers:
       - name: kafka
         image: apache/kafka:4.3.2
         env:
           - {name: KAFKA_NODE_ID, value: "1"}
           - {name: KAFKA_PROCESS_ROLES, value: "broker,controller"}
           - {name: KAFKA_LISTENERS, value: "PLAINTEXT://:9092,CONTROLLER://localhost:9093"}
           - {name: KAFKA_ADVERTISED_LISTENERS, value: "PLAINTEXT://broker.events-demo.svc:9092"}
           - {name: KAFKA_LISTENER_SECURITY_PROTOCOL_MAP, value: "PLAINTEXT:PLAINTEXT,CONTROLLER:PLAINTEXT"}
           - {name: KAFKA_CONTROLLER_LISTENER_NAMES, value: "CONTROLLER"}
           - {name: KAFKA_CONTROLLER_QUORUM_VOTERS, value: "1@localhost:9093"}
           - {name: KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR, value: "1"}
         readinessProbe:
           tcpSocket:
             port: 9092
   ```

3. Start the broker and the clients:

   ```sh
   kubectl apply -f broker.yaml
   kubectl run producer --namespace events-demo --image apache/kafka:4.3.2 --labels app=producer --command -- sleep infinity
   kubectl run consumer --namespace events-demo --image apache/kafka:4.3.2 --labels app=consumer --command -- sleep infinity
   kubectl wait pod --all --namespace events-demo --for condition=Ready --timeout 120s
   ```

4. Save the policy from [Select the protocol](#select-the-protocol) as `policy.yaml`, together with this dictionary:

   ```yaml
   ---
   apiVersion: rhodamine.isochore.github.io/v1alpha1
   kind: CompartmentDictionary
   metadata:
     name: default
   spec:
     epoch: 1
     compartments:
       - name: CustomerPII
         bitIndex: 0
   ```

5. Validate and apply the policy:

   ```sh
   rhodaminectl policy lint -f policy.yaml
   kubectl apply -f policy.yaml
   rhodaminectl policy lint --namespace events-demo
   ```

   Each `lint` command prints `1 policies, no findings`.

6. Send a record and read it:

   ```sh
   echo '{"order": 1}' | kubectl exec -i --namespace events-demo producer -- \
     /opt/kafka/bin/kafka-console-producer.sh --bootstrap-server broker.events-demo.svc:9092 --topic orders
   kubectl exec --namespace events-demo consumer -- \
     /opt/kafka/bin/kafka-console-consumer.sh --bootstrap-server broker.events-demo.svc:9092 --topic orders \
     --from-beginning --max-messages 1 --formatter-property print.offset=true --formatter-property print.headers=true
   ```

   The consumer prints the offset, the headers, and the value. The record has no envelope, because no wire proxy is in the path:

   ```text
   Offset:0	NO_HEADERS	{"order": 1}
   ```

7. Delete the cluster:

   ```sh
   kind delete cluster --name events --kubeconfig events.kubeconfig
   ```

## Related documents

* [Labels](../concepts/labels.md)
* [Policies](../concepts/policies.md)
* [Architecture](../concepts/architecture.md)
* [TLS interception](tls-interception.md)
* [Limits](../limits.md)
