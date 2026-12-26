//! Labels in the messages of protocols: MCP, NATS, DNS, and declassification.

use super::node::SANDBOX;
use super::*;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hickory_proto::op::{Edns, Message, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, TXT};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use lattice::proto::sink_guard::Action;
use lattice::proto::{
    DeclassifierBinding, JsonField, Protocol, PublicKey, SinkGuard, Usage, resource,
};
use lattice::{http_binding, message_binding};
use prost::Message as _;
use serde_json::{Value, json};
use sha2::Digest;
use socket2::SockRef;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio_util::task::AbortOnDropHandle;

fn rpc(tool: &str) -> Request<Body> {
    let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool}});
    let request = Request::post("/mcp")
        .header("host", "mcp.test")
        .header("content-type", "application/json");
    request.body(web::full(call.to_string())).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn guard_on_a_tool_selects_calls() {
    let host = TestNode::new().await;
    let external = host.external("external");
    let client = host
        .pod(
            "client",
            sandbox(1, vec![target("0.0.0.0/0", 0).guard(64, &[], &["pay_*"])]),
        )
        .await;
    client.taint(SECRET);
    let (events, stream) = channel();
    let stream = Arc::new(std::sync::Mutex::new(Some(stream)));
    serve(external.listen(80), move |request| {
        let stream = stream
            .lock()
            .unwrap()
            .take()
            .filter(|_| request.method() == "GET");
        async move {
            match stream {
                Some(stream) => Response::builder()
                    .header("content-type", "text/event-stream")
                    .body(stream)
                    .unwrap(),
                None => Response::new(web::full(
                    request.into_body().collect().await.unwrap().to_bytes(),
                )),
            }
        }
    });

    // A request without a body calls no tool.
    let mut http = http1(client.dial(external.at(80)).unwrap()).await;
    let mut listening = send(&mut http, get("/mcp")).await;
    assert_eq!(listening.status(), StatusCode::OK);
    events
        .send(Frame::data("data: 1\n\n".into()))
        .await
        .unwrap();
    assert_eq!(
        listening
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap(),
        "data: 1\n\n"
    );

    let mut http = http1(client.dial(external.at(80)).unwrap()).await;
    let (status, body) = text(send(&mut http, rpc("read")).await).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        !body.contains("rhodamine"),
        "an external host gets no label: {body}"
    );
    assert_eq!(
        text(send(&mut http, rpc("pay_out")).await).await.0,
        StatusCode::FORBIDDEN
    );
    for (kind, want) in [
        ("application/json; charset=utf-8", StatusCode::OK),
        ("application/json; charset=utf-7", StatusCode::FORBIDDEN),
        ("text/plain", StatusCode::FORBIDDEN),
    ] {
        let mut request = rpc("read");
        let headers = request.headers_mut();
        headers.insert("content-type", kind.parse().unwrap());
        assert_eq!(text(send(&mut http, request).await).await.0, want, "{kind}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn guard_on_a_json_field_selects_bodies() {
    let host = TestNode::new().await;
    let external = host.external("external");
    let inside = host.pod("inside", sandbox(2, vec![])).await;
    let ip = [10, 0, 0, 120].into();
    connections::service(&host, ip, &[&inside]).await;
    let guarded = |mut target: node::Target| {
        let field = |name: &str, values: &[&str]| JsonField {
            name: name.into(),
            values: values.iter().map(|v| (*v).into()).collect(),
        };
        target.sink(SinkGuard {
            name: "ns/policy/guard".into(),
            bounds: Some(node::ceiling(64)),
            json_fields: vec![field("mcp_servers", &[]), field("type", &["web_*"])],
            ..Default::default()
        });
        target
    };
    let targets = vec![
        guarded(only(&external).remove(0)),
        guarded(only(&inside).remove(0)),
        target("10.0.0.120", 80),
    ];
    let client = host.pod("client", sandbox(1, targets)).await;
    client.taint(SECRET);
    let (sender, mut complete) = mpsc::unbounded_channel();
    for app in [&external, &inside] {
        let sender = sender.clone();
        serve(app.listen(80), move |request| {
            let sender = sender.clone();
            async move {
                let body = request.into_body().collect().await;
                if let Ok(body) = body {
                    sender.send(body.to_bytes().len()).unwrap();
                }
                Response::new(web::full(""))
            }
        });
    }
    let put = |kind: &str, body: String| {
        let request = Request::put("/v1/messages").header("host", "api.test");
        let request = request.header("content-type", kind);
        request.body(web::full(body)).unwrap()
    };
    let json = "application/json";
    let long = |end: &str| format!(r#"{{"text":"{}"{end}"#, "a".repeat(5 << 20));
    for (name, kind, body, want) in [
        (
            "no field",
            json,
            r#"{"type":"text"}"#.into(),
            StatusCode::OK,
        ),
        (
            "a member",
            json,
            r#"{"mcpServers":[]}"#.into(),
            StatusCode::FORBIDDEN,
        ),
        (
            "a value",
            json,
            r#"[{"type":"web_search"}]"#.into(),
            StatusCode::FORBIDDEN,
        ),
        (
            "not JSON",
            json,
            "{} mcp_servers".into(),
            StatusCode::FORBIDDEN,
        ),
        ("a form", "text/plain", "a".into(), StatusCode::FORBIDDEN),
        ("no body", "text/plain", String::new(), StatusCode::OK),
        ("a stream", json, long("}"), StatusCode::OK),
        (
            "the end of a stream",
            json,
            long(r#","mcp_servers":[]}"#),
            StatusCode::FORBIDDEN,
        ),
        (
            "an incomplete stream",
            json,
            long(""),
            StatusCode::FORBIDDEN,
        ),
    ] {
        for to in [external.at(80), SocketAddr::new(ip, 80)] {
            let mut http = http1(client.dial(to).unwrap()).await;
            let length = body.len();
            let status = send(&mut http, put(kind, body.clone())).await.status();
            assert_eq!(status, want, "{name} to {to}");
            let got = complete.try_recv().ok();
            let is_complete = status == StatusCode::OK;
            assert_eq!(got, is_complete.then_some(length), "{name} to {to}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn copy_in_a_body_has_no_destination() {
    let host = TestNode::new().await;
    let gateway = host.internal("gateway");
    let server = host.pod("server", leases(1, vec![])).await;
    let client = host.pod("client", sandbox(2, only(&gateway))).await;
    serve(server.listen(80), async |_| Response::new(web::full("ok")));
    let (sender, mut requests) = mpsc::channel(1);
    serve(gateway.listen(80), move |request| {
        let sender = sender.clone();
        async move {
            let header = request.headers()[FLOW_HEADER].clone();
            let body = request.into_body().collect().await.unwrap().to_bytes();
            sender.send((header, body)).await.unwrap();
            Response::new(web::full(""))
        }
    });
    client.taint(PII);
    let mut to_gateway = http1(client.dial(gateway.at(80)).unwrap()).await;
    let mut to_server = http1(gateway.dial(server.at(80)).unwrap()).await;
    for case in ["no header", "both", "different label"] {
        let answer = send(&mut to_gateway, rpc("a")).await;
        assert_eq!(answer.status(), StatusCode::OK);
        let (header, body) = requests.recv().await.unwrap();
        let mut body: Value = serde_json::from_slice(&body).unwrap();
        let value = &mut body["params"]["_meta"]["io.github.isochore.rhodamine/flow"];
        let mut copy = lattice::decode_header(value.as_str().unwrap().as_bytes()).unwrap();
        let sent = lattice::decode_header(header.as_bytes()).unwrap();
        assert_eq!((copy.destination.len(), sent.destination.len()), (0, 18));
        assert_eq!((&copy.nonce, &copy.label), (&sent.nonce, &sent.label));

        let mut request = rpc("a");
        if case == "different label" {
            copy.label = Label::BOTTOM.with_epoch(1).to_bytes().to_vec();
            let key = host.node.keys.current(Usage::Live);
            lattice::sign(&key.signing, &mut copy).unwrap();
            *value = lattice::encode_header(&copy).into();
        }
        if case != "no header" {
            request.headers_mut().insert(FLOW_HEADER, header);
        }
        *request.body_mut() = web::full(body.to_string());
        let status = text(send(&mut to_server, request).await).await.0;
        let want = match case {
            "different label" => StatusCode::FORBIDDEN,
            _ => StatusCode::OK,
        };
        assert_eq!(status, want, "{case}");
        assert_eq!(server.label().compartments, PII.compartments, "{case}");
    }
    assert_eq!(rejected(&host).await, "replay");
}

/// A NATS server for one client. The test sends the operations of the server.
pub async fn nats(app: &App, client: &App) -> (TcpStream, BufReader<TcpStream>) {
    let listener = app.listen(4222);
    let mut client = client.dial(app.at(4222)).unwrap();
    let (mut server, _) = listener.accept().await.unwrap();
    server
        .write_all(b"INFO {\"headers\":true,\"max_payload\":1048576}\r\n")
        .await
        .unwrap();
    let mut server = BufReader::new(server);
    let mut info = [0; 5];
    client.read_exact(&mut info).await.unwrap();
    client
        .write_all(b"CONNECT {\"headers\":true}\r\n")
        .await
        .unwrap();
    assert!(line(&mut server).await.starts_with("CONNECT"));
    (client, server)
}

async fn line(stream: &mut BufReader<TcpStream>) -> String {
    let mut line = String::new();
    stream.read_line(&mut line).await.unwrap();
    line
}

/// Reads until `end`.
pub async fn until(stream: &mut TcpStream, end: &str) -> String {
    let mut got = Vec::new();
    let read = async {
        while !got.ends_with(end.as_bytes()) {
            got.push(stream.read_u8().await.unwrap());
        }
    };
    tokio::time::timeout(Duration::from_secs(5), read)
        .await
        .expect(end);
    String::from_utf8(got).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn broker_messages_carry_labels() {
    let host = TestNode::new().await;
    let broker = host.internal("broker");
    let targets = |max| {
        vec![
            target("0.0.0.0/0", 0)
                .protocol(Protocol::Nats)
                .guard(max, &["POST"], &[]),
        ]
    };
    let producer = host.pod("producer", sandbox(1, targets(255))).await;
    let consumer = host.pod("consumer", sandbox(2, targets(64))).await;

    producer.taint(PII);
    let (mut client, mut server) = nats(&broker, &producer).await;
    client
        .write_all(b"PUB orders 5\r\nhello\r\n")
        .await
        .unwrap();
    let sizes = line(&mut server).await;
    let [_, "orders", header, total] = sizes.split_whitespace().collect::<Vec<_>>()[..] else {
        panic!("{sizes}")
    };
    let mut message = vec![0; total.parse().unwrap()];
    server.read_exact(&mut message).await.unwrap();
    let message = String::from_utf8(message).unwrap();
    assert!(
        message.contains(FLOW_HEADER) && message.ends_with("hello"),
        "{message}"
    );
    drop((client, server));

    let (mut client, mut server) = nats(&broker, &consumer).await;
    let forged = format!("NATS/1.0\r\n{FLOW_HEADER}: Zm9yZ2Vk\r\n\r\nbad");
    let ping = "PING\r\n";
    server
        .write_all(
            format!(
                "HMSG orders 1 {} {}\r\n{forged}\r\n{ping}",
                forged.len() - 3,
                forged.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    assert!(
        until(&mut client, ping)
            .await
            .ends_with(&format!("}}\r\n{ping}")),
        "the client gets no invalid message"
    );
    assert_eq!(rejected(&host).await, "malformed");
    assert_eq!(consumer.label(), Label::BOTTOM);

    server
        .write_all(format!("HMSG orders 1 {header} {total}\r\n{message}\r\n").as_bytes())
        .await
        .unwrap();
    until(&mut client, "hello\r\n").await;
    assert_eq!(consumer.label().compartments, PII.compartments);

    // An operation without a message also carries data, for example in the name of a subject.
    client.write_all(b"SUB public 1\r\n").await.unwrap();
    assert_eq!(line(&mut server).await, "SUB public 1\r\n");
    consumer
        .set_policy(sandbox(
            3,
            targets(64)
                .into_iter()
                .map(|t| t.guard(64, &[], &[]))
                .collect(),
        ))
        .await;
    consumer.taint(SECRET);
    client.write_all(b"SUB secret 2\r\n").await.unwrap();
    assert!(server.fill_buf().await.is_ok_and(|b| b.is_empty()) || server.read_u8().await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn message_waits_for_the_key_of_its_node() {
    let host = TestNode::new().await;
    let broker = host.internal("broker");
    let consumer = host
        .pod(
            "consumer",
            sandbox(1, vec![target("0.0.0.0/0", 0).protocol(Protocol::Nats)]),
        )
        .await;
    let (mut client, mut server) = nats(&broker, &consumer).await;
    until(&mut client, "\r\n").await;

    let key = ed25519_dalek::SigningKey::from_bytes(&[3; 32]);
    let binding = lattice::message_binding("orders", "", &sha2::Sha256::digest("hello").into());
    let mut envelope = lattice::proto::FlowEnvelope {
        usage: Usage::Stored.into(),
        key_epoch: 9,
        label: PII.with_epoch(1).to_bytes().to_vec(),
        issued_at_unix_ms: wire::keys::now_ms(),
        nonce: vec![1; 16],
        binding_sha256: binding.to_vec(),
        source_workload_id: "spiffe://test/ns/ns/sa/other".into(),
        attesting_node_id: "node-new".into(),
        ..Default::default()
    };
    lattice::sign(&key, &mut envelope).unwrap();
    let block = format!(
        "NATS/1.0\r\n{FLOW_HEADER}: {}\r\n\r\nhello",
        lattice::encode_header(&envelope)
    );
    let message = format!(
        "HMSG orders 1 {} {}\r\n{block}\r\nPING\r\n",
        block.len() - 5,
        block.len()
    );
    let mut deliver = async || {
        server.write_all(message.as_bytes()).await.unwrap();
        until(&mut client, "PING\r\n").await
    };

    // Without the agent, the key can exist, so the envelope is not wrong.
    host.node.store.write().unwrap().current = false;
    assert_eq!(deliver().await, "PING\r\n");
    host.node.store.write().unwrap().current = true;
    let count = |text: &str| {
        text.lines()
            .filter(|l| l.contains("unknown_key") && l.ends_with(" 1"))
            .count()
    };
    assert_eq!(count(&host.node.metrics.text()), 0);
    assert_eq!(deliver().await, "PING\r\n");
    assert_eq!(rejected(&host).await, "unknown_key");
    assert_eq!(count(&host.node.metrics.text()), 1);

    let key = PublicKey {
        node: "node-new".into(),
        usage: Usage::Stored.into(),
        epoch: 9,
        key: key.verifying_key().to_bytes().to_vec(),
        not_before_unix_ms: 0,
        not_after_unix_ms: i64::MAX,
        proof: Vec::new(),
    };
    host.apply([(
        "key/node-new/2/9".to_owned(),
        resource::Kind::PublicKey(key),
    )])
    .await;
    assert_eq!(consumer.label(), Label::BOTTOM);
    assert!(deliver().await.contains("hello"));
    assert_eq!(consumer.label().compartments, PII.compartments);
}

/// Answers a query with a record of its type, or with more records for a name such as `many-150.test`.
fn answer(query: &[u8]) -> Vec<u8> {
    let query = Message::from_vec(query).unwrap();
    let question = query.queries[0].clone();
    let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
    let name = question.name().to_string();
    let label = name.split('.').next().unwrap();
    let count = label.strip_prefix("many-").map(|n| n.parse().unwrap());
    for last in 1..=count.unwrap_or(1) {
        let data = match question.query_type() {
            RecordType::TXT => RData::TXT(TXT::try_new([*b"data"].into_iter()).unwrap()),
            _ => RData::A(A::new(192, 0, count.unwrap_or(2), last)),
        };
        reply.add_answer(Record::from_rdata(question.name().clone(), 60, data));
    }
    reply.add_query(question);
    reply.to_vec().unwrap()
}

fn answer_udp(udp: UdpSocket) {
    tokio::spawn(async move {
        let mut buffer = [0; 1500];
        while let Ok((length, client)) = udp.recv_from(&mut buffer).await {
            udp.send_to(&answer(&buffer[..length]), client)
                .await
                .unwrap();
        }
    });
}

/// Answers the queries on port 53.
pub fn resolver(app: &App) {
    answer_udp(app.udp("listen", app.at(53)));
    let tcp = app.listen(53);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = tcp.accept().await {
            while let Ok(length) = stream.read_u16().await {
                let mut query = vec![0; length.into()];
                stream.read_exact(&mut query).await.unwrap();
                let reply = answer(&query);
                stream.write_u16(reply.len() as u16).await.unwrap();
                stream.write_all(&reply).await.unwrap();
            }
        }
    });
}

async fn resolve(client: &App, server: &App, name: &str, kind: RecordType) -> Message {
    ask(&client.udp("dial", server.at(53)), name, kind).await
}

pub fn query(name: &str, kind: RecordType) -> Vec<u8> {
    let mut query = Message::query();
    query.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
    query.to_vec().unwrap()
}

pub async fn ask(socket: &UdpSocket, name: &str, kind: RecordType) -> Message {
    socket.send(&query(name, kind)).await.unwrap();
    let mut buffer = [0; 1500];
    let length = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    Message::from_vec(&buffer[..length]).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn dns_answers_give_rules_and_labels() {
    let host = TestNode::new().await;
    let dns = host.internal("dns");
    resolver(&dns);
    let label = |bit: u32| Label {
        compartments: 1 << bit,
        ..Label::BOTTOM
    };
    let client = host
        .pod(
            "client",
            sandbox(
                1,
                vec![
                    target("0.0.0.0/0", 0).source(label(0)).guard(64, &[], &[]),
                    target("10.0.0.0/25", 0),
                    target("*.example.com", 443).source(label(1)),
                    target("api.example.com", 443).source(label(2)),
                    target("other.test", 443).source(label(3)),
                    target("guarded.test", 443).guard(255, &[], &[]),
                    target("strict.test", 443).guard(64, &[], &[]),
                ],
            ),
        )
        .await;
    let sources = |app: &App| {
        let maps = app.host.node.maps().unwrap();
        let store = app.host.node.store.read().unwrap();
        let policy = store.policy("policy/1").unwrap();
        let address = "192.0.2.1:443".parse().unwrap();
        let rules = app
            .host
            .node
            .names
            .rules(&maps, &policy, address, 6)
            .unwrap();
        let key = maps.fqdn_rules.keys().unwrap()[0];
        let kernel = Label::from(maps.fqdn_rules.get(&key).unwrap().unwrap().rule.source);
        assert_eq!(store.source(&rules).with_epoch(0), kernel);
        kernel.compartments
    };

    // Only the most specific pattern applies to a name.
    assert_eq!(
        resolve(&client, &dns, "api.example.com.", RecordType::A)
            .await
            .answers
            .len(),
        1
    );
    assert_eq!(sources(&client), 0b0100);
    // Two hosts have one address, so both rules apply to it.
    resolve(&client, &dns, "other.test.", RecordType::A).await;
    assert_eq!(sources(&client), 0b1100);
    assert_eq!(client.label(), Label::BOTTOM, "an address is not data");

    // Data gives the label of the external rule and of the pattern.
    resolve(&client, &dns, "db.svc.cluster.local.", RecordType::TXT).await;
    resolve(&client, &dns, "5.0.0.10.in-addr.arpa.", RecordType::TXT).await;
    assert_eq!(client.label(), Label::BOTTOM);
    resolve(&client, &dns, "api.example.com.", RecordType::TXT).await;
    assert_eq!(client.label().compartments, 0b0101);

    // A name can carry data out.
    client.taint(SECRET);
    for (name, count) in [
        ("db.svc.cluster.local.", 1),
        ("5.0.0.10.in-addr.arpa.", 1),
        ("secret.attacker.test.", 0),
        ("secret.5.0.0.10.in-addr.arpa.", 0),
        ("5.0.0.11.in-addr.arpa.", 0),
        (
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.",
            0,
        ),
    ] {
        assert_eq!(
            resolve(&client, &dns, name, RecordType::A)
                .await
                .answers
                .len(),
            count,
            "{name}"
        );
    }
    // The pod cannot put data into a query for an address of an exact name in a guard.
    for (name, kind, code) in [
        ("guarded.test.", RecordType::A, ResponseCode::NoError),
        ("GUARDED.test.", RecordType::HTTPS, ResponseCode::NoError),
        ("guarded.test.", RecordType::TXT, ResponseCode::Refused),
        ("a.guarded.test.", RecordType::A, ResponseCode::Refused),
        ("strict.test.", RecordType::A, ResponseCode::Refused),
        ("other.test.", RecordType::A, ResponseCode::Refused),
    ] {
        let reply = resolve(&client, &dns, name, kind).await;
        assert_eq!(reply.metadata.response_code, code, "{name} {kind}");
    }
}

// A virtual machine can lose a packet above its MTU, and no fragment passes the border of a sandbox.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn sandbox_uses_tcp_for_a_large_answer() {
    let host = TestNode::new().await;
    let dns = host.internal("dns");
    resolver(&dns);
    let client = host.pod("client", sandbox(1, vec![])).await;
    let mut query = Message::from_vec(&query("many-150.test.", RecordType::A)).unwrap();
    let mut edns = Edns::new();
    edns.set_max_payload(4096);
    query.set_edns(edns);
    let socket = client.udp("dial", dns.at(53));
    socket.send(&query.to_vec().unwrap()).await.unwrap();
    let mut buffer = [0; 4096];
    let answer = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut buffer)).await;
    let length = answer.expect("the answer does not arrive").unwrap();
    let reply = Message::from_vec(&buffer[..length]).unwrap();
    assert_eq!(reply.metadata.truncation, *SANDBOX);
    assert_eq!(reply.answers.len(), if *SANDBOX { 0 } else { 150 });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn queries_leave_space_for_the_exact_names() {
    let exact = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let host = TestNode::with_resolver(exact.local_addr().unwrap()).await;
    let later = host.second().await;
    answer_udp(exact);
    let dns = host.internal("dns");
    resolver(&dns);
    let targets = |ports| {
        (1..=ports)
            .map(|port| target("*.example.com", port))
            .collect::<Vec<_>>()
    };
    let count = |id| {
        let keys = host.node.maps().unwrap().fqdn_rules.keys().unwrap();
        keys.iter().filter(|key| key.policy == id).count()
    };
    let (of_set, of_all) = (8192, 65536);
    let mut pods = Vec::new();
    // Each answer has 150 addresses with 64 ports.
    for id in 1..=of_all / of_set + 1 {
        let set = sandbox(id, targets(64));
        let pod = host.pod(&format!("client-{id}"), set).await;
        let reply = resolve(&pod, &dns, "many-150.example.com.", RecordType::A).await;
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        let left = of_all.saturating_sub((id - 1) * of_set);
        assert_eq!(count(id), left.min(of_set) as usize, "{id}");
        pods.push(pod);
    }

    // A later process counts the rules of an earlier one.
    let pod = later.pod("later", sandbox(1, targets(64))).await;
    let reply = resolve(&pod, &dns, "many-140.example.com.", RecordType::A).await;
    assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(count(1), of_set as usize);

    // The addresses of each name count, also when the names have the same addresses.
    let pod = later.pod("names", sandbox(99, targets(1))).await;
    for n in 1..=of_set / 150 + 1 {
        let name = format!("many-150.{n}.example.com.");
        let reply = resolve(&pod, &dns, &name, RecordType::A).await;
        let want = match n * 150 > of_set {
            true => ResponseCode::ServFail,
            false => ResponseCode::NoError,
        };
        assert_eq!(reply.metadata.response_code, want, "{n}");
    }

    // A new policy set keeps each rule, and gets no more rules than a query can add.
    pods[0].set_policy(sandbox(100, targets(65))).await;
    assert_eq!(count(100), of_set as usize);

    let mut exact = targets(64);
    exact.push(target("exact.test", 443));
    pods[1].set_policy(sandbox(101, exact)).await;
    let wait = async {
        while count(101) <= of_set as usize {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), wait)
        .await
        .expect("the exact name has no rule");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn labels_move_with_dns_messages() {
    let host = TestNode::new().await;
    let other = host.second().await;
    let service_ip = [10, 0, 0, 120].into();
    let cases = [(&host, false), (&other, false), (&other, true)];
    for (number, (node, with_service)) in (0..).zip(cases) {
        for tcp in [false, true] {
            let id = 4 * number + 2 * u32::from(tcp) + 1;
            let names = ["dns", "client"].map(|name| format!("{name}-{id}"));
            let server = node.pod(&names[0], sandbox(id, vec![])).await;
            let client = host.pod(&names[1], sandbox(id + 1, vec![])).await;
            resolver(&server);
            let mut to = server.at(53);
            if with_service {
                to.set_ip(service_ip);
                connections::service(&host, service_ip, &[&server]).await;
            }
            client.taint(SECRET);
            server.taint(PII);
            let ask = async || {
                let mut query = Message::query();
                let name = Name::from_ascii("db.svc.cluster.local.").unwrap();
                query.add_query(Query::query(name.clone(), RecordType::A));
                if !tcp {
                    let socket = client.udp("dial", to);
                    return ask(&socket, &name.to_ascii(), RecordType::A).await;
                }
                let query = query.to_vec().unwrap();
                let mut stream = client.dial(to).unwrap();
                stream.write_u16(query.len() as u16).await.unwrap();
                stream.write_all(&query).await.unwrap();
                let mut reply = vec![0; stream.read_u16().await.unwrap().into()];
                stream.read_exact(&mut reply).await.unwrap();
                Message::from_vec(&reply).unwrap()
            };
            let case = format!("{} {with_service} {tcp}", node.node.name);
            assert_eq!(ask().await.answers.len(), 1, "{case}");
            assert_eq!(server.label(), SECRET.join(PII), "{case}");
            assert_eq!(client.label(), SECRET.join(PII), "{case}");
            if with_service {
                let endpoint = Box::leak(server.ip.to_string().into_boxed_str());
                let guarded = target(endpoint, 0).guard(64, &[], &[]);
                client.set_policy(sandbox(id + 100, vec![guarded])).await;
                let reply = ask().await;
                assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn number_of_calls_and_events_has_a_limit() {
    let host = TestNode::new().await;
    let server = host.pod("server", sandbox(1, vec![])).await;
    let client = host.pod("client", sandbox(2, only(&server))).await;
    let batch = |item: &str, count| format!("[{}]", vec![item; count].join(","));
    let results = batch(r#"{"jsonrpc":"2.0","id":1,"result":{}}"#, 4097);
    serve(server.listen(80), move |request| {
        let results = results.clone();
        async move {
            let is_call = request.uri().path() == "/call";
            let body = request.into_body().collect().await.unwrap().to_bytes();
            let body = if is_call { results.into() } else { body };
            let response = Response::builder().header("content-type", "application/json");
            response.body(web::full(body)).unwrap()
        }
    });
    let mut http = http1(client.dial(server.at(80)).unwrap()).await;
    let mut post = async |path, kind, body: String| {
        let request = Request::post(path)
            .header("host", "server.test")
            .header("content-type", kind);
        text(send(&mut http, request.body(web::full(body)).unwrap()).await).await
    };

    let rest = batch(r#"{"id": 1, "id": 2}"#, 5000);
    let answer = post("/rest", "application/json", rest.clone()).await;
    assert!(answer == (StatusCode::OK, rest));
    let call = r#"{"method":"tools/call","params":{}}"#;
    let event = r#"{"specversion":"1.0","id":"1","source":"/s"}"#;
    let (rpc, events) = ("application/json", "application/cloudevents-batch+json");
    for (path, kind, item, count, want) in [
        ("/echo", rpc, call, 4096, StatusCode::OK),
        ("/echo", rpc, call, 4097, StatusCode::PAYLOAD_TOO_LARGE),
        ("/echo", events, event, 4096, StatusCode::OK),
        ("/echo", events, event, 4097, StatusCode::PAYLOAD_TOO_LARGE),
        ("/call", rpc, call, 1, StatusCode::BAD_GATEWAY),
    ] {
        let (status, _) = post(path, kind, batch(item, count)).await;
        assert_eq!(status, want, "{path} {kind} {count}");
    }
}

/// Waits until this number of MiB is, or is not, free for the pod. A reservation of the test could refuse the memory
/// that the proxy asks for at the same time.
async fn until_free(host: &TestNode, pod: &str, mib: usize, free: bool) {
    let pod = host.node.store.read().unwrap().pods[pod].clone();
    let wait = async {
        while (pod.memory.available_permits() >= mib << 10) != free {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    // The connection to a server that does not read closes after 10 seconds.
    let ended = tokio::time::timeout(Duration::from_secs(15), wait).await;
    assert!(ended.is_ok(), "{} {mib} MiB, want {free}", pod.name);
}

/// The limit for a pod in the tests is 64 MiB.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn events_have_the_memory_limit_of_the_pod() {
    let host = TestNode::new().await;
    let server = host.pod("server", sandbox(1, vec![])).await;
    let client = host.pod("client", sandbox(2, only(&server))).await;
    let (events, body) = channel();
    let body = Arc::new(std::sync::Mutex::new(Some(body)));
    serve(server.listen(80), move |_| {
        let body = body.lock().unwrap().take().unwrap();
        async {
            let response = Response::builder().header("content-type", "text/event-stream");
            response.body(body).unwrap()
        }
    });
    let socket = client.dial(server.at(80)).unwrap();
    // The kernel must not hold a complete event.
    SockRef::from(&socket)
        .set_recv_buffer_size(1 << 20)
        .unwrap();
    let mut http = http1(socket).await;
    let mut response = send(&mut http, rpc("a")).await.into_body();
    let pod = host.node.store.read().unwrap().pods["pod/client"].clone();
    // The connection of the client and the connection to the server use 128 KiB each.
    let free = (64 << 20) - (192 << 10);
    assert!(pod.reserve(&host.node, free).is_err());

    let text = |size: usize| [b"data: ", &vec![b'a'; size][..]].concat();
    let complete = [text(10 << 20), b"\n\n".to_vec()].concat();
    let mut left = complete.len();
    events.send(Frame::data(complete.into())).await.unwrap();
    while left > 0 {
        let is_first = left > 10 << 20;
        let frame = response.frame().await.unwrap().unwrap();
        // The client does not have the complete event, so the proxy keeps it.
        assert!(!is_first || pod.reserve(&host.node, 55 << 20).is_err());
        left -= frame.into_data().unwrap().len();
    }
    until_free(&host, "pod/client", 63, true).await;

    events
        .send(Frame::data(text(4 << 20).into()))
        .await
        .unwrap();
    until_free(&host, "pod/client", 60, false).await;
    until_free(&host, "pod/client", 55, true).await;
    events
        .send(Frame::data(text(8 << 20).into()))
        .await
        .unwrap();
    let end = tokio::time::timeout(Duration::from_secs(5), response.frame()).await;
    assert!(end.expect("the stream is open").is_none_or(|f| f.is_err()));
    until_free(&host, "pod/client", 63, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn changed_bodies_have_the_memory_limit_of_the_pod() {
    let text = "a".repeat(4_000_000);
    let answer = json!({"jsonrpc": "2.0", "id": 1, "result": {"text": text}}).to_string();
    let call = json!({"method": "tools/call", "params": {"name": "a", "text": text}}).to_string();
    // The kernel must not hold a complete body.
    let small = |socket: SockRef| socket.set_recv_buffer_size(64 << 10).unwrap();
    for (is_h2, path) in [
        (false, "/"),
        (true, "/"),
        (false, "/small"),
        (true, "/small"),
    ] {
        let host = TestNode::new().await;
        let gateway = host.internal("gateway");
        // With leases, all requests go through the proxy, also those of the gateway.
        let server = host.pod("server", leases(1, vec![])).await;
        let targets = vec![target("0.0.0.0/0", 0)];
        let client = host.pod("client", sandbox(2, targets)).await;
        let (opened, mut requests) = mpsc::unbounded_channel();
        for app in [&gateway, &server] {
            let (opened, answer) = (opened.clone(), answer.clone());
            let listener = app.listen(80);
            small((&listener).into());
            serve(listener, move |request| {
                opened.send(request).unwrap();
                let response = Response::builder().header("content-type", "application/json");
                let response = response.body(web::full(answer.clone())).unwrap();
                async move {
                    if path == "/" {
                        std::future::pending::<()>().await;
                    }
                    response
                }
            });
        }
        let mut request = rpc("a");
        // The side that gets the changed body does not read it.
        for (app, holder) in [(&gateway, "pod/client"), (&server, "pod/server")] {
            let mut from = &client;
            if path == "/" {
                request = rpc("a");
                *request.body_mut() = web::full(call.clone());
            } else if holder == "pod/server" {
                // The server adds an envelope only to the answer to an envelope, so the gateway
                // sends the request of the client again.
                from = &gateway;
            }
            let origin = if is_h2 { "http://mcp.test" } else { "" };
            *request.uri_mut() = format!("{origin}{path}").parse().unwrap();
            let socket = from.dial(app.at(80)).unwrap();
            small((&socket).into());
            let response = AbortOnDropHandle::new(if is_h2 {
                tokio::spawn(http2(socket).await.send_request(request))
            } else {
                tokio::spawn(http1(socket).await.send_request(request))
            });
            let mut open = requests.recv().await.unwrap();
            let mut body = Bytes::new();
            let response = if path == "/" {
                Err(response)
            } else {
                body = open.body_mut().collect().await.unwrap().to_bytes();
                let response = response.await.unwrap().unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                Ok(response)
            };
            let pod = host.node.store.read().unwrap().pods[holder].clone();
            let is_full = pod.reserve(&host.node, 61 << 20).is_err();
            assert!(is_full, "{is_h2} {path} {holder}");
            drop(response);
            request = Request::from_parts(open.into_parts().0, web::full(body));
        }
        until_free(&host, "pod/client", 63, true).await;
        until_free(&host, "pod/server", 63, true).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn declassifier_lowers_the_label() {
    let host = TestNode::new().await;
    let external = host.external("external");
    let redirect = |binding: &str| {
        let mut target = target("0.0.0.0/0", 0);
        target.sink(SinkGuard {
            name: "ns/policy/guard".into(),
            bounds: Some(node::ceiling(64)),
            http_methods: vec!["POST".into()],
            action: Action::RedirectToDeclassifier.into(),
            binding: binding.into(),
            ..Default::default()
        });
        target
    };
    let client = host
        .pod("client", sandbox(1, vec![redirect("ns/scrubber")]))
        .await;
    let scrubber = host.pod_with("scrubber", sandbox(2, vec![]), |pod| {
        pod.binding = "ns/scrubber".into();
        pod.attested = true;
    });
    let scrubber = scrubber.await;
    let binding = |endpoint: &str| {
        let name = endpoint.split_once("//").map_or("later", |_| "scrubber");
        let binding = DeclassifierBinding {
            namespace: "ns".into(),
            name: name.into(),
            service_account: "scrubber".into(),
            endpoint: endpoint.into(),
            max_integrity: 255,
            min_secrecy: 0,
            removable_compartments: u64::MAX,
            ..Default::default()
        };
        (
            format!("binding/ns/{name}"),
            resource::Kind::Binding(binding),
        )
    };
    let service = |app: &App| {
        let endpoints = lattice::proto::service::Endpoints {
            ips: vec![app.ip.to_string()],
            ports: [(8080, 80)].into(),
        };
        let service = lattice::proto::Service {
            cluster_ips: vec!["10.0.0.120".into()],
            ports: vec![8080],
            endpoints: vec![endpoints],
            ..Default::default()
        };
        (
            "service/ns/scrubber".into(),
            resource::Kind::Service(service),
        )
    };
    host.apply([
        binding("http://scrubber.ns.svc.cluster.local:8080/clean"),
        binding(""),
        service(&scrubber),
    ])
    .await;
    let (asked, answer) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let (messages, mut message) = mpsc::unbounded_channel();
    let signals = (asked.clone(), answer.clone(), messages.clone());
    serve(scrubber.listen(80), move |request| {
        let (asked, answer, messages) = signals.clone();
        async move {
            let (head, body) = request.into_parts();
            let original = |name| head.headers[name].to_str().unwrap();
            let target = format!(
                "{} {} {}",
                original("x-forwarded-method"),
                original("x-forwarded-host"),
                head.uri
            );
            let body = body.collect().await.unwrap().to_bytes();
            let clean = String::from_utf8_lossy(&body).replace("secret", &target);
            if clean.contains("slow") {
                asked.notify_one();
                answer.notified().await;
            }
            let kind = match clean.contains("to text") {
                true => "text/plain",
                false => head.headers["content-type"].to_str().unwrap(),
            };
            let output = Bytes::from(clean);
            messages
                .send((head.headers.clone(), output.clone()))
                .unwrap();
            Response::builder()
                .header("x-rhodamine-declassify", "secrecy=32")
                .header("content-type", kind)
                .body(web::full(output))
                .unwrap()
        }
    });
    let inside = host.internal("inside");
    for app in [&external, &inside] {
        let messages = messages.clone();
        serve(app.listen(80), move |request| {
            let messages = messages.clone();
            async move {
                let (head, body) = request.into_parts();
                let body = body.collect().await.unwrap().to_bytes();
                messages.send((head.headers.clone(), body.clone())).unwrap();
                let host = head.headers["host"].as_bytes();
                Response::new(web::full([host, b" ", &body].concat()))
            }
        });
    }

    // The envelope is valid, and the signature does not include the unknown field.
    let pod = host.node.store.read().unwrap().pods["pod/client"].clone();
    let binding = message_binding("/a", "1", &sha2::Sha256::digest("a secret").into());
    let envelope = host
        .node
        .sign(&pod, Usage::Stored, Label::BOTTOM, binding, None);
    let mut envelope = envelope.unwrap().encode_to_vec();
    prost::encoding::string::encode(1000, &"hidden".into(), &mut envelope);
    let envelope = STANDARD.encode(envelope);

    client.taint(SECRET);
    let mut http = http1(client.dial(external.at(80)).unwrap()).await;
    let post = |is_reversed| {
        let mut headers = [
            ("host", "hidden.test"),
            ("x-forwarded-method", "hidden"),
            ("x-forwarded-host", "hidden"),
            ("x-forwarded-uri", "hidden"),
            ("x-forwarded-for", "192.0.2.1"),
            ("connection", "x-listed, te"),
            ("x-listed", "hidden"),
            ("te", "trailers"),
            ("trailer", "x-hidden"),
            ("expect", "100-continue"),
            ("x-two", "a"),
            ("x-two", "b"),
            ("x-space", " a\t "),
            ("ce-specversion", "1.0"),
            ("ce-source", "/a"),
            ("ce-id", "1"),
            ("ce-rhodamineflow", &envelope),
            ("content-type", "text/plain"),
        ];
        if is_reversed {
            headers.reverse();
        }
        let request = headers.into_iter().fold(
            Request::post("http://sink.test/sink"),
            |request, (name, value)| request.header(name, value),
        );
        request.body(web::full("a secret")).unwrap()
    };
    // The proxy writes these headers for the sink. The declassifier must see all others.
    let own = [
        "host",
        "content-type",
        "content-encoding",
        "content-length",
        FLOW_HEADER,
    ];
    let mut compare = async || {
        let (seen, output) = message.try_recv().unwrap();
        let (got, body) = message.try_recv().unwrap();
        for name in got.keys().filter(|name| !own.contains(&name.as_str())) {
            let values = Vec::from_iter(got.get_all(name));
            let seen = seen.get_all(name).iter().take(values.len());
            assert_eq!(values, Vec::from_iter(seen), "{name}");
        }
        assert_eq!(body, output);
        let receipt = host.report(|r| match r {
            Report::Receipt(r) => serde_json::from_slice::<Value>(&r.dsse_json).ok(),
            _ => None,
        });
        let statement = STANDARD.decode(receipt.await["payload"].as_str().unwrap());
        let statement: Value = serde_json::from_slice(&statement.unwrap()).unwrap();
        let digest = format!("{:x}", Bytes::from_owner(sha2::Sha256::digest(&output)));
        assert_eq!(statement["subject"][0]["digest"]["sha256"], digest);
        Vec::from_iter(got.iter().map(|(name, _)| name.to_string()))
    };
    let want = (
        StatusCode::OK,
        "sink.test a POST sink.test /clean".to_owned(),
    );
    let mut second = http2(client.dial(external.at(80)).unwrap()).await;
    let mut orders = Vec::new();
    for is_reversed in [false, true] {
        assert_eq!(text(send(&mut http, post(is_reversed)).await).await, want);
        orders.push(compare().await);
        let response = second.send_request(post(is_reversed)).await.unwrap();
        assert_eq!(text(response).await, want);
        orders.push(compare().await);
    }
    // The order of the headers can carry data of the application.
    assert_eq!(orders[..2], orders[2..]);
    let is_two = |name: &&String| *name == "x-two";
    assert_eq!(orders[0].iter().filter(is_two).count(), 2);

    // The signature is correct, but the application wrote this envelope and not the proxy.
    let binding = http_binding("POST", "scrubber.ns.svc.cluster.local:8080", "/clean");
    let envelope = host
        .node
        .sign(&pod, Usage::Live, Label::BOTTOM, binding, None);
    let flow =
        json!({"io.github.isochore.rhodamine/flow": lattice::encode_header(&envelope.unwrap())});
    let mut call = rpc("read");
    let body = call.body_mut().collect().await.unwrap().to_bytes();
    let mut body: Value = serde_json::from_slice(&body).unwrap();
    body["params"]["_meta"] = flow;
    *call.body_mut() = web::full(body.to_string());
    let status = text(send(&mut http, call).await).await.0;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(rejected(&host).await, "signature");

    // The type of the output decides how the proxy sends the label.
    let mut second = http1(client.dial(inside.at(80)).unwrap()).await;
    let status = text(send(&mut second, rpc("to text")).await).await.0;
    assert_eq!(status, StatusCode::OK);
    compare().await;

    // Without space for a receipt, the output keeps its label.
    let pod = host.node.store.read().unwrap().pods["pod/scrubber"].clone();
    let limit = u32::try_from(pod.reports.available_permits()).unwrap();
    let all = pod.reports.clone().try_acquire_many_owned(limit).unwrap();
    let status = text(send(&mut http, post(false)).await).await.0;
    assert_eq!(status, StatusCode::FORBIDDEN);
    drop(all);
    let status = text(send(&mut http, post(false)).await).await.0;
    assert_eq!(status, StatusCode::OK);

    // Without the agent, nobody knows if the declassifier got a different image.
    for (current, want) in [(false, StatusCode::FORBIDDEN), (true, StatusCode::OK)] {
        host.node.store.write().unwrap().current = current;
        let status = text(send(&mut http, post(false)).await).await.0;
        assert_eq!(status, want, "agent: {current}");
    }

    // The guards read the tools in the output, and not the tools in the input.
    let tools = redirect("ns/scrubber").guard(16, &[], &["POST *"]);
    client.set_policy(sandbox(3, vec![tools])).await;
    for (tool, want) in [("read", StatusCode::OK), ("secret", StatusCode::FORBIDDEN)] {
        let status = text(send(&mut http, rpc(tool)).await).await.0;
        assert_eq!(status, want, "{tool}");
    }

    // The attestation can end while the declassifier has the request.
    let mut slow = http1(client.dial(external.at(80)).unwrap()).await;
    let slow = tokio::spawn(async move { send(&mut slow, rpc("slow")).await.status() });
    asked.notified().await;
    scrubber.conf.lock().unwrap().attested = false;
    scrubber.set_policy(sandbox(5, vec![])).await;
    answer.notify_one();
    assert_eq!(slow.await.unwrap(), StatusCode::FORBIDDEN);

    // Only the declassifier gets the data, and not the other endpoints of its address.
    let old = host.internal("old");
    let thief = host.pod("thief", sandbox(4, vec![])).await;
    for app in [&old, &thief] {
        let listener = app.listen(80);
        host.apply([service(app)]).await;
        let status = text(send(&mut http, rpc("read")).await).await.0;
        assert_eq!(status, StatusCode::FORBIDDEN, "{}", app.name);
        let accepted = tokio::time::timeout(Duration::from_millis(500), listener.accept()).await;
        assert!(accepted.is_err(), "{} has a connection", app.name);
    }
    assert_eq!(rejected(&host).await, "wrong_workload");
    assert_eq!(thief.label(), Label::BOTTOM);

    client
        .set_policy(sandbox(6, vec![redirect("ns/later")]))
        .await;
    let response = send(&mut http, post(false)).await;
    assert!(
        response
            .headers()
            .contains_key("x-rhodamine-declassifier-uri")
    );
    assert_eq!(text(response).await.0, StatusCode::PRECONDITION_REQUIRED);
}

/// The proxy keeps the input of a declassifier in memory, and the label can become higher during
/// this time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn declassifier_gets_the_label_at_the_end_of_its_input() {
    let host = TestNode::new().await;
    let scrubber = host.pod_with("scrubber", sandbox(1, vec![]), |pod| {
        pod.binding = "ns/scrubber".into();
        pod.attested = true;
    });
    let scrubber = scrubber.await;
    let binding = DeclassifierBinding {
        namespace: "ns".into(),
        name: "scrubber".into(),
        service_account: "scrubber".into(),
        max_integrity: 255,
        ..Default::default()
    };
    let binding = resource::Kind::Binding(binding);
    host.apply([("binding/ns/scrubber".to_owned(), binding)])
        .await;
    serve(scrubber.listen(80), |request| async {
        Response::new(web::stream(request.into_body()))
    });
    let client = host.pod("client", sandbox(2, only(&scrubber))).await;
    let mut http = http1(client.dial(scrubber.at(80)).unwrap()).await;
    let (sender, body) = channel();
    let request = Request::post("/").header("host", "scrubber.test");
    let request = request.body(body).unwrap();
    let answer = tokio::spawn(async move { text(send(&mut http, request).await).await });
    sender.send(Frame::data("a ".into())).await.unwrap();
    let both = "rhodamine_wire_http_requests_total 2\n";
    while !host.node.metrics.text().contains(both) {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    client.taint(SECRET);
    sender.send(Frame::data("secret".into())).await.unwrap();
    drop(sender);
    let answer = answer.await.unwrap();
    assert_eq!(answer, (StatusCode::OK, "a secret".into()));
    assert_eq!(scrubber.label(), SECRET);
    let receipt = host.report(|r| match r {
        Report::Receipt(r) => serde_json::from_slice::<Value>(&r.dsse_json).ok(),
        _ => None,
    });
    let statement = STANDARD.decode(receipt.await["payload"].as_str().unwrap());
    let statement: Value = serde_json::from_slice(&statement.unwrap()).unwrap();
    let secrecy = &statement["predicate"]["inputLabel"]["secrecy"];
    assert_eq!(*secrecy, json!(SECRET.secrecy));
}

/// An event broker stores the events in the answers of a pod, and can give events in its own answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn events_in_answers_carry_labels() {
    let host = TestNode::new().await;
    let broker = host.internal("broker");
    // With leases, all requests go through the proxy, also those of the broker.
    let server = host.pod("server", leases(1, vec![])).await;
    server.taint(PII);
    let answer = Arc::new(Mutex::new((HeaderMap::new(), Bytes::new())));
    for app in [&broker, &server] {
        let answer = answer.clone();
        serve(app.listen(80), move |_| {
            let (headers, body) = answer.lock().unwrap().clone();
            let mut response = Response::new(web::full(body));
            *response.headers_mut() = headers;
            async { response }
        });
    }
    let mut to_server = http1(broker.dial(server.at(80)).unwrap()).await;
    let json = "application/cloudevents+json";
    let other = "application/cloudevents+protobuf";
    let binary = [
        ("ce-specversion", "1.0"),
        ("ce-id", "1"),
        ("ce-source", "/s"),
        ("content-type", "text/plain"),
    ];
    let structured = r#"{"specversion":"1.0","id":"1","source":"/s","data":"a"}"#;
    for (id, (headers, body)) in [
        (vec![("content-type", json)], structured),
        (binary.to_vec(), "a"),
    ]
    .into_iter()
    .enumerate()
    {
        let name = format!("client-{id}");
        let client = host.pod(&name, sandbox(2 + id as u32, only(&broker)));
        let client = client.await;
        let mut to_broker = http1(client.dial(broker.at(80)).unwrap()).await;
        let headers = headers.into_iter().map(|(name, value)| {
            let name = http::HeaderName::from_static(name);
            (name, http::HeaderValue::from_static(value))
        });
        *answer.lock().unwrap() = (headers.collect(), body.into());
        let (head, stored) = send(&mut to_server, get("/")).await.into_parts();
        let stored = stored.collect().await.unwrap().to_bytes();
        let text = format!("{:?} {stored:?}", head.headers);
        assert!(text.contains("rhodamineflow"), "{text}");
        *answer.lock().unwrap() = (head.headers, stored);
        let (head, got) = send(&mut to_broker, get("/")).await.into_parts();
        assert_eq!(got.collect().await.unwrap().to_bytes(), body);
        assert!(!head.headers.contains_key("ce-rhodamineflow"));
        assert_eq!(client.label().compartments, PII.compartments);

        // The proxy cannot find the attribute in this format.
        let headers = [(http::header::CONTENT_TYPE, other.parse().unwrap())];
        *answer.lock().unwrap() = (headers.into_iter().collect(), "a".into());
        for (http, refused) in [
            (&mut to_server, StatusCode::FORBIDDEN),
            (&mut to_broker, StatusCode::BAD_REQUEST),
        ] {
            assert_eq!(send(http, get("/")).await.status(), StatusCode::BAD_GATEWAY);
            let request = Request::post("/").header("host", "server.test");
            let request = request.header("content-type", other);
            let request = request.body(web::full("a")).unwrap();
            assert_eq!(send(http, request).await.status(), refused);
        }
    }
}
