//! Throughput and latency of one hop. The clients, the servers, and the proxy share the CPUs, so the
//! useful result is the difference from the direct connection:
//! `cargo test --release -p wire --test proxy -- --ignored --nocapture benchmark`.

use super::*;
use crate::credentials::{give, guarded};
use crate::tls::trust;
use lattice::proto::{JsonField, SinkGuard, TlsMode};
use std::sync::Arc;
use std::time::Instant;
use tokio::io::copy_bidirectional;

const REQUESTS: usize = 5000;
const CONNECTIONS: usize = 64;
const PART: usize = 64 << 10;
const PARTS: usize = 16 << 10;

async fn measure(name: &str, client: &App, server: &App, to: SocketAddr) {
    serve(server.listen(80), |request| async move {
        let mut body = request.into_body();
        while let Some(frame) = body.frame().await {
            frame.unwrap();
        }
        Response::new(web::full("ok"))
    });
    let mut http = http1(client.dial(to).unwrap()).await;
    let mut times = Vec::new();
    for _ in 0..REQUESTS {
        let start = Instant::now();
        assert_eq!(
            text(send(&mut http, get("/")).await).await.0,
            StatusCode::OK
        );
        times.push(start.elapsed());
    }
    times.sort_unstable();

    let start = Instant::now();
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..CONNECTIONS {
        let mut http = http1(client.dial(to).unwrap()).await;
        tasks.spawn(async move {
            for _ in 0..REQUESTS / 10 {
                assert_eq!(
                    text(send(&mut http, get("/")).await).await.0,
                    StatusCode::OK
                );
            }
        });
    }
    tasks.join_all().await;
    let rate = (CONNECTIONS * REQUESTS / 10) as f64 / start.elapsed().as_secs_f64();

    let start = Instant::now();
    let (sender, body) = channel();
    let upload = Request::post("/")
        .header("host", "server.test")
        .body(body)
        .unwrap();
    let response = tokio::spawn(async move { send(&mut http, upload).await.status() });
    let part = Bytes::from(vec![0; PART]);
    for _ in 0..PARTS {
        sender.send(Frame::data(part.clone())).await.unwrap();
    }
    drop(sender);
    assert_eq!(response.await.unwrap(), StatusCode::OK);
    let bytes = (PART * PARTS) as f64 / start.elapsed().as_secs_f64();

    let (p50, p99) = (times[REQUESTS / 2], times[REQUESTS * 99 / 100]);
    println!(
        "{name}: p50 {p50:?}, p99 {p99:?}, {rate:.0} requests/s, {:.2} GB/s",
        bytes / 1e9
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root"]
async fn benchmark() {
    let host = TestNode::new().await;
    let plain = [host.internal("a"), host.internal("b")];
    measure("direct", &plain[0], &plain[1], plain[1].at(80)).await;
    let external = host.external("external");
    let client = host
        .pod("client", sandbox(1, vec![target("0.0.0.0/0", 0)]))
        .await;
    measure("one proxy, plain HTTP", &client, &external, external.at(80)).await;
    let server = host.pod("server", sandbox(2, vec![])).await;
    let client = host.pod("peer", sandbox(3, only(&server))).await;
    let name = "two proxies, TLS between them";
    measure(name, &client, &server, server.at(80)).await;

    let gateway = host.internal("gateway");
    let (listener, to) = (gateway.listen(80), gateway.at(80));
    // With leases, the proxy of the server also gets the connections of the gateway.
    let server = Arc::new(host.pod("behind", leases(4, vec![])).await);
    let client = host.pod("before", sandbox(5, only(&gateway))).await;
    let behind = server.clone();
    tokio::spawn(async move {
        while let Ok((mut a, _)) = listener.accept().await {
            let mut b = gateway.dial(behind.at(80)).unwrap();
            tokio::spawn(async move { copy_bidirectional(&mut a, &mut b).await });
        }
    });
    measure("two proxies, gateway between them", &client, &server, to).await;
}

const ROUNDS: usize = 7;

/// The latency of a request with a JSON body, for each function that a guard can have. The label
/// is above the bounds of the guard with `jsonFields`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root"]
async fn benchmark_bodies() {
    let host = TestNode::new().await;
    trust(&host).await;
    let external = host.external("external");
    let handle = |request: Request<Incoming>| async move {
        let mut body = request.into_body();
        while let Some(frame) = body.frame().await {
            frame.unwrap();
        }
        Response::new(web::full("ok"))
    };
    serve(external.listen(80), handle);
    let config = node::AUTHORITY.server("sink.test");
    serve_tls(external.listen(443), (*config).clone(), handle);
    let bodies = [(1 << 10, 2000), (100 << 10, 500), (10 << 20, 20)].map(|(size, count)| {
        let line = r#"The claim of the \"customer\" has a photo and an invoice.\n"#;
        let content = line.repeat(size / line.len());
        let body =
            format!(r#"{{"model":"m","messages":[{{"role":"user","content":"{content}"}}]}}"#);
        (Bytes::from(body), count)
    });
    let mut clients = Vec::new();
    for tls in [false, true] {
        for (function, fields, credential) in [
            ("none", false, false),
            ("credential", false, true),
            ("jsonFields", true, false),
            ("both", true, true),
        ] {
            if credential && !tls {
                continue; // The proxy does not send it to a server that is not governed.
            }
            let id = clients.len() as u32 + 1;
            let mut to = target("0.0.0.0/0", 0).guard(255, &["DELETE"], &[]);
            if tls {
                to = to.tls(&[TlsMode::Originate]);
            }
            if fields {
                let names = ["mcp_servers", "environment_id", "server_url", "file_url"];
                let field = |name: &str, values: &[&str]| JsonField {
                    name: name.into(),
                    values: values.iter().map(|value| (*value).into()).collect(),
                };
                let mut json_fields = Vec::from_iter(names.map(|name| field(name, &[])));
                json_fields.push(field("type", &["url", "*_20??????", "user.*"]));
                to.sink(SinkGuard {
                    name: "ns/policy/functions".into(),
                    bounds: Some(node::ceiling(0)),
                    json_fields,
                    ..Default::default()
                });
            }
            let guard = format!("ns/policy/{id}");
            if credential {
                to = guarded(to, &guard, &["sink.test"], false);
                give(&host, &guard, "Bearer s3cret", &["sink.test"]).await;
            }
            let client = host
                .pod(&format!("client-{id}"), sandbox(id, vec![to]))
                .await;
            client.taint(SECRET);
            let to = external.at(if tls { 443 } else { 80 });
            let http = http1(client.dial(to).unwrap()).await;
            let name = format!("{}, {function}", if tls { "Originate" } else { "plain" });
            clients.push((name, client, http, bodies.each_ref().map(|_| Vec::new())));
        }
    }
    for _ in 0..ROUNDS {
        for (_, _, http, results) in &mut clients {
            for ((body, count), results) in bodies.iter().zip(results) {
                let mut times = Vec::with_capacity(*count);
                for _ in 0..*count {
                    let request = Request::post("/")
                        .header("host", "sink.test")
                        .header("content-type", "application/json")
                        .body(web::full(body.clone()))
                        .unwrap();
                    let start = Instant::now();
                    let answer = text(send(http, request).await).await;
                    times.push(start.elapsed());
                    assert_eq!(answer, (StatusCode::OK, "ok".into()));
                }
                times.sort_unstable();
                results.push((times[count / 2], times[count * 99 / 100]));
            }
        }
    }
    for (name, _, _, results) in &mut clients {
        for ((body, _), results) in bodies.iter().zip(results) {
            results.sort_unstable();
            let (p50, p99) = results[ROUNDS / 2];
            println!("{name}, {} KiB: p50 {p50:?}, p99 {p99:?}", body.len() >> 10);
        }
    }
}
