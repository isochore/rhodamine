//! Throughput and latency of one hop. The clients, the servers, and the proxy share the CPUs, so the
//! useful result is the difference from the direct connection:
//! `cargo test --release -p wire --test proxy -- --ignored --nocapture benchmark`.

use super::*;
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
