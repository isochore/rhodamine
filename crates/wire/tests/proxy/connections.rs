//! Labels, guards, and protocols of connections.

use super::*;
use http::{Method, Version};
use hyper_util::server::conn::auto;
use lattice::proto::TlsMode;
use lattice::proto::service::Endpoints;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use wire::outbound::SILENCE;
use wire::web::DECLASSIFIER_HEADER;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn labels_move_in_both_directions() {
    let host = TestNode::new().await;
    let server = host.pod("server", sandbox(1, vec![])).await;
    let client = host.pod("client", sandbox(2, only(&server))).await;
    let listener = server.listen(80);

    let (mut a, mut b) = open(client.dial(server.at(80)).unwrap(), &listener).await;
    exchange(&mut b, &mut a, "hello").await;
    assert_eq!(
        (client.label(), server.label()),
        (Label::BOTTOM, Label::BOTTOM)
    );

    client.taint(PII);
    exchange(&mut a, &mut b, "request").await;
    assert_eq!(server.label().compartments, PII.compartments);
    server.taint(SECRET);
    exchange(&mut b, &mut a, "answer").await;
    assert_eq!(client.label(), SECRET.join(PII));
}

/// Sends a request on a connection, and an answer after the client ended its side.
pub async fn visit(client: &App, server: &App, listener: &TcpListener) {
    let (mut a, mut b) = open(client.dial(server.at(80)).unwrap(), listener).await;
    exchange(&mut a, &mut b, "request").await;
    a.shutdown().await.unwrap();
    assert!(closed(&mut b).await);
    exchange(&mut b, &mut a, "answer").await;
    drop(b);
    assert!(closed(&mut a).await);
}

/// Waits until the client has this number of tunnels to the server.
pub async fn tunnels(client: &App, server: &App, count: usize) -> Vec<String> {
    let wait = async {
        loop {
            let open = client.connections(server.at(80));
            if open.len() == count {
                return open;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    let found = tokio::time::timeout(Duration::from_secs(5), wait).await;
    found.expect("the number of tunnels is different")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn tunnel_carries_one_connection_after_the_other() {
    let host = TestNode::new().await;
    let server = host.pod("server", sandbox(1, vec![])).await;
    let client = host.pod("client", sandbox(2, only(&server))).await;
    let listener = server.listen(80);
    visit(&client, &server, &listener).await;
    let first = tunnels(&client, &server, 1).await;
    for _ in 0..3 {
        visit(&client, &server, &listener).await;
    }
    assert_eq!(client.connections(server.at(80)), first);

    let (mut a, mut b) = open(client.dial(server.at(80)).unwrap(), &listener).await;
    let (mut c, mut d) = open(client.dial(server.at(80)).unwrap(), &listener).await;
    exchange(&mut a, &mut b, "a").await;
    exchange(&mut c, &mut d, "c").await;
    exchange(&mut b, &mut a, "b").await;
    assert_eq!(client.connections(server.at(80)).len(), 2);
    b.set_zero_linger().unwrap();
    drop(b);
    let error = a.read_u8().await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    exchange(&mut d, &mut c, "d").await;
    drop((c, d));
    // The tunnel of the reset closed too.
    let last = tunnels(&client, &server, 1).await;

    let mut http = http1(client.dial(server.at(80)).unwrap()).await;
    serve(listener, |_| async { Response::new(web::full("ok")) });
    let answer = text(send(&mut http, get("/")).await).await;
    assert_eq!(answer, (StatusCode::OK, "ok".into()));
    assert_eq!(client.connections(server.at(80)), last);
    drop(http);

    // A tunnel without a connection does not delay the end of the proxy.
    tunnels(&client, &server, 1).await;
    let end = host.node.shutdown(Duration::from_secs(20));
    let end = tokio::time::timeout(Duration::from_secs(5), end).await;
    end.expect("the proxy waits for a tunnel");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn idle_tunnel_needs_the_node_of_its_key() {
    let host = TestNode::new().await;
    let other = host.second().await;
    let server = other.pod("server", sandbox(1, vec![])).await;
    let client = host.pod("client", sandbox(2, only(&server))).await;
    let listener = server.listen(80);
    for (proxy, peer, change) in [
        (&host, &server, "address"),
        (&other, &client, "address"),
        (&host, &server, "key"),
        (&other, &client, "key"),
    ] {
        visit(&client, &server, &listener).await;
        tunnels(&client, &server, 1).await;
        match change {
            "address" => proxy.set_own_peer(peer.ip, "node-c").await,
            _ => proxy.remove_keys(&peer.host.node).await,
        }
        let mut a = client.dial(server.at(80)).unwrap();
        a.write_all(b"\0secret").await.unwrap();
        assert!(closed(&mut a).await, "{change} of {}", peer.name);
        let accepted = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
        assert!(accepted.is_err(), "{change} of {}", peer.name);
        proxy.set_own_peer(peer.ip, &peer.host.node.name).await;
        proxy.add_keys(&peer.host.node).await;
    }
    visit(&client, &server, &listener).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn closed_tunnel_does_not_delay_the_next_connection() {
    let host = TestNode::new().await;
    let other = host.second().await;
    let server = other.pod("server", sandbox(1, vec![])).await;
    let client = host.pod("client", sandbox(2, only(&server))).await;
    let listener = server.listen(80);
    visit(&client, &server, &listener).await;
    let first = tunnels(&client, &server, 1).await;
    // The proxy closes all connections of a pod that changes to this scope.
    let task = node::policy(3, lattice::proto::Granularity::Task, vec![]);
    server.set_policy(task).await;
    let start = Instant::now();
    visit(&client, &server, &listener).await;
    assert!(start.elapsed() < Duration::from_millis(100));
    assert_ne!(tunnels(&client, &server, 1).await, first);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn idle_tunnel_is_not_used_without_an_answer() {
    let host = TestNode::new().await;
    let server = host.pod("server", sandbox(1, vec![])).await;
    let client = host.pod("client", sandbox(2, only(&server))).await;
    let listener = server.listen(80);
    visit(&client, &server, &listener).await;
    tunnels(&client, &server, 1).await;
    // The proxy uses the tunnel of an earlier connection without a check for one second.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    server.set_link("down");
    serve(listener, |_| async { Response::new(web::full("ok")) });
    let mut http = http1(client.dial(server.at(80)).unwrap()).await;
    let answer = tokio::spawn(async move { text(send(&mut http, get("/")).await).await });
    tunnels(&client, &server, 0).await;
    server.set_link("up");
    assert_eq!(answer.await.unwrap(), (StatusCode::OK, "ok".into()));
}

/// Sends a CONNECT request or offers a different protocol. The first part of the result keeps the
/// connection open.
async fn change_protocol(
    stream: TcpStream,
    protocol: &str,
    version: Version,
) -> (Box<dyn std::any::Any>, Response<Incoming>) {
    let mut request = get("/");
    if protocol == "CONNECT" {
        *request.uri_mut() = "server.test:80".parse().unwrap();
        *request.method_mut() = Method::CONNECT;
    } else {
        let headers = request.headers_mut();
        headers.insert("connection", "upgrade".parse().unwrap());
        headers.insert("upgrade", protocol.parse().unwrap());
    }
    if version == Version::HTTP_2 {
        let mut http = http2(stream).await;
        let response = http.send_request(request).await.unwrap();
        (Box::new(http), response)
    } else {
        let mut http = http1(stream).await;
        let response = send(&mut http, request).await;
        (Box::new(http), response)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn labels_move_after_the_protocol_changes() {
    let host = TestNode::new().await;
    let requests = [
        ("websocket", Version::HTTP_11),
        ("CONNECT", Version::HTTP_11),
        ("CONNECT", Version::HTTP_2),
    ];
    for (number, (protocol, version)) in (1..).zip(requests) {
        for through_gateway in [false, true] {
            let case = format!("{protocol} {version:?}, gateway: {through_gateway}");
            let name = |app: &str| format!("{app}-{number}-{through_gateway}");
            let id = 4 * number + 2 * u32::from(through_gateway);
            // With leases, the proxy also gets the connections of clients that are not governed.
            let server = host.pod(&name("server"), leases(id, vec![])).await;
            let gateway = Arc::new(host.internal(&name("gateway")));
            let to = if through_gateway { &*gateway } else { &server };
            let client = host.pod(&name("client"), sandbox(id + 1, only(to))).await;

            let (sender, mut streams) = mpsc::channel(1);
            serve(server.listen(80), move |mut request| {
                let sender = sender.clone();
                let stream = hyper::upgrade::on(&mut request);
                tokio::spawn(async move {
                    let stream = TokioIo::new(stream.await.unwrap());
                    assert!(sender.send(stream).await.is_ok());
                });
                let mut response = Response::new(web::full(""));
                if request.method() != Method::CONNECT {
                    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
                    let headers = response.headers_mut();
                    headers.insert("connection", "upgrade".parse().unwrap());
                    headers.insert("upgrade", "websocket".parse().unwrap());
                }
                std::future::ready(response)
            });
            if through_gateway {
                let (listener, gateway, server) =
                    (gateway.listen(80), gateway.clone(), server.at(80));
                tokio::spawn(async move {
                    let (mut a, _) = listener.accept().await.unwrap();
                    let mut b = gateway.dial(server).unwrap();
                    drop(tokio::io::copy_bidirectional(&mut a, &mut b).await);
                });
            }

            server.taint(PII);
            let stream = client.dial(to.at(80)).unwrap();
            let (_http, mut response) = change_protocol(stream, protocol, version).await;
            let status = match protocol {
                "CONNECT" => StatusCode::OK,
                _ => StatusCode::SWITCHING_PROTOCOLS,
            };
            assert_eq!((response.status(), client.label()), (status, PII), "{case}");
            let mut a = TokioIo::new(hyper::upgrade::on(&mut response).await.unwrap());
            let mut b = streams.recv().await.unwrap();
            let mut got = [0; 6];
            if through_gateway {
                // The client now has a higher label than its request, and only a tunnel can carry it.
                assert!(a.read_u8().await.is_err(), "{case}");
                continue;
            }
            b.write_all(b"before").await.unwrap();
            a.read_exact(&mut got).await.unwrap();
            assert_eq!((&got, client.label()), (b"before", PII), "{case}");
            server.taint(SECRET);
            b.write_all(b"secret").await.unwrap();
            a.read_exact(&mut got).await.unwrap();
            assert_eq!(
                (&got, client.label()),
                (b"secret", SECRET.join(PII)),
                "{case}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn protocol_does_not_change_after_a_bad_reply() {
    let host = TestNode::new().await;
    let gateway = host.internal("gateway");
    let client = host.pod("client", sandbox(1, only(&gateway))).await;
    serve(gateway.listen(80), |request| async move {
        let is_connect = request.method() == Method::CONNECT;
        let status = match is_connect {
            true => StatusCode::OK,
            false => StatusCode::SWITCHING_PROTOCOLS,
        };
        let mut response = Response::builder()
            .status(status)
            .header("connection", "upgrade")
            .header("upgrade", "websocket");
        if is_connect || request.headers().contains_key("upgrade") {
            let envelope = &request.headers()[FLOW_HEADER];
            response = response
                .header(FLOW_HEADER, envelope)
                .header(FLOW_HEADER, envelope);
        }
        response.body(web::full("")).unwrap()
    });
    for protocol in ["websocket", "CONNECT", "h2c"] {
        let stream = client.dial(gateway.at(80)).unwrap();
        let (_http, response) = change_protocol(stream, protocol, Version::HTTP_11).await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY, "{protocol}");
        // The proxy does not offer h2c, so the server did not get a request for a different protocol.
        if protocol != "h2c" {
            assert_eq!(rejected(&host).await, "malformed");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn guard_stops_opaque_data_after_the_label_rises() {
    let host = TestNode::new().await;
    let external = host.external("external");
    let guarded = |max| vec![target("0.0.0.0/0", 0).source(PII).guard(max, &[], &[])];
    let client = host.pod("client", sandbox(1, guarded(64))).await;
    let listener = external.listen(80);

    let (mut a, mut b) = open(client.dial(external.at(80)).unwrap(), &listener).await;
    exchange(&mut a, &mut b, "public").await;
    assert_eq!(
        client.label(),
        Label::BOTTOM,
        "no data came from the external host"
    );
    exchange(&mut b, &mut a, "external").await;
    assert_eq!(client.label(), PII);

    client.taint(SECRET);
    a.write_all(b"secret").await.unwrap();
    assert!(closed(&mut b).await);
    assert!(closed(&mut a).await);
    let event = violation(&host).await;
    assert_eq!(
        (event.blocked, event.rules, event.destination),
        (
            true,
            vec!["ns/policy/guard".into()],
            external.at(80).to_string()
        )
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn stricter_policy_applies_to_open_connections() {
    let host = TestNode::new().await;
    let external = host.external("external");
    let guarded = |max| vec![target("0.0.0.0/0", 0).guard(max, &[], &[])];
    let client = host.pod("client", sandbox(1, guarded(255))).await;
    client.taint(SECRET);

    serve(external.listen(80), |_| async {
        Response::new(web::full("ok"))
    });
    let listener = external.listen(81);
    let mut http = http1(client.dial(external.at(80)).unwrap()).await;
    assert_eq!(
        text(send(&mut http, get("/")).await).await,
        (StatusCode::OK, "ok".into())
    );
    let (mut a, mut b) = open(client.dial(external.at(81)).unwrap(), &listener).await;

    client.set_policy(sandbox(2, guarded(64))).await;
    assert!(
        closed(&mut a).await && closed(&mut b).await,
        "the opaque connection is idle, but it must end"
    );
    let address = external.at(80).to_string();
    for (name, destination) in [
        ("server.test", "server.test"),
        ("server", &address),
        ("server.", &address),
    ] {
        let mut request = get("/");
        request.headers_mut().insert("host", name.parse().unwrap());
        let (status, body) = text(send(&mut http, request).await).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(
            body.contains("ns/policy/guard") && !body.contains("server"),
            "{body}"
        );
        let event = host.report(|r| match r {
            Report::Event(e) if e.protocol == "http" => Some(e),
            _ => None,
        });
        assert_eq!(event.await.destination, destination);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn server_can_speak_first() {
    let host = TestNode::new().await;
    let external = host.external("external");
    let server = host.pod("server", sandbox(1, vec![])).await;
    let client = host
        .pod(
            "client",
            sandbox(2, vec![target("0.0.0.0/0", 0).guard(64, &["POST"], &[])]),
        )
        .await;
    server.taint(PII);
    let (outside, inside) = (external.listen(25), server.listen(25));
    for (listener, to) in [(&outside, external.at(25)), (&inside, server.at(25))] {
        let mut a = client.dial(to).unwrap();
        let (mut b, _) = listener.accept().await.unwrap();
        exchange(&mut b, &mut a, "220 ready\r\n").await;
        exchange(&mut a, &mut b, "HELO\r\n").await;
    }
    assert_eq!(client.label(), PII);

    // The kernel cannot read the method, so the guard with a condition is the task of the proxy.
    client.taint(SECRET);
    let mut a = client.dial(external.at(25)).unwrap();
    let accepted = tokio::time::timeout(Duration::from_secs(1), outside.accept()).await;
    assert!(
        accepted.is_err(),
        "a connection carries data in its time and its port"
    );
    a.write_all(b"HELO\r\n").await.unwrap();
    assert!(closed(&mut a).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn server_that_speaks_first_does_not_wait() {
    let host = TestNode::new().await;
    let (external, internal) = (host.external("external"), host.internal("internal"));
    let governed = host.pod("governed", sandbox(1, vec![])).await;
    // The proxy gets each client of a pod in lease scope.
    let lease = host.pod("lease", leases(2, vec![])).await;
    let client = host
        .pod("client", sandbox(3, vec![target("0.0.0.0/0", 0)]))
        .await;
    for (from, to) in [
        (&client, &external),
        (&client, &governed),
        (&internal, &lease),
    ] {
        let listener = to.listen(25);
        let start = Instant::now();
        let mut a = from.dial(to.at(25)).unwrap();
        let (mut b, _) = listener.accept().await.unwrap();
        exchange(&mut b, &mut a, "220 ready\r\n").await;
        assert!(start.elapsed() < SILENCE / 2, "{}", to.name);
        exchange(&mut a, &mut b, "HELO\r\n").await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn slow_http_client_is_not_a_violation() {
    let host = TestNode::new().await;
    let external = host.external("external");
    let server = host.pod("server", sandbox(1, vec![])).await;
    let guard = target("0.0.0.0/0", 0).guard(64, &["POST"], &[]);
    let client = host.pod("client", sandbox(2, vec![guard])).await;
    client.taint(SECRET);
    for to in [&external, &server] {
        serve(to.listen(80), |_| async { Response::new(web::full("ok")) });
    }
    let slow = async |to: &App| {
        let a = client.dial(to.at(80)).unwrap();
        tokio::time::sleep(SILENCE / 10).await;
        let response = send(&mut http1(a).await, get("/")).await;
        assert_eq!(response.status(), StatusCode::OK, "{}", to.name);
        assert!(blocked(&host, 0), "{}", to.name);
        client.connections(server.at(80))
    };
    slow(&external).await;
    slow(&server).await;
    let open = sandbox(3, vec![target("0.0.0.0/0", 0)]);
    client.set_policy(open).await;
    let first = slow(&server).await;
    let next = slow(&server).await;
    // The proxy did not use a tunnel for HTTP that it opened for a server that speaks first.
    assert!(first.iter().all(|tunnel| next.contains(tunnel)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn connection_opens_before_its_client_speaks() {
    let host = TestNode::new().await;
    let external = host.external("external");
    let guard = target("0.0.0.0/0", 0).guard(0, &["POST"], &[]);
    let client = host.pod("client", sandbox(1, vec![guard])).await;
    let listener = external.listen(80);
    let dial = || client.dial(external.at(80)).unwrap();
    let accept = async || {
        let accepted = tokio::time::timeout(Duration::from_secs(1), listener.accept()).await;
        accepted.expect("the server has no connection").unwrap().0
    };
    let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    let answer = |stream, builder: auto::Builder<TokioExecutor>| {
        let service = service_fn(|_| async { Ok::<_, Infallible>(Response::new(web::full(""))) });
        tokio::spawn(async move {
            drop(
                builder
                    .serve_connection(TokioIo::new(stream), service)
                    .await,
            );
        });
    };
    let pause = || tokio::time::sleep(SILENCE / 10);

    // The server closes the connection before the client speaks, and then during the request line.
    for start in ["", "GET /"] {
        let mut a = dial();
        let b = accept().await;
        a.write_all(start.as_bytes()).await.unwrap();
        pause().await;
        drop(b);
        pause().await;
        let rest = &"GET / HTTP/1.1\r\nhost: a\r\n\r\n"[start.len()..];
        a.write_all(rest.as_bytes()).await.unwrap();
        answer(accept().await, builder.clone());
        let mut status = [0; 12];
        a.read_exact(&mut status).await.unwrap();
        assert_eq!(&status, b"HTTP/1.1 200", "{start}");
    }
    let refused = client.dial(external.at(81)).unwrap();
    pause().await;
    let response = send(&mut http1(refused).await, get("/")).await;
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert!(closed(&mut client.dial(external.at(81)).unwrap()).await);

    // The server sends SETTINGS before the client speaks, and the protocol is HTTP all the same.
    let a = dial();
    answer(accept().await, builder.http2_only());
    pause().await;
    let mut http = http2(a).await;
    client.taint(SECRET);
    for (method, status) in [("GET", StatusCode::OK), ("POST", StatusCode::FORBIDDEN)] {
        let request = Request::builder().method(method).uri("http://server.test/");
        let request = request.body(web::full("")).unwrap();
        assert_eq!(http.send_request(request).await.unwrap().status(), status);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn slow_http_client_keeps_its_connection() {
    let host = TestNode::new().await;
    // The proxy gets each client of a pod in lease scope.
    let server = host.pod("server", leases(1, vec![])).await;
    let client = host.internal("client");
    serve(server.listen(80), |_| async {
        Response::new(web::full("ok"))
    });
    let stream = client.dial(server.at(80)).unwrap();
    // The proxy opened a connection for a server that speaks first, and it does not use it.
    tokio::time::sleep(SILENCE * 2).await;
    let mut http = http1(stream).await;
    for _ in 0..3 {
        let answer = text(send(&mut http, get("/")).await).await;
        assert_eq!(answer, (StatusCode::OK, "ok".into()));
        http.ready().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn governed_client_needs_a_tunnel() {
    let host = TestNode::new().await;
    // The proxy gets each client of a pod in lease scope.
    let server = host.pod("server", leases(1, vec![])).await;
    let (governed, other) = (host.internal("governed"), host.internal("other"));
    host.set_peer(governed.ip, "node-b").await;
    let listener = server.listen(80);
    let accept = async |wait| tokio::time::timeout(wait, listener.accept()).await;
    for data in ["GET / HTTP/1.1\r\nhost: server\r\n\r\n", "\0data", ""] {
        let mut a = governed.dial(server.at(80)).unwrap();
        a.write_all(data.as_bytes()).await.unwrap();
        let end = tokio::time::timeout(Duration::from_secs(5), a.read_u8()).await;
        let error = end.expect("the connection is open").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset, "{data:?}");
        assert_eq!(rejected(&host).await, "no_tunnel");
        assert!(
            accept(Duration::from_millis(200)).await.is_err(),
            "{data:?}"
        );

        let mut a = other.dial(server.at(80)).unwrap();
        a.write_all(data.as_bytes()).await.unwrap();
        let (mut b, _) = accept(Duration::from_secs(5)).await.expect(data).unwrap();
        let mut start = vec![0; data.len().min(5)];
        b.read_exact(&mut start).await.unwrap();
        assert_eq!(start, data.as_bytes()[..start.len()]);
        drop(a);
        if data.is_empty() {
            assert!(closed(&mut b).await);
        }
    }
    assert!(
        accept(Duration::from_millis(200)).await.is_err(),
        "the end of a silent client is a second connection"
    );

    // The address arrives after the connection, but before the data.
    let late = host.internal("late");
    let mut a = late.dial(server.at(80)).unwrap();
    let (mut b, _) = accept(Duration::from_secs(5)).await.unwrap().unwrap();
    host.set_peer(late.ip, "node-b").await;
    a.write_all(b"\0data").await.unwrap();
    assert!(closed(&mut a).await && closed(&mut b).await);
    assert_eq!(rejected(&host).await, "no_tunnel");
    let metrics = host.node.metrics.text();
    assert!(metrics.contains("{reason=\"no_tunnel\"} 4\n"), "{metrics}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn plain_connections_end_when_the_client_becomes_governed() {
    let host = TestNode::new().await;
    let server = host.pod("server", leases(1, vec![])).await;
    let listener = server.listen(80);
    for data in ["", "from the client", "from the server"] {
        let client = host.internal(&format!("client-{}", data.len()));
        let (mut a, mut b) = open(client.dial(server.at(80)).unwrap(), &listener).await;
        exchange(&mut b, &mut a, "hello").await;

        host.set_peer(client.ip, "node-b").await;
        // The connection can end before the data, so an error is correct here.
        match data {
            "" => {}
            "from the client" => drop(a.write_all(data.as_bytes()).await),
            _ => drop(b.write_all(data.as_bytes()).await),
        }
        assert!(closed(&mut a).await && closed(&mut b).await, "{data:?}");
        assert_eq!(rejected(&host).await, "no_tunnel");
    }

    let (seen, mut paths) = mpsc::unbounded_channel();
    let release = Arc::new(tokio::sync::Notify::new());
    let answer = release.clone();
    serve(server.listen(8080), move |request| {
        let (seen, answer) = (seen.clone(), answer.clone());
        async move {
            let path = request.uri().path().to_owned();
            seen.send(path.clone()).unwrap();
            if path == "/wait" {
                answer.notified().await;
            }
            Response::new(web::full(""))
        }
    });
    for (name, during_request) in [("idle", false), ("busy", true)] {
        let client = host.internal(name);
        let mut http = http1(client.dial(server.at(8080)).unwrap()).await;
        assert_eq!(send(&mut http, get("/first")).await.status(), 200);
        assert_eq!(paths.recv().await.unwrap(), "/first");
        http.ready().await.unwrap();
        if during_request {
            let response = tokio::spawn(http.send_request(get("/wait")));
            assert_eq!(paths.recv().await.unwrap(), "/wait");
            host.set_peer(client.ip, "node-b").await;
            release.notify_one();
            assert!(response.await.unwrap().is_err());
        } else {
            host.set_peer(client.ip, "node-b").await;
            assert!(http.send_request(get("/next")).await.is_err());
        }
        assert_eq!(rejected(&host).await, "no_tunnel");
    }
    assert!(paths.try_recv().is_err());
    let metrics = host.node.metrics.text();
    assert!(metrics.contains("{reason=\"no_tunnel\"} 5\n"), "{metrics}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn plain_connections_end_when_the_server_becomes_governed() {
    let host = TestNode::new().await;
    let servers = [host.internal("pod"), host.internal("service")];
    let targets = servers.iter().flat_map(only).collect();
    let client = host.pod("client", sandbox(1, targets)).await;
    for server in &servers {
        let listener = server.listen(80);
        let (mut a, mut b) = open(client.dial(server.at(80)).unwrap(), &listener).await;
        exchange(&mut b, &mut a, "hello").await;

        if server.name == "pod" {
            host.set_peer(server.ip, "node-b").await;
        } else {
            service(&host, server.ip, &[]).await;
        }
        drop(a.write_all(b"data").await);
        assert!(
            closed(&mut a).await && closed(&mut b).await,
            "{}",
            server.name
        );
        assert_eq!(rejected(&host).await, "no_tunnel");
    }
}

/// Adds a Service with the ports 80, 81, and 82 for port 80 of its endpoints.
pub async fn service(host: &TestNode, ip: IpAddr, endpoints: &[&App]) {
    let endpoints = Endpoints {
        ips: endpoints.iter().map(|app| app.ip.to_string()).collect(),
        ports: [(53, 53), (80, 80), (81, 80), (82, 80), (8080, 8080)].into(),
    };
    let service = lattice::proto::Service {
        cluster_ips: vec![ip.to_string()],
        ports: vec![53, 80, 81, 82, 8080],
        endpoints: vec![endpoints],
        ..Default::default()
    };
    let kind = lattice::proto::resource::Kind::Service(service);
    host.apply([("service/ns/service".to_owned(), kind)]).await;
}

/// Sends the data of each request to `seen`, and answers with the name of the application. The host
/// of the application is `<name>.test`.
fn record(app: &App, seen: mpsc::UnboundedSender<Bytes>, protocol: &[u8]) {
    let mut config = (*node::AUTHORITY.server(&format!("{}.test", app.name))).clone();
    config.alpn_protocols = vec![protocol.to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let (listener, name) = (app.listen(80), app.name.clone());
    let service = service_fn(move |request: Request<Incoming>| {
        let (seen, name) = (seen.clone(), name.clone());
        tokio::spawn(async move {
            let mut body = request.into_body();
            while let Some(Ok(frame)) = body.frame().await {
                let data = frame.into_data().unwrap();
                if !data.is_empty() {
                    drop(seen.send(data));
                }
            }
        });
        async { Ok::<_, Infallible>(Response::new(web::full(name))) }
    });
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (acceptor, service) = (acceptor.clone(), service.clone());
            tokio::spawn(async move {
                let stream = TokioIo::new(acceptor.accept(stream).await.unwrap());
                let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                drop(builder.serve_connection(stream, service).await);
            });
        }
    });
}

/// The label of a message can rise only in a tunnel, and a client can have connections of both types.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn message_has_the_limits_of_its_own_connection() {
    let ip = IpAddr::from([10, 0, 0, 120]);
    for (protocol, first_is_governed) in [
        (&b"h2"[..], true),
        (b"h2", false),
        (b"http/1.1", true),
        (b"http/1.1", false),
    ] {
        let host = TestNode::new().await;
        let governed = host.pod("governed", sandbox(1, vec![])).await;
        let plain = host.internal("plain");
        let to = target("10.0.0.120/32", 80).tls(&[TlsMode::Originate]);
        let client = host.pod("client", sandbox(2, vec![to])).await;
        let (seen, mut received) = mpsc::unbounded_channel();
        for app in [&governed, &plain] {
            record(app, seen.clone(), protocol);
        }
        let (first, second) = if first_is_governed {
            (&governed, &plain)
        } else {
            (&plain, &governed)
        };

        let mut http = http2(client.dial(SocketAddr::new(ip, 80)).unwrap()).await;
        // The host of the second request is different, so it gets a new connection.
        let mut open = Vec::new();
        for server in [first, second] {
            service(&host, ip, &[server]).await;
            let (sender, body) = channel();
            let url = format!("http://{}.test/", server.name);
            let request = Request::post(url).body(body).unwrap();
            let answer = text(http.send_request(request).await.unwrap()).await;
            assert_eq!(answer, (StatusCode::OK, server.name.clone()));
            sender.send(Frame::data("public".into())).await.unwrap();
            assert_eq!(received.recv().await.unwrap(), "public");
            open.push((server, sender));
        }
        client.taint(SECRET);
        for (server, sender) in open {
            drop(sender.send(Frame::data("secret".into())).await);
            let data = tokio::time::timeout(Duration::from_secs(1), received.recv()).await;
            let name = &server.name;
            assert_eq!(data.is_ok(), name == "governed", "{name}: {data:?}");
        }
        assert_eq!(governed.label(), SECRET);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn guard_of_an_endpoint_comes_before_the_name_in_tls() {
    let host = TestNode::new().await;
    let ip = IpAddr::from([10, 0, 0, 120]);
    let endpoint = host.external("endpoint");
    service(&host, ip, &[&endpoint]).await;
    let listener = endpoint.listen(80);
    let targets = vec![
        target("10.0.0.120/32", 80).tls(&[TlsMode::Originate]),
        target("10.0.0.120/32", 81).protocol(lattice::proto::Protocol::Nats),
        target("10.0.0.120/32", 82),
        only(&endpoint).remove(0).guard(0, &[], &[]),
    ];
    let client = host.pod("client", sandbox(1, targets)).await;
    let accept = || tokio::time::timeout(Duration::from_secs(1), listener.accept());
    let connect = async || http1(client.dial(SocketAddr::new(ip, 80)).unwrap()).await;
    let request = || get("http://secret.test/");

    let mut public = connect().await;
    let (_, accepted) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(1), public.send_request(request())),
        accept()
    );
    let mut stream = accepted.expect("the endpoint has no connection").unwrap().0;
    let mut hello = vec![0; 4096];
    let n = stream.read(&mut hello).await.unwrap();
    assert!(String::from_utf8_lossy(&hello[..n]).contains("secret.test"));

    client.taint(SECRET);
    let mut secret = connect().await;
    let (response, accepted) = tokio::join!(send(&mut secret, request()), accept());
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(accepted.is_err(), "the endpoint has a connection");
    assert!(blocked(&host, 1));
    for (port, data) in [(80, &b"\0secret"[..]), (81, b""), (82, b"\0secret")] {
        let mut other = client.dial(SocketAddr::new(ip, port)).unwrap();
        other.write_all(data).await.unwrap();
        assert!(accept().await.is_err(), "the endpoint has a connection");
        assert!(closed(&mut other).await);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn guards_do_not_apply_to_replies_to_the_node() {
    let host = TestNode::new().await;
    let guard = target("0.0.0.0/0", 0).guard(64, &[], &[]);
    let server = host.pod("server", leases(1, vec![guard])).await;
    let pod = host.host_pod("host-pod", &server);
    serve(server.listen(80), |_| async {
        Response::new(web::full("ok"))
    });
    let listener = server.listen(81);
    let address = std::net::SocketAddr::new(pod.ip, 0);
    let service = tokio::net::TcpListener::bind(address).await.unwrap();
    let address = service.local_addr().unwrap();
    serve(service, |_| async { Response::new(web::full("ok")) });
    let mut outbound = http1(server.dial(address).unwrap()).await;
    assert_eq!(
        text(send(&mut outbound, get("/")).await).await.0,
        StatusCode::OK
    );
    server.taint(SECRET);

    // This process is not in a pod, and it has the address of the pod in the host network.
    let kubelet = TcpStream::connect(server.at(80)).await.unwrap();
    assert_eq!(kubelet.local_addr().unwrap().ip(), pod.ip);
    let mut kubelet = http1(kubelet).await;
    for _ in 0..2 {
        assert_eq!(
            text(send(&mut kubelet, get("/")).await).await.0,
            StatusCode::OK
        );
    }
    let (mut a, mut b) = open(TcpStream::connect(server.at(81)).await.unwrap(), &listener).await;
    exchange(&mut b, &mut a, "reply").await;
    assert!(blocked(&host, 0));

    let mut http = http1(pod.dial(server.at(80)).unwrap()).await;
    let status = send(&mut http, get("/")).await.status();
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(blocked(&host, 1));

    // The exception is not for a connection that the pod opened.
    let status = text(send(&mut outbound, get("/")).await).await.0;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(blocked(&host, 2));
}

fn blocked(host: &TestNode, count: u32) -> bool {
    let line = format!("rhodamine_wire_violations_blocked_total {count}\n");
    host.node.metrics.text().contains(&line)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn wrong_node_key_stops_the_connection() {
    let host = TestNode::new().await;
    let server = host.pod("server", sandbox(1, vec![])).await;
    let client = host.pod("client", sandbox(2, only(&server))).await;
    let listener = server.listen(80);
    // The endpoint has the key of this node, and the configuration says that a different node has it.
    host.set_peer(server.ip, "node-b").await;

    let mut a = client.dial(server.at(80)).unwrap();
    a.write_all(b"\0secret").await.unwrap();
    assert!(closed(&mut a).await);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn connection_waits_for_the_address_of_a_new_client() {
    let host = TestNode::new().await;
    let server = host.pod("server", sandbox(1, vec![])).await;
    let client = host.pod("client", sandbox(2, only(&server))).await;
    let listener = server.listen(80);
    let accept = async |wait| tokio::time::timeout(wait, listener.accept()).await;
    // The last pod with this address was on a different node.
    host.set_peer(client.ip, "node-b").await;

    let mut a = client.dial(server.at(80)).unwrap();
    a.write_all(b"\0data").await.unwrap();
    assert!(accept(Duration::from_millis(500)).await.is_err());
    host.set_peer(client.ip, &host.node.name).await;
    let (mut b, _) = accept(Duration::from_secs(5)).await.unwrap().unwrap();
    let mut data = [0; 5];
    b.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"\0data");
    let metrics = host.node.metrics.text();
    assert!(
        metrics.contains("rhodamine_wire_inbound_connections_total 1\n"),
        "the client did not wait: {metrics}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn new_client_tries_again_while_the_application_answers() {
    let host = TestNode::new().await;
    // The kernel does not give a connection with this server to a proxy.
    let server = host.internal("server");
    host.set_peer(server.ip, &host.node.name).await;
    let client = host.pod("client", sandbox(1, only(&server))).await;
    let listener = server.listen(80);

    let mut a = client.dial(server.at(80)).unwrap();
    a.write_all(b"\0secret").await.unwrap();
    for answer in ["HTTP/1.1 400 Bad Request\r\n\r\n", ""] {
        let accepted = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await;
        let (mut b, _) = accepted.expect("no new attempt").unwrap();
        let mut hello = vec![0; 4096];
        let size = b.read(&mut hello).await.unwrap();
        assert_eq!(hello[..2], [22, 3], "this is not the start of TLS");
        assert!(!hello[..size].windows(6).any(|w| w == b"secret"));
        b.write_all(answer.as_bytes()).await.unwrap();
    }
    drop(listener);
    assert!(closed(&mut a).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn http_removes_reserved_headers_and_carries_labels() {
    let host = TestNode::new().await;
    let external = host.external("external");
    let server = host.pod("server", sandbox(1, vec![])).await;
    let client = host
        .pod("client", sandbox(2, vec![target("0.0.0.0/0", 0)]))
        .await;
    let echo = |request: Request<Incoming>| async move {
        let mut names = reserved(request.headers());
        let forwarded = ["x-forwarded-for", "x_forwarded_for"].map(|n| request.headers().get(n));
        let forwarded = forwarded.into_iter().flatten();
        names.extend(forwarded.map(|v| v.to_str().unwrap().to_owned()));
        let response = Response::builder()
            .header(FLOW_HEADER, "Zm9yZ2Vk")
            .header("x-rhodamine-declassify", "secrecy=0");
        response.body(web::full(names.join(","))).unwrap()
    };
    serve(server.listen(80), echo);
    serve(external.listen(80), echo);
    client.taint(PII);
    server.taint(SECRET);
    for (to, want) in [
        (external.at(80), "forged".into()),
        (server.at(80), client.ip.to_string()),
    ] {
        let mut http = http1(client.dial(to).unwrap()).await;
        let mut request = get("/");
        for name in [
            FLOW_HEADER,
            "x-rhodamine-lease",
            "x-rhodamine-label-secrecy",
            "x_rhodamine_label_workload",
            "ce_rhodamineflow",
            "x_forwarded_for",
        ] {
            request
                .headers_mut()
                .insert(name, "forged".parse().unwrap());
        }
        let response = send(&mut http, request).await;
        assert_eq!(reserved(response.headers()), Vec::<String>::new());
        assert_eq!(text(response).await, (StatusCode::OK, want));
    }
    assert_eq!(server.label(), SECRET.join(PII));
    assert_eq!(client.label(), SECRET.join(PII));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn guard_of_a_volume_refuses_data() {
    let host = TestNode::new().await;
    let server = host.pod("server", sandbox(1, vec![])).await;
    serve(server.listen(80), |_| async {
        Response::new(web::full("secret"))
    });
    let opaque = server.listen(81);
    server.taint(SECRET);
    let volume = || target("192.0.2.1", 0).guard(64, &[], &[]);
    for (id, granularity) in (2..).zip([
        lattice::proto::Granularity::Sandbox,
        lattice::proto::Granularity::Lease,
        lattice::proto::Granularity::Task,
    ]) {
        let mut targets = only(&server);
        targets.push(volume());
        let set = node::policy(id, granularity, targets);
        let client = host.pod(&format!("client{id}"), set).await;
        client.limit(64);
        let mut http = http1(client.dial(server.at(80)).unwrap()).await;
        let (status, problem) = text(send(&mut http, get("/")).await).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{granularity:?}: {problem}");
        let event = violation(&host).await;
        assert!(event.blocked);
        assert_eq!(event.rules, ["ns/policy/guard"], "{granularity:?}");

        let (mut a, mut b) = open(client.dial(server.at(81)).unwrap(), &opaque).await;
        b.write_all(b"secret").await.unwrap();
        assert!(closed(&mut a).await, "{granularity:?}");
        assert_eq!(client.label(), Label::BOTTOM, "{granularity:?}");

        client.limit(u8::MAX);
        let mut http = http1(client.dial(server.at(80)).unwrap()).await;
        let answer = text(send(&mut http, get("/")).await).await;
        assert_eq!(answer, (StatusCode::OK, "secret".into()), "{granularity:?}");
    }

    let client = host.pod("client", sandbox(5, only(&server))).await;
    client.taint(SECRET);
    let limited = host
        .pod(
            "limited",
            sandbox(6, vec![target("192.0.2.2", 0), volume()]),
        )
        .await;
    serve(limited.listen(80), |_| async {
        Response::new(web::full(""))
    });
    limited.limit(64);
    let set = sandbox(5, vec![target("0.0.0.0/0", 0)]);
    client.set_policy(set).await;
    let mut http = http1(client.dial(limited.at(80)).unwrap()).await;
    let (status, problem) = text(send(&mut http, get("/")).await).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{problem}");
    assert_eq!(limited.label(), Label::BOTTOM);
}

/// A tolerant server reads each of these requests, also if the proxy does not find HTTP in time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn http_cannot_hide_from_the_inbound_proxy() {
    const HEADERS: &str =
        "host: a\r\nconnection: close\r\nx-rhodamine-label-secrecy: forged\r\n\r\n";
    let host = TestNode::new().await;
    // The proxy gets each client of a pod in lease scope.
    let lease = host.pod("lease", leases(1, vec![])).await;
    let governed = host.pod("governed", sandbox(2, vec![])).await;
    let client = host
        .pod("client", sandbox(3, vec![target("0.0.0.0/0", 0)]))
        .await;
    let internal = host.internal("internal");
    let echo = |request: Request<Incoming>| async move {
        Response::new(web::full(format!("{:?}", request.headers())))
    };
    let settings_first = move |stream: TcpStream| async move {
        let service =
            service_fn(move |request| async move { Ok::<_, Infallible>(echo(request).await) });
        let builder = auto::Builder::new(TokioExecutor::new()).http2_only();
        drop(
            builder
                .serve_connection(TokioIo::new(stream), service)
                .await,
        );
    };
    let mut tests = tokio::task::JoinSet::new();
    for (from, to) in [(&internal, &lease), (&client, &governed)] {
        serve(to.listen(80), echo);
        let listener = to.listen(81);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(settings_first(stream));
            }
        });
        for (first, rest, is_served) in [
            ("\r\nGET / HTTP/1.1\r\n", "", true),
            (" GET / HTTP/1.1\r\n", "", false),
            ("GET / name HTTP/1.1\r\n", "", false),
            (
                "GET-WITH-A-NAME-OF-MORE-THAN-32-CHARACTERS / HTTP/1.1",
                "\r\n",
                false,
            ),
            ("GET / HT", "TP/1.1\r\n", false),
            ("GET / HTTP/1.1", "\r\n", false),
        ] {
            let mut stream = from.dial(to.at(80)).unwrap();
            let name = to.name.clone();
            tests.spawn(async move {
                stream.write_all(first.as_bytes()).await.unwrap();
                if !rest.is_empty() {
                    // The proxy waits for 10 seconds.
                    tokio::time::sleep(Duration::from_secs(11)).await;
                }
                let mut answer = Vec::new();
                let rest = format!("{rest}{HEADERS}");
                if stream.write_all(rest.as_bytes()).await.is_ok() {
                    drop(stream.read_to_end(&mut answer).await);
                }
                let answer = String::from_utf8_lossy(&answer);
                assert_eq!(
                    answer.contains(" 200 "),
                    is_served,
                    "{name} {first:?}: {answer}"
                );
                assert_eq!(
                    answer.contains("x-forwarded-for"),
                    is_served,
                    "{name} {first:?}"
                );
                assert!(!answer.contains("forged"), "{name} {first:?}: {answer}");
            });
        }
        // The server sends SETTINGS first, so the proxy does not wait for the client.
        let stream = from.dial(to.at(81)).unwrap();
        let name = to.name.clone();
        tests.spawn(async move {
            tokio::time::sleep(SILENCE * 2).await;
            let mut http = http2(stream).await;
            let request = Request::builder()
                .uri("http://server.test/")
                .header("x-rhodamine-label-secrecy", "forged")
                .body(web::full(""))
                .unwrap();
            assert!(http.send_request(request).await.is_err(), "{name}");
        });
        // Other protocols continue, also if the first line is not complete in time.
        let listener = to.listen(82);
        let mut a = from.dial(to.at(82)).unwrap();
        tests.spawn(async move {
            a.write_all(b"HELLO").await.unwrap();
            // The proxy can open a connection before the client speaks, and close it without data.
            let mut b = loop {
                let (mut b, _) = listener.accept().await.unwrap();
                if b.read_exact(&mut [0; 5]).await.is_ok() {
                    break b;
                }
            };
            for data in [" HTTP/1.1", "\r\n", "GET / HTTP/1.1\r\n"] {
                exchange(&mut a, &mut b, data).await;
            }
        });
    }
    let mut failed = 0;
    while let Some(result) = tests.join_next().await {
        failed += usize::from(result.is_err());
    }
    assert_eq!(failed, 0);
}

/// When a pod ends, its network can go away before the proxy closes the connection. The client would
/// then wait for a reply that cannot come.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn connection_ends_with_the_connection_of_the_server() {
    let host = TestNode::new().await;
    let external = host.external("external");
    let server = host.pod("server", leases(1, vec![])).await;
    let listener = server.listen(80);
    let mut client = external.dial(server.at(80)).unwrap();
    let request = b"GET / HTTP/1.1\r\nhost: a\r\n\r\n";
    client.write_all(request).await.unwrap();
    let (mut accepted, _) = listener.accept().await.unwrap();
    accepted.read_u8().await.unwrap();
    let reply = "HTTP/1.1 204 No Content\r\n\r\n";
    accepted.write_all(reply.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(client.read_u8().await.unwrap());
    }
    let end = tokio::time::timeout(Duration::from_millis(200), client.read_u8());
    assert!(
        end.await.is_err(),
        "the server did not close the connection"
    );

    drop(accepted);
    assert!(closed(&mut client).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn grpc_streams_with_trailers_and_labels() {
    let host = TestNode::new().await;
    let server = host.pod("server", sandbox(1, vec![])).await;
    let client = host.pod("client", sandbox(2, only(&server))).await;
    let (answers, answer) = channel();
    let (requests, mut received) = mpsc::channel(8);
    let answer = std::sync::Arc::new(std::sync::Mutex::new(Some(answer)));
    serve(server.listen(50051), move |request| {
        let (requests, answer) = (requests.clone(), answer.lock().unwrap().take().unwrap());
        async move {
            assert_eq!(request.headers()["te"], "trailers");
            tokio::spawn(async move {
                let mut body = request.into_body();
                while let Some(frame) = body.frame().await {
                    requests
                        .send(frame.unwrap().into_data().unwrap())
                        .await
                        .unwrap();
                }
            });
            Response::builder()
                .header("content-type", "application/grpc")
                .body(answer)
                .unwrap()
        }
    });

    let mut http = http2(client.dial(server.at(50051)).unwrap()).await;
    let (sender, body) = channel();
    let request = Request::post("http://server.test/pkg.Service/Method")
        .header("content-type", "application/grpc");
    let response = http
        .send_request(request.header("te", "trailers").body(body).unwrap())
        .await
        .unwrap();
    let mut response = response.into_body();
    // Each message must arrive before the next one, so the proxy does not wait for the end.
    for (round, label) in [(0, Label::BOTTOM), (1, PII), (2, SECRET)] {
        client.taint(label);
        sender
            .send(Frame::data(vec![round; 5].into()))
            .await
            .unwrap();
        assert_eq!(received.recv().await.unwrap(), vec![round; 5]);
        assert_eq!(server.label().compartments, client.label().compartments);
        answers
            .send(Frame::data(vec![round; 7].into()))
            .await
            .unwrap();
        assert_eq!(
            response
                .frame()
                .await
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap(),
            vec![round; 7]
        );
    }
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", "0".parse().unwrap());
    trailers.insert(FLOW_HEADER, "forged".parse().unwrap());
    server.taint(Label {
        compartments: 4,
        ..Label::BOTTOM
    });
    answers.send(Frame::trailers(trailers)).await.unwrap();
    let trailers = response
        .frame()
        .await
        .unwrap()
        .unwrap()
        .into_trailers()
        .unwrap();
    assert_eq!(trailers["grpc-status"], "0");
    assert_eq!(reserved(&trailers), Vec::<String>::new());
    assert_eq!(client.label().compartments, 7);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn envelope_is_valid_one_time_and_for_one_request() {
    let host = TestNode::new().await;
    let gateway = host.internal("gateway");
    let client = host
        .pod("client", sandbox(1, vec![target("0.0.0.0/0", 0)]))
        .await;
    let server = host.pod("server", leases(2, vec![])).await;
    serve(server.listen(80), |request| async move {
        Response::new(web::full(reserved(request.headers()).join(",")))
    });
    client.taint(PII);
    let envelope = capture(&gateway, gateway.at(8080), &client, get("/a")).await;
    let endpoint = host.internal("endpoint");
    let to = SocketAddr::from(([10, 0, 0, 120], 8080));
    service(&host, to.ip(), &[&endpoint]).await;
    let through_service = capture(&endpoint, to, &client, get("/a")).await;
    // The receiver is the one that the client selected, and not an endpoint of the Service.
    for (envelope, to) in [(&envelope, gateway.at(8080)), (&through_service, to)] {
        let IpAddr::V4(ip) = to.ip() else { panic!() };
        let mut want = ip.to_ipv6_mapped().octets().to_vec();
        want.extend(to.port().to_be_bytes());
        let envelope = lattice::decode_header(envelope.as_bytes()).unwrap();
        assert_eq!(envelope.destination, want);
    }

    let mut http = http1(gateway.dial(server.at(80)).unwrap()).await;
    let mut send = async |path: &str, envelope: Option<&http::HeaderValue>| {
        let mut request = get(path);
        if let Some(envelope) = envelope {
            request.headers_mut().insert(FLOW_HEADER, envelope.clone());
        }
        text(send(&mut http, request).await).await
    };
    assert_eq!(send("/b", Some(&envelope)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(rejected(&host).await, "binding");
    assert_eq!(server.label(), Label::BOTTOM);
    assert_eq!(
        send("/a", Some(&envelope)).await,
        (StatusCode::OK, "x-rhodamine-lease".into())
    );
    assert_eq!(server.label().compartments, PII.compartments);
    assert_eq!(send("/a", Some(&envelope)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(rejected(&host).await, "replay");
    assert_eq!(
        send("/a", Some(&"Zm9yZ2Vk".parse().unwrap())).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(rejected(&host).await, "malformed");

    let mut late = lattice::decode_header(envelope.as_bytes()).unwrap();
    late.issued_at_unix_ms -= 30_000;
    let clock = |suffix: &str| format!("rhodamine_wire_clock_difference_seconds_{suffix}\n");
    for (reason, count) in [("signature", "count 1"), ("clock", "count 2")] {
        if reason == "clock" {
            let key = host.node.keys.current(lattice::proto::Usage::Live);
            lattice::sign(&key.signing, &mut late).unwrap();
        }
        let value = lattice::encode_header(&late).parse().unwrap();
        assert_eq!(send("/a", Some(&value)).await.0, StatusCode::FORBIDDEN);
        assert_eq!(rejected(&host).await, reason);
        assert!(host.node.metrics.text().contains(&clock(count)), "{reason}");
    }
    let metrics = host.node.metrics.text();
    for bucket in ["bucket{le=\"10\"} 1", "bucket{le=\"60\"} 2"] {
        assert!(metrics.contains(&clock(bucket)), "{metrics}");
    }

    // A client that is not governed has no envelope, and the label comes from the rules.
    assert_eq!(send("/a", None).await.0, StatusCode::OK);
}

/// A pod with leases. The test sends its outbound requests while inbound requests are open.
struct Leased {
    app: App,
    outbound: http1::SendRequest<Body>,
    envelopes: mpsc::Receiver<(Label, Vec<String>)>,
    leases: mpsc::Receiver<(HeaderValue, oneshot::Sender<()>)>,
}

type Open = (HeaderValue, oneshot::Sender<()>, JoinHandle<StatusCode>);

impl Leased {
    async fn new(host: &Arc<TestNode>, targets: Vec<node::Target>) -> Self {
        let gateway = host.internal("gateway");
        let app = host.pod("server", leases(1, targets)).await;
        let (sender, leases) = mpsc::channel(2);
        serve(app.listen(80), move |request| {
            let sender = sender.clone();
            async move {
                let (done, wait) = oneshot::channel();
                sender
                    .send((request.headers()["x-rhodamine-lease"].clone(), done))
                    .await
                    .unwrap();
                let _ = wait.await;
                Response::new(web::full("ok"))
            }
        });
        let (sender, envelopes) = mpsc::channel(1);
        serve(gateway.listen(80), move |request| {
            let sender = sender.clone();
            async move {
                let envelope =
                    lattice::decode_header(request.headers()[FLOW_HEADER].as_bytes()).unwrap();
                let label = Label::from_bytes(envelope.label.as_slice().try_into().unwrap());
                sender
                    .send((label, reserved(request.headers())))
                    .await
                    .unwrap();
                Response::new(web::full(""))
            }
        });
        let outbound = http1(app.dial(gateway.at(80)).unwrap()).await;
        Self {
            app,
            outbound,
            envelopes,
            leases,
        }
    }

    /// Sends a request to the pod, and waits until the application has it.
    async fn start(&mut self, client: &App) -> Open {
        let mut http = http1(client.dial(self.app.at(80)).unwrap()).await;
        let response = tokio::spawn(async move { text(send(&mut http, get("/")).await).await.0 });
        let (lease, done) = self.leases.recv().await.unwrap();
        (lease, done, response)
    }

    /// Sends a request from the pod with a lease. Gives the secrecy and the compartments in its envelope.
    async fn sent(&mut self, lease: &HeaderValue) -> (u8, u64) {
        let mut request = get("/");
        request
            .headers_mut()
            .insert("x-rhodamine-lease", lease.clone());
        assert_eq!(
            text(send(&mut self.outbound, request).await).await.0,
            StatusCode::OK
        );
        let (label, names) = self.envelopes.recv().await.unwrap();
        assert_eq!(names, [FLOW_HEADER]);
        (label.secrecy, label.compartments)
    }
}

async fn finish((_, done, response): Open) {
    done.send(()).unwrap();
    assert_eq!(response.await.unwrap(), StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn leases_keep_the_labels_of_requests_apart() {
    let host = TestNode::new().await;
    let mut server = Leased::new(&host, vec![target("0.0.0.0/0", 0)]).await;
    let clients = [
        host.pod("a", sandbox(2, only(&server.app))).await,
        host.pod("b", sandbox(3, only(&server.app))).await,
    ];
    clients[0].taint(PII);
    clients[1].taint(SECRET);

    // One after the other: the second request does not have the label of the first one.
    let first = server.start(&clients[1]).await;
    assert_eq!(server.sent(&first.0).await, (192, 2));
    let ended = first.0.clone();
    finish(first).await;
    let second = server.start(&clients[0]).await;
    assert_eq!(server.sent(&second.0).await, (0, 1));
    // The lease ended, so the request has the label of the pod.
    assert_eq!(server.sent(&ended).await, (192, 3));

    // At the same time: both have the label of the other one, also after its end.
    let third = server.start(&clients[1]).await;
    assert_eq!(server.sent(&second.0).await, (192, 3));
    assert_eq!(server.sent(&third.0).await, (192, 3));
    finish(third).await;
    assert_eq!(server.sent(&second.0).await, (192, 3));
    assert_eq!(
        server.app.direct(),
        Label::BOTTOM,
        "the data of a lease is not direct input"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn leases_have_the_direct_input_of_the_pod() {
    let host = TestNode::new().await;
    let database = host.external("database");
    let row = Label {
        compartments: 4,
        ..Label::BOTTOM
    };
    let targets = || {
        vec![
            target("0.0.0.0/0", 0),
            target("0.0.0.0/0", 5432).source(row),
        ]
    };
    let mut server = Leased::new(&host, targets()).await;
    let clients = [
        host.pod("a", sandbox(2, only(&server.app))).await,
        host.pod("b", sandbox(3, only(&server.app))).await,
    ];
    clients[1].taint(SECRET);

    // A Secret has its label before the first request.
    server.app.taint(PII);
    let lease = server.start(&clients[0]).await;
    assert_eq!(server.sent(&lease.0).await, (0, 1));

    // Data on a connection without HTTP comes after the start of the lease.
    let listener = database.listen(5432);
    let mut query = server.app.dial(database.at(5432)).unwrap();
    let (mut rows, _) = listener.accept().await.unwrap();
    exchange(&mut rows, &mut query, "row").await;
    assert_eq!(server.app.direct().compartments, 0b101);
    assert_eq!(server.sent(&lease.0).await, (0, 0b101));

    // A different lease changes the clamp, and not the direct label.
    let other = server.start(&clients[1]).await;
    assert_eq!(server.sent(&lease.0).await, (192, 0b111));
    assert_eq!(server.app.direct(), PII.join(row));
    server
        .app
        .set_policy(lattice::proto::PolicySet {
            strict_heap_isolation: false,
            ..leases(4, targets())
        })
        .await;
    assert_eq!(server.sent(&lease.0).await, (0, 0b101));

    // The compartments of the direct label and of an open lease move to different bits.
    let dictionary = lattice::proto::Dictionary {
        epoch: 2,
        bits: [("Finance".to_owned(), 5), ("CustomerPII".to_owned(), 6)].into(),
        ..Default::default()
    };
    host.apply([(
        "dictionary".to_owned(),
        lattice::proto::resource::Kind::Dictionary(dictionary),
    )])
    .await;
    assert_eq!(server.sent(&lease.0).await, (0, 0b10_0101));
    assert_eq!(server.sent(&other.0).await, (192, 0b110_0111));
    finish(lease).await;
    finish(other).await;
    assert_eq!(
        clients[0].label().compartments,
        0b10_0101,
        "the response has the direct label"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn gateway_names_a_declassifier() {
    let host = TestNode::new().await;
    let gateway = host.internal("gateway");
    let client = host.pod("client", sandbox(1, only(&gateway))).await;
    serve(gateway.listen(80), |request| async move {
        let response = Response::builder().status(&request.uri().path()[1..]);
        response
            .header(DECLASSIFIER_HEADER, "urn:a")
            .header("x-rhodamine-other", "x")
            .body(web::full(""))
            .unwrap()
    });
    for (path, names) in [
        ("/428", &[DECLASSIFIER_HEADER][..]),
        ("/200", &[]),
        ("/403", &[]),
    ] {
        let mut http = http1(client.dial(gateway.at(80)).unwrap()).await;
        let response = send(&mut http, get(path)).await;
        assert_eq!(response.status().as_str(), &path[1..]);
        assert_eq!(reserved(response.headers()), names, "{path}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn processes_have_their_own_labels() {
    let host = TestNode::new().await;
    let external = host.external("external");
    let guarded = only(&external).remove(0).guard(64, &["POST"], &[]);
    let client = host
        .pod("client", sandbox(1, vec![target("0.0.0.0/0", 0)]))
        .await;
    let server = host
        .pod(
            "server",
            node::policy(2, lattice::proto::Granularity::Task, vec![guarded]),
        )
        .await;
    let outside = external.listen(80);

    // The proxy connects to the application from the port that the application uses for its own connection.
    let own = server
        .call(
            "dial",
            serde_json::json!({"To": external.at(80), "Port": 40000}),
        )
        .unwrap();
    server.write(&own["FD"], "public").unwrap();
    let (mut out, _) = outside.accept().await.unwrap();
    let mut got = [0; 6];
    out.read_exact(&mut got).await.unwrap();

    let listener = server
        .call("listen", serde_json::json!({"Port": 80}))
        .unwrap();
    client.taint(SECRET);
    let mut a = client.dial(server.at(80)).unwrap();
    a.write_all(b"secret").await.unwrap();
    let inbound = server
        .call("accept", serde_json::json!({"FD": listener["FD"]}))
        .unwrap();
    assert_eq!(server.read(&inbound["FD"]).unwrap(), b"secret");
    assert_eq!(
        server.label(),
        Label::BOTTOM,
        "the label belongs to the process"
    );

    server.write(&inbound["FD"], "answer").unwrap();
    let mut got = [0; 6];
    a.read_exact(&mut got).await.unwrap();
    server.write(&own["FD"], "secret").unwrap();
    assert!(
        closed(&mut out).await,
        "the process sends data that it received"
    );
    assert_eq!(violation(&host).await.label.unwrap().secrecy, 192);
}

/// The node sees no process of a sandbox.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn sandbox_has_one_label_in_task_scope() {
    let host = TestNode::new().await;
    let external = host.external("external");
    let guarded = only(&external).remove(0).guard(64, &[], &[]);
    let client = host.pod("client", sandbox(1, vec![])).await;
    let set = node::policy(2, lattice::proto::Granularity::Task, vec![guarded]);
    let server = host.guest("server", set).await;
    let (outside, listener) = (external.listen(80), server.listen(80));
    open(server.dial(external.at(80)).unwrap(), &outside).await;
    client.taint(SECRET);
    let (mut a, mut b) = open(client.dial(server.at(80)).unwrap(), &listener).await;
    exchange(&mut a, &mut b, "secret").await;
    assert_eq!(server.label(), SECRET);
    let mut leak = server.dial(external.at(80)).unwrap();
    leak.write_all(b"\0").await.unwrap();
    assert!(closed(&mut leak).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn process_can_refuse_a_connection_of_an_open_client() {
    let host = TestNode::new().await;
    let set = node::policy(1, lattice::proto::Granularity::Task, vec![]);
    let server = host.pod("server", set).await;
    let client = host.pod("client", sandbox(2, only(&server))).await;
    let mut http = http1(client.dial(server.at(80)).unwrap()).await;
    let refused = send(&mut http, get("/")).await;
    assert_eq!(refused.status(), StatusCode::BAD_GATEWAY);
    drop(text(refused).await);

    let listener = server.call("listen", serde_json::json!({"Port": 80}));
    let response = tokio::spawn(async move { text(send(&mut http, get("/")).await).await });
    let inbound = server.accept_request(&listener.unwrap()["FD"], b"\r\n\r\n");
    let answer = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
    server.write(&inbound, answer).unwrap();
    assert_eq!(response.await.unwrap(), (StatusCode::OK, "ok".into()));

    // The label can be absent only before the first data of the process.
    let listener = server.call("listen", serde_json::json!({"Port": 81}));
    let mut opaque = client.dial(server.at(81)).unwrap();
    opaque.write_all(b"\0").await.unwrap();
    let accept = serde_json::json!({"FD": listener.unwrap()["FD"]});
    let inbound = server.call("accept", accept).unwrap();
    server.write(&inbound["FD"], "a").unwrap();
    assert_eq!(opaque.read_u8().await.unwrap(), b'a');
    host.node.maps().unwrap().delete_old_labels().unwrap();
    server.write(&inbound["FD"], "b").unwrap();
    assert!(
        closed(&mut opaque).await,
        "the label of the data is not known"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn connections_end_when_processes_get_their_own_labels() {
    let host = TestNode::new().await;
    let server = host.pod("server", sandbox(1, vec![])).await;
    let client = host.pod("client", sandbox(2, only(&server))).await;
    let external = host.external("external");
    let (inside, outside) = (server.listen(80), external.listen(80));
    let task = |id| node::policy(id, lattice::proto::Granularity::Task, only(&external));
    server.set_policy(sandbox(3, only(&external))).await;
    let (mut out, _far) = open(server.dial(external.at(80)).unwrap(), &outside).await;
    let (_near, mut accepted) = open(client.dial(server.at(80)).unwrap(), &inside).await;
    server.set_policy(task(4)).await;
    assert!(closed(&mut out).await && closed(&mut accepted).await);

    let (mut out, mut far) = open(server.dial(external.at(80)).unwrap(), &outside).await;
    let (mut near, mut accepted) = open(client.dial(server.at(80)).unwrap(), &inside).await;
    server.set_policy(task(5)).await;
    server.set_policy(sandbox(6, only(&external))).await;
    exchange(&mut out, &mut far, "open").await;
    exchange(&mut near, &mut accepted, "open").await;
}

/// HTTP/2 frames of a server: its settings, the acknowledgement of the settings of the client, the
/// last stream, and the start of the response on stream 1.
const LAST_RESPONSE: &[u8] = b"\0\0\0\x04\0\0\0\0\0\
    \0\0\0\x04\x01\0\0\0\0\
    \0\0\x08\x07\0\0\0\0\0\0\0\0\x01\0\0\0\0\
    \0\0\x01\x01\x04\0\0\0\x01\x88";
/// The type, the flags, and the stream of the first request.
const GET_ON_STREAM_1: &[u8] = b"\x01\x05\0\0\0\x01";
const DATA: &[u8] = b"\0\0\x06\0\0\0\0\0\x01secret";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn process_has_a_label_on_each_of_its_connections() {
    for version in [Version::HTTP_2, Version::HTTP_11] {
        let host = TestNode::new().await;
        let set = node::policy(1, lattice::proto::Granularity::Task, vec![]);
        let server = host.pod("server", set).await;
        let client = host.pod("client", sandbox(2, only(&server))).await;
        let source = host.pod("source", sandbox(3, only(&server))).await;
        let listen = |port: u16| {
            let reply = server.call("listen", serde_json::json!({ "Port": port }));
            reply.unwrap()["FD"].clone()
        };
        let accept = |listener: &serde_json::Value| {
            let reply = server.call("accept", serde_json::json!({ "FD": listener }));
            reply.unwrap()["FD"].clone()
        };
        let (web, data) = (listen(80), listen(81));

        let request = || {
            let request = Request::get("http://server.test/");
            request.body(web::full("")).unwrap()
        };
        // After GOAWAY, one client has two connections to the process.
        let (first, response, end) = if version == Version::HTTP_2 {
            let mut http = http2(client.dial(server.at(80)).unwrap()).await;
            let response = tokio::spawn(http.send_request(request()));
            let first = server.accept_request(&web, GET_ON_STREAM_1);
            server.write(&first, LAST_RESPONSE).unwrap();
            let response = response.await.unwrap();
            tokio::spawn(http.send_request(request()));
            accept(&web);
            (first, response, DATA)
        } else {
            let mut http = http1(client.dial(server.at(80)).unwrap()).await;
            let response = tokio::spawn(http.send_request(get("/")));
            let first = server.accept_request(&web, b"\r\n\r\n");
            let head = "HTTP/1.1 200 OK\r\ncontent-length: 7\r\n\r\n";
            server.write(&first, head).unwrap();
            let response = response.await.unwrap();
            let mut http = http1(client.dial(server.at(80)).unwrap()).await;
            tokio::spawn(http.send_request(get("/")));
            accept(&web);
            (first, response, &b"secret"[..])
        };
        assert_eq!(client.label(), Label::BOTTOM);

        source.taint(SECRET);
        let mut secret = source.dial(server.at(81)).unwrap();
        secret.write_all(b"secret").await.unwrap();
        assert_eq!(server.read(&accept(&data)).unwrap(), b"secret");
        server.write(&first, end).unwrap();
        // The response stays open, because the end of the connection also gives its last label.
        let mut answer = response.unwrap();
        assert_eq!(answer.status(), StatusCode::OK);
        let data = answer.frame().await.unwrap().unwrap().into_data();
        assert_eq!(data.unwrap(), "secret");
        assert_eq!(client.label(), SECRET, "{version:?}");
    }
}
