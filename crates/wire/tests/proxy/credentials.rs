//! Credentials that the proxy sets.

use super::*;
use crate::connections::service;
use crate::tls::{Log, trust};
use lattice::Guard;
use lattice::proto::{self, DeclassifierBinding, SinkGuard, TlsMode, resource, sink_guard::Action};
use serde_json::{Value, json};
use std::net::IpAddr;

const GUARD: &str = "ns/policy/api";
const SERVICE: &str = "model.ns.svc";

pub fn guarded(mut target: node::Target, name: &str, hosts: &[&str], audit: bool) -> node::Target {
    target.rule.sink_guards.push(SinkGuard {
        name: name.into(),
        audit,
        credential_names: hosts.iter().map(|host| (*host).into()).collect(),
        ..Default::default()
    });
    let closed = Guard {
        closed: true,
        ..Guard::UNGUARDED
    };
    let field = match audit {
        true => &mut target.rule.opaque_audit,
        false => &mut target.rule.opaque_enforce,
    };
    *field = Some(closed.into());
    target
}

pub async fn give(host: &TestNode, guard: &str, value: &str, names: &[&str]) {
    let credential = proto::Credential {
        header: "authorization".into(),
        value: value.into(),
        names: names.iter().map(|name| (*name).into()).collect(),
    };
    let kind = resource::Kind::Credential(credential);
    host.apply([(format!("credential/{guard}"), kind)]).await;
}

/// The headers that say who sends the request, and those that the test selects.
fn found(headers: &HeaderMap) -> impl Iterator<Item = String> {
    const NAMES: [&str; 6] = [
        "authorization",
        "cookie",
        "sec-websocket-protocol",
        "x-api-key",
        "x-sum",
        "x-test",
    ];
    let headers = headers.iter().filter(|(n, _)| NAMES.contains(&n.as_str()));
    headers.map(|(name, value)| format!("{name}: {}", value.to_str().unwrap()))
}

/// Serves HTTP on port 80, and as `sink.test` with TLS on port 443. Sends the headers and the trailers
/// of each request to the test.
fn record(app: &App) -> mpsc::UnboundedReceiver<Vec<String>> {
    let (seen, requests) = mpsc::unbounded_channel();
    let handle = move |mut request: Request<Incoming>| {
        let seen = seen.clone();
        async move {
            let stream = hyper::upgrade::on(&mut request);
            let (head, body) = request.into_parts();
            let mut all = Vec::from_iter(found(&head.headers));
            let mut response = Response::new(web::full(""));
            if head.headers.contains_key("upgrade") {
                tokio::spawn(async move {
                    let mut stream = TokioIo::new(stream.await.unwrap());
                    let mut data = [0; 4];
                    stream.read_exact(&mut data).await.unwrap();
                    stream.write_all(&data).await.unwrap();
                });
                *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
                let headers = response.headers_mut();
                headers.insert("connection", "upgrade".parse().unwrap());
                headers.insert("upgrade", "websocket".parse().unwrap());
            } else if let Some(trailers) = body.collect().await.unwrap().trailers() {
                all.extend(found(trailers));
            }
            all.sort();
            seen.send(all).unwrap();
            response
        }
    };
    serve(app.listen(80), handle.clone());
    let mut config = (*node::AUTHORITY.server("sink.test")).clone();
    config.alpn_protocols = vec![b"h2".into(), b"http/1.1".into()];
    serve_tls(app.listen(443), config, handle);
    requests
}

/// A request with credentials of the application.
fn request(method: &str, uri: &str, host: &str, headers: &[(&str, &str)]) -> Request<Body> {
    let mut request = Request::builder().method(method).uri(uri);
    let own = [
        ("authorization", "own"),
        ("x-api-key", "own"),
        ("cookie", "own"),
        ("x-test", "a"),
    ];
    for (name, value) in [("host", host)].iter().chain(&own).chain(headers) {
        request = request.header(*name, *value);
    }
    request.body(web::full("")).unwrap()
}

fn upgrade(protocol: &str) -> [(&str, &str); 3] {
    [
        ("connection", "upgrade"),
        ("upgrade", protocol),
        ("sec-websocket-protocol", "realtime, api-key.own"),
    ]
}

/// All tasks run in this thread, so that the log has the messages of all of them.
#[tokio::test]
#[ignore = "needs root"]
async fn credential_goes_only_to_its_host() {
    let host = TestNode::new().await;
    trust(&host).await;
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone());
    let _log = tracing::subscriber::set_default(subscriber.finish());
    let external = host.external("external");
    let mut seen = record(&external);
    let connector = tokio_rustls::TlsConnector::from(node::AUTHORITY.client());
    let headers = |credentials: &[&str]| {
        let all = credentials.iter().chain(&["x-test: a"]);
        Vec::from_iter(all.map(|header| (*header).to_owned()))
    };
    let set = headers(&["authorization: Bearer s3cret"]);
    let own = headers(&["authorization: own", "cookie: own", "x-api-key: own"]);
    let sink = |method, uri, more: &[_]| request(method, uri, "sink.test", more);
    for (id, mode, audit) in [
        (1, TlsMode::Originate, false),
        (2, TlsMode::Originate, true),
        (3, TlsMode::Intercept, false),
        (4, TlsMode::Intercept, true),
    ] {
        let guard = format!("ns/policy/{id}");
        let all = target("0.0.0.0/0", 0).tls(&[mode]);
        let policy = sandbox(id, vec![guarded(all, &guard, &["sink.test"], audit)]);
        let client = host.pod(&format!("client-{id}"), policy).await;
        let start = async || {
            let stream = client.dial(external.at(443)).unwrap();
            if mode == TlsMode::Originate {
                return http1(stream).await;
            }
            let name = "sink.test".try_into().unwrap();
            http1(connector.connect(name, stream).await.unwrap()).await
        };
        let mut http = start().await;
        for names in [None, Some(["other.test"])] {
            if let Some(names) = names {
                give(&host, &guard, "Bearer s3cret", &names).await;
            }
            let refused = send(&mut http, sink("GET", "/", &[])).await;
            assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        }
        assert!(seen.try_recv().is_err());

        give(&host, &guard, "Bearer s3cret", &["sink.test"]).await;
        for (name, request, is_accepted) in [
            ("a request", sink("GET", "/", &[]), true),
            (
                "a different form of the name",
                request("GET", "/?a=key", "SINK.test.:443", &[]),
                true,
            ),
            (
                "a key in the query",
                sink("GET", "/?a=1&api_key=own", &[]),
                false,
            ),
            ("TRACE", sink("TRACE", "/", &[]), false),
        ] {
            let name = format!("{name}, {mode:?}, audit {audit}");
            let (status, body) = text(send(&mut http, request).await).await;
            assert!(!body.contains("s3cret"));
            let (want, headers) = match (is_accepted, audit) {
                (true, _) => (StatusCode::OK, Some(&set)),
                (false, true) => (StatusCode::OK, Some(&own)),
                (false, false) => (StatusCode::FORBIDDEN, None),
            };
            assert_eq!(status, want, "{name}");
            assert_eq!(seen.try_recv().ok().as_ref(), headers, "{name}");
            if !is_accepted {
                let event = violation(&host).await;
                let got = (event.rules, event.blocked);
                assert_eq!(got, (vec![guard.clone()], !audit), "{name}");
            }
        }

        let (parts, body) = channel();
        let upload = sink("POST", "/", &[("trailer", "x-api-key, x-sum")]);
        let response = http.send_request(upload.map(|_| body));
        let trailers = [("x-api-key", "own"), ("x-sum", "1")];
        let trailers = trailers.map(|(n, v)| (n.parse().unwrap(), v.parse().unwrap()));
        let trailers = Frame::trailers(HeaderMap::from_iter(trailers));
        parts.send(trailers).await.unwrap();
        drop(parts);
        assert_eq!(response.await.unwrap().status(), StatusCode::OK);
        let got = seen.recv().await.unwrap();
        assert_eq!(got, [&set[0], "x-sum: 1", &set[1]]);

        let mut http = start().await;
        let mut response = send(&mut http, sink("GET", "/", &upgrade("websocket"))).await;
        assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
        let got = seen.recv().await.unwrap();
        assert!(got.contains(&set[0]) && got.contains(&"sec-websocket-protocol: realtime".into()));
        let mut stream = TokioIo::new(hyper::upgrade::on(&mut response).await.unwrap());
        stream.write_all(b"data").await.unwrap();
        stream.read_exact(&mut [0; 4]).await.unwrap();

        if mode == TlsMode::Originate {
            let mut http = http2(client.dial(external.at(443)).unwrap()).await;
            let sent = http.send_request(sink("GET", "http://sink.test/", &[]));
            assert_eq!(sent.await.unwrap().status(), StatusCode::OK);
            assert_eq!(seen.recv().await.unwrap(), set);
        }
        if audit {
            continue;
        }
        for (name, refused) in [
            ("a different host", request("GET", "/", "other.test", &[])),
            ("a different protocol", sink("GET", "/", &upgrade("other"))),
            ("CONNECT", sink("CONNECT", "sink.test:443", &[])),
        ] {
            let status = send(&mut start().await, refused).await.status();
            assert_eq!(status, StatusCode::FORBIDDEN, "{name}, {mode:?}");
        }
        let mut opaque = client.dial(external.at(443)).unwrap();
        opaque.write_all(b"\0").await.unwrap();
        assert!(closed(&mut opaque).await);
        let own = client.dial(external.at(443)).unwrap();
        let own = connector
            .connect("other.test".try_into().unwrap(), own)
            .await;
        if mode == TlsMode::Originate {
            assert!(own.is_err(), "the proxy cannot read this TLS");
        } else {
            for stream in [
                http1(own.unwrap()).await,
                http1(client.dial(external.at(443)).unwrap()).await,
            ] {
                let mut http = stream;
                let status = send(&mut http, sink("GET", "/", &[])).await.status();
                assert_eq!(status, StatusCode::FORBIDDEN);
            }
        }
        assert!(seen.try_recv().is_err());
    }
    let text = String::from_utf8(std::mem::take(&mut *log.0.lock().unwrap())).unwrap();
    assert!(text.contains("TRACE"));
    let leak = text.lines().find(|line| line.contains("s3cret"));
    assert_eq!(leak, None);
}

/// Without TLS, only the addresses of a Service show which server has its name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn credential_without_tls_goes_only_to_its_service() {
    let host = TestNode::new().await;
    let model = host.pod("model", sandbox(1, vec![])).await;
    let mut seen = record(&model);
    let other = [10, 0, 0, 120].into();
    service(&host, other, &[&model]).await;
    let to = |app: &App| only(app).remove(0);
    let names = ["model", SERVICE];
    let targets = vec![
        guarded(to(&model), GUARD, &names, false),
        target("10.0.0.120", 80),
    ];
    let client = host.pod("client", sandbox(2, targets)).await;
    give(&host, GUARD, "Bearer a", &names).await;
    let get = async |ip: IpAddr, name: &str| {
        let mut http = http1(client.dial((ip, 80).into()).unwrap()).await;
        send(&mut http, request("GET", "/", name, &[]))
            .await
            .status()
    };
    assert_eq!(get(model.ip, SERVICE).await, StatusCode::OK);
    assert_eq!(seen.recv().await.unwrap()[0], "authorization: Bearer a");
    assert_eq!(get(model.ip, "a.test").await, StatusCode::FORBIDDEN);
    // A different Service with this endpoint can also have other endpoints.
    let mut http = http1(client.dial((other, 80).into()).unwrap()).await;
    for attempt in 0..2 {
        let response = send(&mut http, request("GET", "/", SERVICE, &[])).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{attempt}");
    }

    let second = "ns/other/api";
    let both = guarded(to(&model), GUARD, &names, false);
    let both = guarded(both, second, &[SERVICE], false);
    client.set_policy(sandbox(3, vec![both])).await;
    for (value, want) in [
        ("Bearer b", StatusCode::SERVICE_UNAVAILABLE),
        ("Bearer a", StatusCode::OK),
    ] {
        give(&host, second, value, &[SERVICE]).await;
        assert_eq!(get(model.ip, SERVICE).await, want);
    }
    assert_eq!(get(model.ip, "model").await, StatusCode::OK);
}

/// A process of the pod can keep a packet socket from before its first policy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn network_of_the_pod_does_not_show_a_credential() {
    let host = TestNode::new().await;
    let other = host.second().await;
    let near = host.pod("near", sandbox(1, vec![])).await;
    let far = other.pod("far", sandbox(2, vec![])).await;
    let plain = host.internal("plain");
    let external = host.external("external");
    let servers = [
        (&external, 443, "sink.test", StatusCode::OK),
        (&near, 80, SERVICE, StatusCode::OK),
        (&far, 80, SERVICE, StatusCode::OK),
        (&plain, 80, SERVICE, StatusCode::SERVICE_UNAVAILABLE),
    ]
    .map(|(app, port, name, want)| (app, port, name, want, record(app)));
    let mut servers = servers;
    let names = ["sink.test", SERVICE];
    give(&host, GUARD, "Bearer s3cret", &names).await;
    for (id, audit) in [(3, false), (4, true)] {
        let targets = servers.iter().map(|(app, port, name, ..)| {
            let target = only(app).remove(0);
            let modes: &[_] = if *port == 443 {
                &[TlsMode::Originate]
            } else {
                &[]
            };
            guarded(target.tls(modes), GUARD, &[name], audit)
        });
        let mut packets = Value::Null;
        let client = host
            .pod_with(
                &format!("client-{id}"),
                sandbox(id, targets.collect()),
                |pod| {
                    // Without a policy, a pod can open this socket.
                    let ip = &pod.ips[0];
                    host.call(
                        json!({"op": "register", "name": pod.name, "IP": ip, "Slot": pod.slot}),
                    );
                    packets = host.call(json!({"op": "capture", "name": pod.name}))["FD"].clone();
                },
            )
            .await;
        for (app, port, name, want, seen) in &mut servers {
            let mut http = http1(client.dial(app.at(*port)).unwrap()).await;
            for path in ["/", "/again"] {
                let response = send(&mut http, request("GET", path, name, &[])).await;
                assert_eq!(response.status(), *want, "{}, audit {audit}", app.name);
                let got = seen.try_recv().ok().map(|headers| headers[0].clone());
                let sent = (*want == StatusCode::OK).then(|| "authorization: Bearer s3cret".into());
                assert_eq!(got, sent, "{}, audit {audit}", app.name);
            }
        }
        let mut shown = Vec::new();
        while let Ok(packet) = client.read(&packets) {
            shown.extend(packet);
        }
        let shown = String::from_utf8_lossy(&shown);
        assert!(
            shown.contains("authorization: own"),
            "{} bytes",
            shown.len()
        );
        assert!(!shown.contains("s3cret"), "audit {audit}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn declassifier_does_not_see_a_credential() {
    let host = TestNode::new().await;
    let model = host.pod("model", sandbox(3, vec![])).await;
    let mut seen = record(&model);
    let scrubber = host.pod_with("scrubber", sandbox(1, vec![]), |pod| {
        pod.binding = "ns/scrubber".into();
        pod.attested = true;
    });
    let scrubber = scrubber.await;
    service(&host, [10, 0, 0, 120].into(), &[&scrubber]).await;
    let binding = DeclassifierBinding {
        namespace: "ns".into(),
        name: "scrubber".into(),
        service_account: "scrubber".into(),
        endpoint: "http://service.ns.svc.cluster.local:80/".into(),
        max_integrity: 255,
        removable_compartments: u64::MAX,
        ..Default::default()
    };
    let kind = resource::Kind::Binding(binding);
    host.apply([("binding/ns/scrubber".to_owned(), kind)]).await;
    let (inputs, mut input) = mpsc::unbounded_channel();
    serve(scrubber.listen(80), move |request| {
        inputs
            .send(Vec::from_iter(found(request.headers())))
            .unwrap();
        async {
            let response = Response::builder().header("x-rhodamine-declassify", "secrecy=32");
            response.body(web::full("")).unwrap()
        }
    });
    let mut to_model = guarded(only(&model).remove(0), GUARD, &["model"], false);
    let guard = &mut to_model.rule.sink_guards[0];
    guard.bounds = Some(node::ceiling(64));
    guard.action = Action::RedirectToDeclassifier.into();
    guard.binding = "ns/scrubber".into();
    let client = host.pod("client", sandbox(2, vec![to_model])).await;
    client.taint(SECRET);
    give(&host, GUARD, "Bearer a", &["model"]).await;
    let mut http = http1(client.dial(model.at(80)).unwrap()).await;
    let response = send(&mut http, request("POST", "/", "model", &[])).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(input.recv().await.unwrap(), ["x-test: a"]);
    let want = ["authorization: Bearer a", "x-test: a"];
    assert_eq!(seen.recv().await.unwrap(), want);
}
