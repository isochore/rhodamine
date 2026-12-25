//! TLS that the proxy starts or reads.

use super::*;
use crate::connections::{tunnels, visit};
use crate::messages::{nats, until};
use lattice::proto::{InterceptionCa, Protocol, TlsMode, resource};
use std::io;
use std::sync::{Arc, Mutex};
use wire::outbound::SILENCE;

/// A server for HTTP and for data that it returns, each with and without TLS. It reports each
/// connection, and then if the first byte is that of TLS.
fn sink(app: &App) -> mpsc::UnboundedReceiver<&'static str> {
    let (seen, events) = mpsc::unbounded_channel();
    let acceptor = tokio_rustls::TlsAcceptor::from(node::AUTHORITY.server("sink.test"));
    let listener = app.listen(443);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (seen, acceptor) = (seen.clone(), acceptor.clone());
            seen.send("open").unwrap();
            tokio::spawn(async move {
                let mut first = [0];
                if stream.peek(&mut first).await? == 0 {
                    return Ok(());
                }
                if first[0] == 0x16 {
                    let _ = seen.send("TLS");
                    return answer(acceptor.accept(stream).await?).await;
                }
                let _ = seen.send("plain text");
                if first[0].is_ascii_uppercase() {
                    return answer(stream).await;
                }
                let (mut read, mut write) = stream.into_split();
                tokio::io::copy(&mut read, &mut write).await.map(drop)
            });
        }
    });
    events
}

async fn answer(
    io: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
) -> io::Result<()> {
    let service = service_fn(|_| async { Ok::<_, Infallible>(Response::new(web::full(""))) });
    let served =
        hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(io), service);
    served.await.map_err(io::Error::other)
}

fn modes(id: u32, protocol: Protocol, modes: &[TlsMode]) -> lattice::proto::PolicySet {
    let all = target("0.0.0.0/0", 0).protocol(protocol).tls(modes);
    let broker = target("0.0.0.0/0", 4222)
        .protocol(Protocol::Nats)
        .tls(modes);
    sandbox(id, vec![all, broker])
}

fn hosted(path: &str) -> Request<Body> {
    let request = Request::builder().uri(path).header("host", "sink.test");
    request.body(web::full("")).unwrap()
}

async fn was_reset(stream: &mut TcpStream) -> bool {
    let end = tokio::time::timeout(Duration::from_secs(5), stream.read_u8()).await;
    let error = end.expect("the connection is open").unwrap_err();
    error.kind() == io::ErrorKind::ConnectionReset
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn originate_sends_no_plain_text() {
    let host = TestNode::new().await;
    let external = host.external("external");
    let mut seen = sink(&external);
    let originate = &[TlsMode::Originate];
    let client = host
        .pod("client", modes(1, Protocol::Auto, originate))
        .await;
    let dial = || client.dial(external.at(443)).unwrap();

    let mut a = dial();
    a.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    assert!(until(&mut a, "\r\n").await.starts_with("HTTP/1.1 400 "));

    for (id, protocol) in [
        (2, Protocol::Auto),
        (3, Protocol::Kafka),
        (4, Protocol::Nats),
    ] {
        client.set_policy(modes(id, protocol, originate)).await;
        let refused = match client.dial(external.at(443)) {
            Ok(mut a) => a.write_all(b"\0\0\0\x08data").await.is_err() || was_reset(&mut a).await,
            // A NATS server speaks first, so the proxy can refuse before the client is ready.
            Err(_) => protocol == Protocol::Nats,
        };
        assert!(refused, "{protocol:?}");
        if protocol != Protocol::Nats {
            let mut silent = dial();
            let wait = tokio::time::timeout(SILENCE * 2, silent.read_u8()).await;
            assert!(wait.is_err(), "the proxy waits for the client");
            silent.write_all(b"\0").await.unwrap();
            assert!(was_reset(&mut silent).await, "{protocol:?}");
        }
    }
    assert!(seen.try_recv().is_err(), "the server has a connection");

    // The proxy does not change TLS from the client.
    client.set_policy(modes(5, Protocol::Auto, originate)).await;
    let connector = tokio_rustls::TlsConnector::from(node::AUTHORITY.client());
    let name = "sink.test".try_into().unwrap();
    let mut own = connector.connect(name, dial()).await.unwrap();
    own.write_all(b"GET / HTTP/1.1\r\nhost: a\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(own.read_u8().await.unwrap(), b'H');
    assert_eq!(
        (seen.recv().await, seen.recv().await),
        (Some("open"), Some("TLS"))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn originate_applies_to_open_connections() {
    let host = TestNode::new().await;
    let external = host.external("external");
    let mut seen = sink(&external);
    let client = host.pod("client", modes(1, Protocol::Auto, &[])).await;
    let mut http = http1(client.dial(external.at(443)).unwrap()).await;
    assert_eq!(send(&mut http, hosted("/")).await.status(), StatusCode::OK);
    let mut opaque = client.dial(external.at(443)).unwrap();
    opaque.write_all(b"\0").await.unwrap();
    assert_eq!(opaque.read_u8().await.unwrap(), 0);
    let (mut broker, mut server) = nats(&external, &client).await;
    until(&mut broker, "\r\n").await;
    for want in ["open", "plain text", "open", "plain text"] {
        assert_eq!(seen.recv().await.unwrap(), want);
    }

    let originate = &[TlsMode::Originate];
    client.set_policy(modes(2, Protocol::Auto, originate)).await;
    assert!(was_reset(&mut opaque).await && was_reset(&mut broker).await);
    assert!(server.read_u8().await.is_err());
    assert_eq!(send(&mut http, hosted("/")).await.status(), StatusCode::OK);
    assert_eq!(
        (seen.recv().await, seen.recv().await),
        (Some("open"), Some("TLS"))
    );
}

/// Keeps the log of one thread.
#[derive(Clone, Default)]
pub struct Log(pub Arc<Mutex<Vec<u8>>>);

impl io::Write for Log {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
#[ignore = "needs root"]
async fn log_names_a_certificate_that_is_not_trusted() {
    let host = TestNode::new().await;
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone());
    let _log = tracing::subscriber::set_default(subscriber.finish());
    let external = host.external("external");
    let private = node::Authority::new("private");
    let client = host
        .pod("client", modes(1, Protocol::Auto, &[TlsMode::Originate]))
        .await;
    for (port, server, reason) in [
        (8443, private.server("sink.test"), "unknown_issuer"),
        (9443, node::AUTHORITY.server("other.test"), "different_name"),
    ] {
        let listener = external.listen(port);
        let acceptor = tokio_rustls::TlsAcceptor::from(server);
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            drop(acceptor.accept(stream).await);
        });
        let mut http = http1(client.dial(external.at(port)).unwrap()).await;
        let status = send(&mut http, hosted("/")).await.status();
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        let text = String::from_utf8(std::mem::take(&mut *log.0.lock().unwrap())).unwrap();
        let line = text.lines().find(|l| l.contains(" WARN ")).expect(&text);
        for part in [
            "the certificate of the server is not trusted",
            "pod=\"pod/client\"",
            &format!("address={}", external.at(port)),
            &format!("reason=\"{reason}\""),
        ] {
            assert!(line.contains(part), "{line}");
        }
        assert!(!text.contains(".test"), "{text}");
    }
}

/// Gives the proxy the authority for the certificates of the TLS mode `Intercept`.
pub async fn trust(host: &TestNode) {
    let authority = &*node::AUTHORITY;
    host.apply([(
        "interception-ca".to_owned(),
        resource::Kind::InterceptionCa(InterceptionCa {
            certificate_pem: authority.certificate.clone().into(),
            key_pem: authority.key.clone().into(),
        }),
    )])
    .await;
}

/// The application selects the name, and the server can end the connection after it reads the name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn label_comes_before_the_name_in_tls() {
    let host = TestNode::new().await;
    trust(&host).await;
    let connector = tokio_rustls::TlsConnector::from(node::AUTHORITY.client());
    for (id, mode, has_tunnel) in [
        (1, TlsMode::Originate, false),
        (4, TlsMode::Originate, true),
        (7, TlsMode::Intercept, false),
        (10, TlsMode::Intercept, true),
    ] {
        let server = host.pod(&format!("server-{id}"), sandbox(id, vec![])).await;
        let plain = sandbox(id + 1, only(&server));
        let client = host.pod(&format!("client-{id}"), plain).await;
        let listener = server.listen(80);
        let mut before = vec![];
        if has_tunnel {
            visit(&client, &server, &listener).await;
            before = tunnels(&client, &server, 1).await;
        }
        let tls = only(&server).remove(0).tls(&[mode]);
        client.set_policy(sandbox(id + 2, vec![tls])).await;
        client.taint(SECRET);
        assert_eq!(server.label(), Label::BOTTOM);

        let request = async {
            let stream = client.dial(server.at(80)).unwrap();
            let mut http = match mode {
                TlsMode::Intercept => {
                    let name = "sink.test".try_into().unwrap();
                    http1(connector.connect(name, stream).await.unwrap()).await
                }
                _ => http1(stream).await,
            };
            send(&mut http, hosted("/")).await.status()
        };
        let hello = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut hello = vec![0; 4096];
            let length = stream.read(&mut hello).await.unwrap();
            assert!(String::from_utf8_lossy(&hello[..length]).contains("sink.test"));
            client.connections(server.at(80))
        };
        let (status, now) = tokio::join!(request, hello);
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(!has_tunnel || now == before, "{mode:?}: the tunnel is new");
        assert_eq!(server.label(), SECRET, "{mode:?}, {has_tunnel}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn open_response_does_not_block_other_streams() {
    let host = TestNode::new().await;
    trust(&host).await;
    let external = host.external("external");
    let intercept = modes(1, Protocol::Auto, &[TlsMode::Intercept]);
    let client = host.pod("client", intercept).await;

    // A server that has only HTTP/1.1.
    let acceptor = tokio_rustls::TlsAcceptor::from(node::AUTHORITY.server("sink.test"));
    let listener = external.listen(443);
    let (events, mut connections) = mpsc::unbounded_channel();
    let (data, body) = channel();
    let body = Arc::new(Mutex::new(Some(body)));
    let both = Arc::new(tokio::sync::Barrier::new(2));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (acceptor, events) = (acceptor.clone(), events.clone());
            let (body, both) = (body.clone(), both.clone());
            tokio::spawn(async move {
                let stream = acceptor.accept(stream).await.unwrap();
                events.send("open").unwrap();
                let service = service_fn(|request: Request<Incoming>| {
                    let (body, both) = (body.clone(), both.clone());
                    let events = events.clone();
                    async move {
                        let body = match request.uri().path() {
                            "/open" => body.lock().unwrap().take().unwrap(),
                            "/upload" => {
                                tokio::spawn(async move {
                                    let body = request.into_body().collect().await.unwrap();
                                    assert_eq!(body.to_bytes(), "part");
                                    events.send("uploaded").unwrap();
                                });
                                web::full("")
                            }
                            "/both" => {
                                both.wait().await;
                                web::full("")
                            }
                            _ => web::full(""),
                        };
                        Ok::<_, Infallible>(Response::new(body))
                    }
                });
                let builder = hyper::server::conn::http1::Builder::new();
                drop(
                    builder
                        .serve_connection(TokioIo::new(stream), service)
                        .await,
                );
                let _ = events.send("closed");
            });
        }
    });

    let connector = tokio_rustls::TlsConnector::from(node::AUTHORITY.client());
    let stream = client.dial(external.at(443)).unwrap();
    let stream = connector.connect("sink.test".try_into().unwrap(), stream);
    let io = TokioIo::new(stream.await.unwrap());
    let (http, connection) = http2::handshake(TokioExecutor::new(), io).await.unwrap();
    tokio::spawn(connection);
    let get = async |path: &str| {
        let request = Request::get(format!("https://sink.test{path}")).body(web::full(""));
        let response = http.clone().send_request(request.unwrap());
        let response = tokio::time::timeout(Duration::from_secs(5), response);
        response.await.expect(path).unwrap()
    };

    let mut open = get("/open").await;
    let (a, b) = tokio::join!(get("/both"), get("/both"));
    for response in [&open, &a, &b] {
        assert_eq!(response.status(), StatusCode::OK);
    }
    let next = async |events: &mut mpsc::UnboundedReceiver<&'static str>| {
        let event = tokio::time::timeout(Duration::from_secs(5), events.recv());
        event.await.expect("a connection did not change").unwrap()
    };
    // One of the two connections is free, and the other one closes.
    for want in ["open", "open", "open", "closed"] {
        assert_eq!(next(&mut connections).await, want);
    }
    assert_eq!(get("/").await.status(), StatusCode::OK);

    data.send(Frame::data("late".into())).await.unwrap();
    let frame = open.body_mut().frame().await.unwrap().unwrap();
    assert_eq!(frame.into_data().unwrap(), "late");
    drop(data);
    assert_eq!(next(&mut connections).await, "closed");
    assert!(connections.is_empty());

    // The response can come before the end of the upload.
    let (upload, parts) = channel();
    let request = Request::post("https://sink.test/upload").body(parts);
    let response = http.clone().send_request(request.unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(get("/").await.status(), StatusCode::OK);
    upload.send(Frame::data("part".into())).await.unwrap();
    drop(upload);
    while next(&mut connections).await != "uploaded" {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn proxy_reads_http_in_tls() {
    let host = TestNode::new().await;
    let external = host.external("external");
    let authority = &*node::AUTHORITY;
    let tls = |modes: &[TlsMode]| vec![target("0.0.0.0/0", 0).guard(64, &["POST"], &[]).tls(modes)];
    trust(&host).await;
    let acceptor = tokio_rustls::TlsAcceptor::from(authority.server("sink.test"));
    let listener = external.listen(443);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(stream) = acceptor.accept(stream).await else {
                    return;
                };
                let service = service_fn(|request: Request<Incoming>| async move {
                    Ok::<_, Infallible>(Response::new(web::full(request.method().to_string())))
                });
                drop(
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await,
                );
            });
        }
    });
    let request = |method: &str| {
        Request::builder()
            .method(method)
            .uri("/")
            .header("host", "sink.test")
            .body(web::full(""))
            .unwrap()
    };

    let plain = host
        .pod("plain", sandbox(1, tls(&[TlsMode::Originate])))
        .await;
    let secure = host
        .pod("secure", sandbox(2, tls(&[TlsMode::Intercept])))
        .await;
    let opaque = host.pod("opaque", sandbox(3, tls(&[]))).await;
    let modes = [TlsMode::Originate, TlsMode::Intercept];
    let both = host.pod("both", sandbox(4, tls(&modes))).await;
    for app in [&plain, &secure, &both] {
        app.taint(SECRET);
    }
    let connector = tokio_rustls::TlsConnector::from(authority.client());
    let start = async |app: &App| {
        connector
            .connect(
                "sink.test".try_into().unwrap(),
                app.dial(external.at(443)).unwrap(),
            )
            .await
    };
    let mut clients = Vec::new();
    for app in [&plain, &both] {
        clients.push(http1(app.dial(external.at(443)).unwrap()).await);
    }
    for app in [&secure, &both] {
        let io = TokioIo::new(start(app).await.unwrap());
        let (http, connection) = http1::handshake(io).await.unwrap();
        tokio::spawn(connection);
        clients.push(http);
    }
    for http in &mut clients {
        assert_eq!(
            text(send(http, request("GET")).await).await,
            (StatusCode::OK, "GET".into())
        );
        assert_eq!(
            text(send(http, request("POST")).await).await.0,
            StatusCode::FORBIDDEN
        );
        // Some frameworks use the method in this header, and remove a byte that is not text.
        let mut overridden = request("GET");
        let value = HeaderValue::from_bytes(b"POST\xa0").unwrap();
        overridden
            .headers_mut()
            .insert("x-http-method-override", value);
        assert_eq!(
            text(send(http, overridden).await).await.0,
            StatusCode::FORBIDDEN
        );
    }

    // The proxy cannot see the method, so each condition applies.
    start(&opaque).await.unwrap();
    opaque.taint(SECRET);
    assert!(start(&opaque).await.is_err());
}
