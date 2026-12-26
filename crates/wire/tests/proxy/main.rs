//! The proxy with the real eBPF programs, network namespaces, and cgroups of one node. The tests need
//! root and Go: `cargo test -p wire --test proxy -- --ignored`.
#![cfg(target_os = "linux")]

mod benchmark;
mod connections;
mod credentials;
mod lifecycle;
mod messages;
mod node;
mod tls;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use lattice::proto::event::Kind;
use lattice::proto::node_report::Report;
use lattice::{FLOW_HEADER, Label};
use node::{App, SECRET, TestNode, sandbox, target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use wire::web::{self, Body};

const PII: Label = Label {
    compartments: 1,
    ..Label::BOTTOM
};

/// Serves HTTP/1.1 and HTTP/2.
fn serve<F>(listener: TcpListener, handle: impl Fn(Request<Incoming>) -> F + Clone + Send + 'static)
where
    F: Future<Output = Response<Body>> + Send + 'static,
{
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let handle = handle.clone();
            let service = service_fn(move |request| {
                let response = handle(request);
                async { Ok::<_, Infallible>(response.await) }
            });
            let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
            tokio::spawn(async move {
                drop(
                    builder
                        .serve_connection_with_upgrades(TokioIo::new(stream), service)
                        .await,
                )
            });
        }
    });
}

/// Serves HTTP in TLS.
fn serve_tls<F>(
    listener: TcpListener,
    config: rustls::ServerConfig,
    handle: impl Fn(Request<Incoming>) -> F + Clone + Send + 'static,
) where
    F: Future<Output = Response<Body>> + Send + 'static,
{
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (acceptor, handle) = (acceptor.clone(), handle.clone());
            tokio::spawn(async move {
                let Ok(stream) = acceptor.accept(stream).await else {
                    return;
                };
                let service = service_fn(move |request| {
                    let response = handle(request);
                    async { Ok::<_, Infallible>(response.await) }
                });
                let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                let served = builder.serve_connection_with_upgrades(TokioIo::new(stream), service);
                drop(served.await);
            });
        }
    });
}

async fn http1(
    stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
) -> http1::SendRequest<Body> {
    let (sender, connection) = http1::handshake(TokioIo::new(stream)).await.unwrap();
    tokio::spawn(connection.with_upgrades());
    sender
}

async fn http2(stream: TcpStream) -> http2::SendRequest<Body> {
    let (sender, connection) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(connection);
    sender
}

/// A body that the test sends in parts.
fn channel() -> (mpsc::Sender<Frame<Bytes>>, Body) {
    let (sender, receiver) = mpsc::channel(1);
    let frames =
        tokio_stream::StreamExt::map(tokio_stream::wrappers::ReceiverStream::new(receiver), Ok);
    (sender, StreamBody::new(frames).boxed_unsync())
}

fn get(path: &str) -> Request<Body> {
    Request::get(path)
        .header("host", "server.test")
        .body(web::full(""))
        .unwrap()
}

/// Sends a request when the connection is ready for it.
async fn send(http: &mut http1::SendRequest<Body>, request: Request<Body>) -> Response<Incoming> {
    http.ready().await.unwrap();
    http.send_request(request).await.unwrap()
}

async fn text(response: Response<Incoming>) -> (StatusCode, String) {
    let status = response.status();
    (
        status,
        String::from_utf8(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap(),
    )
}

/// Sends `data` and waits for `want`.
async fn exchange(from: &mut TcpStream, to: &mut TcpStream, data: &str) {
    from.write_all(data.as_bytes()).await.unwrap();
    let mut got = vec![0; data.len()];
    to.read_exact(&mut got).await.unwrap();
    assert_eq!(got, data.as_bytes());
}

/// Sends the first byte on a new connection, which starts the connection to the server.
async fn open(mut client: TcpStream, listener: &TcpListener) -> (TcpStream, TcpStream) {
    client.write_all(b"\0").await.unwrap();
    let accepted = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await;
    let (mut server, _) = accepted.expect("the server gets no connection").unwrap();
    assert_eq!(server.read_u8().await.unwrap(), 0);
    (client, server)
}

fn only(app: &App) -> Vec<node::Target> {
    vec![target(Box::leak(app.ip.to_string().into_boxed_str()), 0)]
}

/// Waits until the other side closed or reset the connection.
async fn closed(stream: &mut TcpStream) -> bool {
    let end = tokio::time::timeout(Duration::from_secs(5), stream.read_u8()).await;
    end.expect("the connection is open").is_err()
}

/// Reports whether the proxy resets a new connection. The reset can come before `connect` returns.
async fn is_reset(app: &App, to: SocketAddr) -> bool {
    match app.dial(to) {
        Ok(mut stream) => closed(&mut stream).await,
        Err(error) => error.to_string().contains("reset"),
    }
}

async fn violation(host: &TestNode) -> lattice::proto::Event {
    host.report(|r| match r {
        Report::Event(e) if e.kind() == Kind::Violation => Some(e),
        _ => None,
    })
    .await
}

/// The reserved headers that a server received.
fn reserved(headers: &HeaderMap) -> Vec<String> {
    headers
        .keys()
        .map(|n| n.as_str().to_owned())
        .filter(|n| n.contains("rhodamine"))
        .collect()
}

/// Sends a request to `to`, which `server` serves. The server is not governed. Returns the envelope
/// that it received.
async fn capture(
    server: &App,
    to: SocketAddr,
    client: &App,
    request: Request<Body>,
) -> HeaderValue {
    let (sender, mut captured) = mpsc::channel(1);
    serve(server.listen(8080), move |request| {
        let sender = sender.clone();
        async move {
            sender
                .send(request.headers()[FLOW_HEADER].clone())
                .await
                .unwrap();
            Response::new(web::full(""))
        }
    });
    let mut http = http1(client.dial(to).unwrap()).await;
    assert_eq!(send(&mut http, request).await.status(), StatusCode::OK);
    captured.recv().await.unwrap()
}

async fn rejected(host: &TestNode) -> String {
    host.report(|r| match r {
        Report::Event(e) if e.kind() == Kind::EnvelopeRejected => Some(e.reason),
        _ => None,
    })
    .await
}

fn leases(id: u32, targets: Vec<node::Target>) -> lattice::proto::PolicySet {
    node::policy(id, lattice::proto::Granularity::Lease, targets)
}
