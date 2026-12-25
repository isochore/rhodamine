//! HTTP parts that both directions use.

use std::error::Error as _;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;
use std::{io, mem};

use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::request;
use http::uri::{Authority, Scheme};
use http::{Method, Request, Response, StatusCode, Uri, Version};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper::rt::Executor as _;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use lattice::proto::FlowEnvelope;
use lattice::{FLOW_HEADER, Label, encode_header};
use tokio::sync::Mutex;
use tokio::time::timeout;
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::jsonrpc::TooMany;
use crate::node::{Node, log_failure};
use crate::pod::{Pod, Reservation};
use crate::policy::Violation;
use crate::relay::{Io, is_denied};
use crate::sync::lock;
use crate::tls::Channel;

/// A body that an adapter must change stays in memory up to this size.
pub const MAX_BODY: usize = 4 << 20;
/// The parser of a larger body would stop the other tasks of its thread for more than a millisecond.
const LARGE_BODY: usize = 64 << 10;
const MAX_HEADERS: usize = 64 << 10;
const MAX_STREAMS: u32 = 1024;
/// The HTTP/2 flow-control windows, which limit the data that waits in the proxy.
const STREAM_WINDOW: u32 = 256 << 10;
const CONNECTION_WINDOW: u32 = 1 << 20;
/// The buffers of one HTTP/2 stream on both sides.
const STREAM: usize = STREAM_WINDOW as usize + MAX_SEND + MAX_HEADERS;
const MAX_SEND: usize = 64 << 10;
const HEADER_TIMEOUT: Duration = Duration::from_secs(60);
/// A connection writes its last data before it closes, and a server that does not read could block it
/// for all time.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(10);

/// The header that gives the address of a declassifier to the application.
pub const DECLASSIFIER_HEADER: &str = "x-rhodamine-declassifier-uri";

const LABEL: Problem = Problem::new(
    StatusCode::FORBIDDEN,
    "a guard does not accept the label of the data",
);

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Any message body.
pub type Body = UnsyncBoxBody<Bytes, BoxError>;

/// A response that the proxy makes, as `application/problem+json` (RFC 9457).
#[derive(Debug)]
pub struct Problem {
    pub status: StatusCode,
    /// A fixed text. The response and the events must not repeat the request.
    pub detail: &'static str,
    /// The names of the guards.
    pub guards: Vec<String>,
    /// The value of [`DECLASSIFIER_HEADER`].
    pub declassifier: Option<String>,
}

impl Problem {
    /// Makes a problem without guards.
    pub const fn new(status: StatusCode, detail: &'static str) -> Self {
        Self {
            status,
            detail,
            guards: Vec::new(),
            declassifier: None,
        }
    }

    /// A guard does not accept the request.
    pub fn denied(violation: &Violation) -> Self {
        let detail = if violation.is_closed() {
            "a guard with a credential does not accept this host, this method, or a key in the query"
        } else {
            LABEL.detail
        };
        Self {
            guards: violation.names(),
            ..Self::new(StatusCode::FORBIDDEN, detail)
        }
    }

    /// The other side cannot be used. The log has the reason.
    pub fn gateway(pod: &Pod, error: &io::Error) -> Self {
        tracing::debug!(pod = pod.name, kind = ?error.kind(), "upstream failed");
        if error.kind() == io::ErrorKind::QuotaExceeded {
            return BUSY;
        }
        Self::new(StatusCode::BAD_GATEWAY, "the upstream is not available")
    }

    /// A failure in the proxy, or a guard that stopped the data. The request fails closed.
    pub fn internal(pod: &Pod, error: &io::Error) -> Self {
        if is_denied(error) {
            return LABEL;
        }
        log_failure(&pod.name, error, "request not checked");
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "the proxy cannot check the request",
        )
    }

    /// The proxy did not accept a message. The problem is `self` if the reason is not the size or a
    /// guard.
    pub fn or_cause(self, error: impl Into<anyhow::Error>) -> Self {
        let error = error.into();
        if error.is::<TooMany>() {
            return Self::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "the message has too many calls or events",
            );
        }
        match error.downcast_ref::<io::Error>() {
            Some(e) if is_denied(e) => LABEL,
            _ => self,
        }
    }

    fn response(self) -> Response<Body> {
        let title = self.status.canonical_reason().unwrap_or_default();
        let body = serde_json::json!({
            "type": "about:blank",
            "title": title,
            "status": self.status.as_u16(),
            "detail": self.detail,
            "guards": self.guards,
        });
        let mut response = Response::new(full(body.to_string()));
        *response.status_mut() = self.status;
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        if let Some(Ok(uri)) = self.declassifier.map(HeaderValue::try_from) {
            headers.insert(DECLASSIFIER_HEADER, uri);
        }
        response
    }
}

/// A complete body.
pub fn full(data: impl Into<Bytes>) -> Body {
    Full::new(data.into())
        .map_err(|e| match e {})
        .boxed_unsync()
}

/// A body from hyper.
pub fn stream(body: Incoming) -> Body {
    body.map_err(BoxError::from).boxed_unsync()
}

/// Data that holds its part of the memory limit.
struct Held(Vec<u8>, Reservation);

impl AsRef<[u8]> for Held {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Makes the data of a body, and takes its part of the memory limit.
pub fn held(node: &Arc<Node>, pod: &Pod, data: Vec<u8>) -> io::Result<Bytes> {
    let memory = pod.reserve(node, data.capacity())?;
    Ok(Bytes::from_owner(Held(data, memory)))
}

/// Runs a parser. If the body is large, a different thread continues with the other tasks.
pub fn parse<T>(body: &[u8], parser: impl FnOnce() -> T) -> T {
    if body.len() > LARGE_BODY {
        tokio::task::block_in_place(parser)
    } else {
        parser()
    }
}

/// Reads a body up to [`MAX_BODY`]. A larger body comes back as a stream with the same data.
pub async fn collect(
    node: &Arc<Node>,
    pod: &Pod,
    mut body: Body,
) -> Result<Result<Bytes, Body>, BoxError> {
    let mut held = Held(Vec::new(), pod.reserve(node, 0)?);
    while let Some(frame) = body.frame().await.transpose()? {
        let whole = match frame.into_data() {
            Ok(chunk) if held.0.len() + chunk.len() <= MAX_BODY => {
                // A vector that grows can have two times the size of its data.
                held.1.resize(2 * (held.0.len() + chunk.len()))?;
                held.0.extend_from_slice(&chunk);
                continue;
            }
            Ok(chunk) => Frame::data(chunk),
            Err(trailers) => trailers,
        };
        let start = [Frame::data(Bytes::from_owner(held)), whole];
        return Ok(Err(Chained {
            start: start.into_iter(),
            rest: body,
        }
        .boxed_unsync()));
    }
    Ok(Ok(Bytes::from_owner(held)))
}

/// Frames that were read before, and then the rest of the body.
struct Chained {
    start: std::array::IntoIter<Frame<Bytes>, 2>,
    rest: Body,
}

impl HttpBody for Chained {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        match self.start.next() {
            Some(frame) => Poll::Ready(Some(Ok(frame))),
            None => Pin::new(&mut self.rest).poll_frame(cx),
        }
    }
}

/// A body with a check before each frame.
struct Checked<C> {
    body: Body,
    check: C,
}

/// Adds a check to a body, which can return an error to reset the message. The check lives until the
/// body ends.
pub fn checked<C: FnMut() -> io::Result<()> + Send + Unpin + 'static>(
    body: Body,
    check: C,
) -> Body {
    Checked { body, check }.boxed_unsync()
}

impl<C: FnMut() -> io::Result<()> + Unpin> HttpBody for Checked<C> {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let mut frame = ready!(Pin::new(&mut self.body).poll_frame(cx));
        if let Some(Ok(frame)) = &mut frame {
            (self.check)()?;
            if let Some(trailers) = frame.trailers_mut() {
                take_reserved(trailers, []);
            }
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// Changes the trailers of a body.
pub fn with_trailers(body: Body, mut change: impl FnMut(&mut HeaderMap) + Send + 'static) -> Body {
    let change = move |mut frame: Frame<Bytes>| {
        if let Some(trailers) = frame.trailers_mut() {
            change(trailers);
        }
        frame
    };
    body.map_frame(change).boxed_unsync()
}

/// A body with a check of its data. See [`examined`].
struct Examined<C> {
    /// Absent after its end.
    body: Option<Body>,
    check: C,
    held: Option<Frame<Bytes>>,
}

/// Adds a check of the data to a body. The check gets each part before the peer, and gets `None` at the
/// end. The last data waits for this end, because a peer that knows the length does not wait.
pub fn examined<C>(body: Body, check: C) -> Body
where
    C: FnMut(Option<&[u8]>) -> io::Result<()> + Send + Unpin + 'static,
{
    Examined {
        body: Some(body),
        check,
        held: None,
    }
    .boxed_unsync()
}

impl<C: FnMut(Option<&[u8]>) -> io::Result<()> + Unpin> HttpBody for Examined<C> {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        loop {
            let Some(body) = &mut self.body else {
                return Poll::Ready(None);
            };
            let next = ready!(Pin::new(body).poll_frame(cx)?);
            match next.as_ref().and_then(Frame::data_ref) {
                // This frame would release the last data.
                Some(data) if data.is_empty() => continue,
                Some(data) => (self.check)(Some(data))?,
                None if self.held.as_ref().is_some_and(Frame::is_data) => (self.check)(None)?,
                None => {}
            }
            if next.is_none() {
                self.body = None;
            }
            let held = mem::replace(&mut self.held, next);
            if held.is_some() || self.body.is_none() {
                return Poll::Ready(held.map(Ok));
            }
        }
    }
}

/// Removes all `x-rhodamine-*` headers, and gives the ones with these names. The values of a repeated
/// header become one list, so more than one envelope is not a valid envelope.
pub fn take_reserved<const N: usize>(
    headers: &mut HeaderMap,
    names: [&str; N],
) -> [Option<HeaderValue>; N] {
    let taken = names.map(|name| {
        let values = headers.get_all(name).iter().map(HeaderValue::as_bytes);
        let values: Vec<_> = values.collect();
        let list = HeaderValue::from_bytes(&values.join(&b", "[..])).ok();
        list.filter(|_| !values.is_empty())
    });
    remove_headers(headers, lattice::is_reserved);
    taken
}

/// Removes the headers whose name satisfies `is_removed`.
pub fn remove_headers(headers: &mut HeaderMap, is_removed: impl Fn(&str) -> bool) {
    let names = headers.keys().filter(|n| is_removed(n.as_str()));
    for name in names.cloned().collect::<Vec<_>>() {
        headers.remove(name);
    }
}

/// Removes the headers that belong to one connection. Returns true for a request that changes the
/// connection to a different protocol.
pub fn end_connection_headers(headers: &mut HeaderMap) -> bool {
    let listed: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| name.trim().parse().ok())
        .collect();
    // This proxy continues with HTTP/1.1 when a client offers cleartext HTTP/2.
    let is_h2c = |p: &HeaderValue| {
        let mut items = p.as_bytes().split(|b| *b == b',');
        items.any(|item| item.trim_ascii().eq_ignore_ascii_case(b"h2c"))
    };
    let upgrade = headers
        .remove(header::UPGRADE)
        .filter(|p| listed.contains(&header::UPGRADE) && !is_h2c(p));
    let trailers = headers
        .get(header::TE)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"trailers"));
    for name in listed {
        if name != header::HOST && name != header::CONTENT_LENGTH {
            headers.remove(name);
        }
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "te",
        "transfer-encoding",
        "http2-settings",
    ] {
        headers.remove(name);
    }
    if trailers {
        headers.insert(header::TE, HeaderValue::from_static("trailers"));
    }
    let Some(protocol) = upgrade else {
        return false;
    };
    headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    headers.insert(header::UPGRADE, protocol);
    true
}

/// The parts of a request that an envelope binds.
pub struct Target {
    pub method: Method,
    pub authority: String,
    pub path: String,
}

impl Target {
    /// Reads the target of a request, and makes `Host` equal to it (RFC 9112 section 3.2.2).
    pub fn new(head: &mut request::Parts) -> Result<Self, Problem> {
        let mut hosts = head.headers.get_all(header::HOST).iter();
        let host = match (hosts.next(), hosts.next()) {
            (host, None) => host
                .map(HeaderValue::to_str)
                .transpose()
                .map_err(|_| BAD_HOST)?,
            _ => return Err(BAD_HOST),
        };
        let authority = head
            .uri
            .authority()
            .map(Authority::as_str)
            .or(host)
            .unwrap_or_default()
            .to_owned();
        let is_http = |scheme: &Scheme| *scheme == Scheme::HTTP || *scheme == Scheme::HTTPS;
        if authority.contains('@') || !head.uri.scheme().is_none_or(is_http) {
            return Err(BAD_HOST);
        }
        if let Some(host) = head.headers.get_mut(header::HOST) {
            *host = HeaderValue::from_str(&authority).map_err(|_| BAD_HOST)?;
        }
        let path = head
            .uri
            .path_and_query()
            .map_or("", |p| p.as_str())
            .to_owned();
        Ok(Self {
            method: head.method.clone(),
            authority,
            path,
        })
    }

    /// The host name without the port.
    pub fn host(&self) -> Option<String> {
        self.authority
            .parse::<Authority>()
            .ok()
            .map(|a| a.host().trim_matches(['[', ']']).to_owned())
    }

    /// The binding of a live envelope.
    pub fn binding(&self) -> [u8; 32] {
        lattice::http_binding(self.method.as_str(), &self.authority, &self.path)
    }
}

/// The pod has no memory for the message.
pub const BUSY: Problem = Problem::new(
    StatusCode::SERVICE_UNAVAILABLE,
    "the pod is at its memory limit",
);
/// The body ended before its last byte.
pub const INCOMPLETE: Problem = Problem::new(
    StatusCode::BAD_REQUEST,
    "the body of the request is not complete",
);
const BAD_HOST: Problem = Problem::new(
    StatusCode::BAD_REQUEST,
    "the target or the host of the request is not valid",
);

/// The headers in the form that the parsers of [`lattice`] read.
pub fn pairs(headers: &HeaderMap) -> impl Iterator<Item = (&str, &[u8])> {
    let headers = headers.iter();
    headers.map(|(name, value)| (name.as_str(), value.as_bytes()))
}

/// Reports whether the content type is JSON without a content encoding.
pub fn is_json(headers: &HeaderMap) -> bool {
    media_type(headers).is_some_and(|t| t == "application/json")
        && !headers.contains_key(header::CONTENT_ENCODING)
}

/// Reports whether the message has server-sent events without a content encoding.
pub fn is_event_stream(headers: &HeaderMap) -> bool {
    media_type(headers).is_some_and(|t| t == "text/event-stream")
        && !headers.contains_key(header::CONTENT_ENCODING)
}

/// The media type in lowercase. The parameters can have bytes that are not ASCII.
pub fn media_type(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::CONTENT_TYPE)?.as_bytes();
    let essence = value.split(|byte| *byte == b';').next()?;
    let essence = std::str::from_utf8(essence).ok()?;
    Some(essence.trim().to_ascii_lowercase())
}

/// Sets the length of a body that the proxy changed.
pub fn set_length(headers: &mut HeaderMap, length: usize) {
    headers.remove(header::TRAILER);
    headers.insert(header::CONTENT_LENGTH, length.into());
}

/// Sets the header with an envelope.
pub fn set_envelope(headers: &mut HeaderMap, value: String) -> io::Result<()> {
    let value = HeaderValue::from_maybe_shared(Bytes::from(value)).map_err(io::Error::other)?;
    headers.insert(FLOW_HEADER, value);
    Ok(())
}

/// Runs the tasks of a connection as tasks of a pod, so that they stop with the pod.
#[derive(Clone)]
struct Executor {
    pod: Arc<Pod>,
    /// Nothing uses the connection.
    unused: CancellationToken,
    /// The memory of a connection to a server.
    memory: Option<Arc<Reservation>>,
}

impl<F: Future<Output: Send> + Send + 'static> hyper::rt::Executor<F> for Executor {
    fn execute(&self, task: F) {
        let (unused, memory) = (self.unused.clone(), self.memory.clone());
        self.pod.spawn(async move {
            // The block gets only the values that it names.
            let _memory = memory;
            let mut task = pin!(task);
            tokio::select! {
                _ = task.as_mut() => {}
                () = unused.cancelled() => drop(timeout(CLOSE_TIMEOUT, task).await),
            }
        });
    }
}

/// Without this, HTTP/1.1 copies a body into its own buffer, and the reservation of the body ends.
const WRITEV: bool = true;

/// Serves HTTP/1.1 and HTTP/2 on a connection until it ends. After `drain`, it completes only the open
/// requests.
pub async fn serve<H, F>(
    node: &Arc<Node>,
    pod: &Arc<Pod>,
    io: Io,
    drain: &CancellationToken,
    handle: H,
) where
    H: Fn(Request<Incoming>) -> F + Clone + Send + 'static,
    F: Future<Output = Result<Response<Body>, Problem>> + Send + 'static,
{
    let mut builder = auto::Builder::new(Executor {
        pod: pod.clone(),
        unused: CancellationToken::new(),
        memory: None,
    });
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .max_buf_size(MAX_HEADERS)
        .writev(WRITEV);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_header_list_size(MAX_HEADERS as u32)
        .max_concurrent_streams(MAX_STREAMS)
        .initial_stream_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .max_send_buf_size(MAX_SEND);
    let (state, owner) = (node.clone(), pod.clone());
    let service = service_fn(move |request: Request<Incoming>| {
        // The connection already has the memory for one request at a time.
        let streams = if request.version() == Version::HTTP_2 {
            STREAM
        } else {
            0
        };
        let reserved = owner.reserve(&state, streams).map_err(|_| BUSY);
        let response = handle(request);
        async {
            let response = async {
                let reserved = reserved?;
                let hold = move || {
                    let _reserved = &reserved;
                    Ok(())
                };
                Ok(response.await?.map(|body| checked(body, hold)))
            };
            Ok::<_, std::convert::Infallible>(response.await.unwrap_or_else(Problem::response))
        }
    });
    let connection = builder.serve_connection_with_upgrades(TokioIo::new(io), service);
    let mut connection = std::pin::pin!(connection);
    let result = tokio::select! {
        result = connection.as_mut() => result,
        () = drain.cancelled() => {
            connection.as_mut().graceful_shutdown();
            connection.await
        }
    };
    if result.is_err() {
        // The error of a client can quote its input.
        tracing::debug!(pod = pod.name, "HTTP connection ended with an error");
    }
}

/// The protection of the data on the way to the server.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Security {
    /// The proxy adds no TLS for the server. The TLS mode `Originate` does not permit this.
    #[default]
    Plain,
    /// The client started TLS, and the proxy does not read the data.
    Client,
    /// The proxy starts TLS with this host.
    Proxy(String),
    /// The server is a governed pod with this workload ID, and the tunnel is necessary.
    Tunnel(String),
}

/// How to open an upstream connection.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Dial {
    /// The protocol is not HTTP.
    pub opaque: bool,
    pub h2: bool,
    pub security: Security,
}

impl Dial {
    /// The host for TLS that the proxy starts.
    pub fn tls(&self) -> Option<&str> {
        match &self.security {
            Security::Proxy(host) => Some(host),
            _ => None,
        }
    }
}

/// An open stream to a server.
pub struct Server {
    pub io: Io,
    pub h2: bool,
    /// The tunnel that carries the stream. Its label can rise after the envelope of a message.
    pub channel: Option<Arc<Channel>>,
    /// The stream opened for this request. The server can close an older one at any time.
    pub fresh: bool,
}

/// The check before an endpoint gets data of the pod. It learns whether a tunnel carries the data, and
/// it gives the label of the data.
pub type Start<'a> = &'a mut (dyn FnMut(bool) -> io::Result<Label> + Send);
/// A connection that opens.
pub type Opening<'a> = Pin<Box<dyn Future<Output = io::Result<Server>> + Send + 'a>>;
type Dialer = Box<dyn for<'a> Fn(&'a Dial, Start<'a>) -> Opening<'a> + Send + Sync>;

/// A connection closes after its last user.
type User = Arc<DropGuard>;

#[derive(Clone)]
struct Http2 {
    sender: http2::SendRequest<Body>,
    user: User,
    channel: Option<Arc<Channel>>,
}

enum Sender {
    H1(http1::SendRequest<Body>),
    H2(http2::SendRequest<Body>),
}

/// A connection for one request.
pub struct Connection {
    sender: Sender,
    user: User,
    channel: Option<Arc<Channel>>,
    fresh: bool,
}

/// The body of a response, which keeps its connection.
struct Answer {
    body: Incoming,
    ended: bool,
    connection: Option<(Dial, Connection)>,
    free: Free,
}

impl HttpBody for Answer {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let frame = ready!(Pin::new(&mut self.body).poll_frame(cx));
        self.ended = frame.is_none();
        Poll::Ready(frame.map(|f| f.map_err(BoxError::from)))
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

impl Drop for Answer {
    fn drop(&mut self) {
        let is_complete = self.ended || self.body.is_end_stream();
        if let Some((
            _,
            Connection {
                sender: Sender::H1(_),
                ..
            },
        )) = &self.connection
            && is_complete
        {
            *lock(&self.free) = self.connection.take();
        }
    }
}

/// The HTTP/1.1 connection for the next request, if one is left. Each stream of an HTTP/2 client has
/// its own connection until its response ends.
type Free = Arc<std::sync::Mutex<Option<(Dial, Connection)>>>;

/// The upstream connections of one downstream connection. Different clients never share one, so the
/// label of a connection belongs to one client.
pub struct Upstream {
    node: Arc<Node>,
    pod: Arc<Pod>,
    dialer: Dialer,
    /// The connection that all requests share. It is `None` if the server has only HTTP/1.1.
    current: Mutex<Option<(Dial, Option<Http2>)>>,
    free: Free,
}

impl Upstream {
    /// Makes an upstream that opens its connection for the first request.
    pub fn new(
        node: Arc<Node>,
        pod: Arc<Pod>,
        dial: impl for<'a> Fn(&'a Dial, Start<'a>) -> Opening<'a> + Send + Sync + 'static,
    ) -> Self {
        Self {
            node,
            pod,
            dialer: Box::new(dial),
            current: Mutex::default(),
            free: Free::default(),
        }
    }

    async fn connect(&self, dial: &Dial, start: Start<'_>) -> io::Result<Connection> {
        let memory = self.pod.admit(&self.node)?;
        let Server {
            io,
            h2,
            channel,
            fresh,
        } = (self.dialer)(dial, start).await?;
        let io = TokioIo::new(io);
        let unused = CancellationToken::new();
        let user = Arc::new(unused.clone().drop_guard());
        let executor = Executor {
            pod: self.pod.clone(),
            unused,
            memory: Some(Arc::new(memory)),
        };
        let sender = if h2 {
            let mut builder = http2::Builder::new(executor.clone());
            builder
                .timer(TokioTimer::new())
                .initial_stream_window_size(STREAM_WINDOW)
                .initial_connection_window_size(CONNECTION_WINDOW)
                .max_header_list_size(MAX_HEADERS as u32)
                .max_send_buf_size(MAX_SEND);
            let (sender, connection) = builder.handshake(io).await.map_err(io::Error::other)?;
            executor.execute(connection);
            Sender::H2(sender)
        } else {
            let handshake = http1::Builder::new()
                .max_buf_size(MAX_HEADERS)
                .writev(WRITEV)
                .handshake(io);
            let (sender, connection) = handshake.await.map_err(io::Error::other)?;
            executor.execute(connection.with_upgrades());
            Sender::H1(sender)
        };
        Ok(Connection {
            sender,
            user,
            channel,
            fresh,
        })
    }

    /// Finds a connection for one request, or opens one. `start` comes before each endpoint gets
    /// the host of the request in a TLS handshake.
    pub async fn prepare(&self, dial: &Dial, start: Start<'_>) -> io::Result<Connection> {
        let mut current = self.current.lock().await;
        match current.as_ref().filter(|(known, _)| known == dial) {
            Some((_, Some(shared))) => {
                let Http2 {
                    mut sender,
                    user,
                    channel,
                } = shared.clone();
                if sender.ready().await.is_ok() {
                    let sender = Sender::H2(sender);
                    return Ok(Connection {
                        sender,
                        user,
                        channel,
                        fresh: false,
                    });
                }
            }
            Some((_, None)) => {
                drop(current);
                let free = lock(&self.free).take();
                if let Some((_, mut connection)) = free.filter(|(known, _)| known == dial)
                    && let Sender::H1(sender) = &mut connection.sender
                    // The streams of an HTTP/2 client are independent, so they do not wait here.
                    && (sender.is_ready() || !dial.h2 && sender.ready().await.is_ok())
                {
                    return Ok(connection);
                }
                return self.connect(dial, start).await;
            }
            None => {}
        }
        let connection = self.connect(dial, start).await?;
        let shared = match &connection.sender {
            Sender::H1(_) => None,
            Sender::H2(sender) => Some(Http2 {
                sender: sender.clone(),
                user: connection.user.clone(),
                channel: connection.channel.clone(),
            }),
        };
        *current = Some((dial.clone(), shared));
        Ok(connection)
    }

    /// Sends a request. If a reused connection closed before it took the request, this sends the
    /// request again on a different connection. That one can have a different endpoint, so `start`
    /// comes before each connection takes the request, and `envelope` gets the authentication for it.
    /// Returns the tunnel that authenticates the envelope of the response too.
    pub async fn send(
        &self,
        dial: &Dial,
        mut connection: Connection,
        mut request: Request<Body>,
        mut envelope: Option<FlowEnvelope>,
        start: Start<'_>,
    ) -> io::Result<(Response<Body>, Option<Arc<Channel>>)> {
        loop {
            start(connection.channel.is_some())?;
            // TLS in a tunnel ends at the server, which does not have the keys of the tunnel.
            let channel = connection.channel.clone().filter(|_| dial.tls().is_none());
            if let Some(envelope) = &mut envelope {
                self.node.seal(envelope, channel.as_deref())?;
                set_envelope(request.headers_mut(), encode_header(envelope))?;
            }
            let is_h2 = matches!(connection.sender, Sender::H2(_));
            set_version(&mut request, is_h2, dial.tls().is_some())?;
            let result = match &mut connection.sender {
                Sender::H1(sender) => sender.try_send_request(request).await,
                Sender::H2(sender) => sender.try_send_request(request).await,
            };
            match result {
                Ok(response) => {
                    connection.fresh = false;
                    let response = response.map(|body| {
                        Answer {
                            body,
                            ended: false,
                            connection: Some((dial.clone(), connection)),
                            free: self.free.clone(),
                        }
                        .boxed_unsync()
                    });
                    return Ok((response, channel));
                }
                Err(mut error) => match error.take_message() {
                    Some(message) if !connection.fresh => request = message,
                    _ => return Err(cause(&error.into_error())),
                },
            }
            connection = self.prepare(dial, start).await?;
        }
    }
}

/// Changes the target of a request to the form of the HTTP version.
fn set_version(request: &mut Request<Body>, h2: bool, tls: bool) -> io::Result<()> {
    let from_h2 = request.version() == Version::HTTP_2;
    *request.version_mut() = if h2 {
        Version::HTTP_2
    } else {
        Version::HTTP_11
    };
    if from_h2 == h2 && !h2 || request.method() == Method::CONNECT {
        return Ok(());
    }
    let invalid = || io::Error::from(io::ErrorKind::InvalidInput);
    let mut uri = std::mem::take(request.uri_mut()).into_parts();
    if h2 {
        let host = request
            .headers()
            .get(header::HOST)
            .and_then(|h| Authority::try_from(h.as_bytes()).ok());
        uri.authority = uri.authority.or(host);
        uri.scheme = Some(if tls { Scheme::HTTPS } else { Scheme::HTTP });
    } else {
        uri.scheme = None;
        if let Some(authority) = uri.authority.take() {
            let host = HeaderValue::from_str(authority.as_str()).map_err(|_| invalid())?;
            request.headers_mut().insert(header::HOST, host);
        }
    }
    *request.uri_mut() = Uri::from_parts(uri).map_err(|_| invalid())?;
    Ok(())
}

/// Finds the error of a body check in an error of hyper.
fn cause(error: &hyper::Error) -> io::Error {
    let mut source = error.source();
    while let Some(inner) = source {
        if let Some(io) = inner.downcast_ref::<io::Error>()
            && io.kind() == io::ErrorKind::PermissionDenied
        {
            return io::ErrorKind::PermissionDenied.into();
        }
        source = inner.source();
    }
    let timeout = if error.is_timeout() {
        io::ErrorKind::TimedOut
    } else {
        io::ErrorKind::ConnectionReset
    };
    timeout.into()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use http_body_util::StreamBody;
    use lattice::proto::{PublicKey, Usage};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::sync::write;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        pairs
            .iter()
            .map(|(n, v)| (HeaderName::from_static(n), HeaderValue::from_static(v)))
            .collect()
    }

    #[test]
    fn reserved_headers_go_away() {
        let mut h = headers(&[
            ("x-rhodamine-flow-bin", "forged"),
            ("x-rhodamine-lease", "a"),
            ("x-rhodamine-lease", "b"),
            ("x-rhodamine-other", "c"),
            ("x_rhodamine_label_workload", "c"),
            ("accept", "d"),
        ]);
        let names = [
            "x-rhodamine-flow-bin",
            "x-rhodamine-lease",
            "x-rhodamine-none",
        ];
        let [flow, lease, none] = take_reserved(&mut h, names);
        assert_eq!(flow.unwrap(), "forged");
        assert_eq!(lease.unwrap(), "a, b");
        assert!(none.is_none());
        assert_eq!(h.len(), 1);
    }

    #[tokio::test]
    async fn last_data_waits_for_the_end() {
        let data = |text: &'static str| Frame::data(Bytes::from_static(text.as_bytes()));
        let trailers = || Frame::trailers(headers(&[("a", "b")]));
        for (end, is_valid) in [
            (vec![], false),
            (vec![data("")], false),
            (vec![trailers()], false),
            (vec![data(""), trailers()], true),
        ] {
            let frames = [data("a"), data("b")].into_iter().chain(end).map(Ok);
            let frames = StreamBody::new(tokio_stream::iter(frames)).boxed_unsync();
            let check = move |part: Option<&[u8]>| match part {
                None if !is_valid => Err(io::ErrorKind::InvalidData.into()),
                _ => Ok(()),
            };
            let mut body = examined(frames, check);
            assert_eq!(
                body.frame().await.unwrap().unwrap().into_data().unwrap(),
                "a"
            );
            if !is_valid {
                assert!(body.frame().await.unwrap().is_err());
                continue;
            }
            let rest = body.collect().await.unwrap();
            assert!(rest.trailers().is_some());
            assert_eq!(rest.to_bytes(), "b");
        }
    }

    #[test]
    fn parameters_do_not_hide_a_media_type() {
        let value = HeaderValue::from_bytes(b"Application/JSON; a=\xff").unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_TYPE, value);
        assert!(is_json(&headers));
    }

    #[test]
    fn target_replaces_the_host() {
        for (uri, host, want) in [
            ("/a", Some("a.test"), Some("a.test")),
            ("/a", None, None),
            ("http://b.test:80/a", Some("a.test"), Some("b.test:80")),
            ("https://b.test/a", None, None),
        ] {
            let mut request = Request::get(uri);
            if let Some(host) = host {
                request = request.header(header::HOST, host);
            }
            let (mut head, ()) = request.body(()).unwrap().into_parts();
            let target = Target::new(&mut head).unwrap();
            let host = head.headers.get(header::HOST);
            assert_eq!(host.map(|h| h.to_str().unwrap()), want, "{uri}");
            assert_eq!(target.path, "/a");
        }
        for (uri, hosts) in [
            ("/a", &["user@a.test"][..]),
            ("/a", &["a.test", "a.test"]),
            ("http://user@b.test/a", &["b.test"]),
            ("other://b.test/a", &["b.test"]),
        ] {
            let mut request = Request::get(uri);
            for host in hosts {
                request = request.header(header::HOST, *host);
            }
            let (mut head, ()) = request.body(()).unwrap().into_parts();
            assert!(Target::new(&mut head).is_err(), "{uri} {hosts:?}");
        }
    }

    #[test]
    fn connection_headers_go_away() {
        let mut h = headers(&[
            ("connection", "close, x-custom, content-length, foo"),
            ("foo", "1"),
            ("x-custom", "2"),
            ("content-length", "3"),
            ("te", "trailers"),
            ("transfer-encoding", "chunked"),
        ]);
        assert!(!end_connection_headers(&mut h));
        assert_eq!(h, headers(&[("content-length", "3"), ("te", "trailers")]));

        let mut h = headers(&[("connection", "Upgrade"), ("upgrade", "websocket")]);
        assert!(end_connection_headers(&mut h));
        assert_eq!(
            h,
            headers(&[("connection", "upgrade"), ("upgrade", "websocket")])
        );

        for protocol in ["h2c", "H2C", "websocket, H2c"] {
            let mut h = headers(&[
                ("connection", "Upgrade, HTTP2-Settings"),
                ("upgrade", protocol),
                ("http2-settings", "x"),
            ]);
            assert!(!end_connection_headers(&mut h), "{protocol}");
            assert!(h.is_empty());
        }
    }

    impl crate::relay::Stream for tokio::io::DuplexStream {}

    #[tokio::test]
    async fn check_comes_before_a_different_connection() {
        let node = Node::for_test(MAX_BODY);
        let pod = Pod::new("pod/a".into(), Default::default(), None, node.pod_memory);
        let (accepted, mut servers) = tokio::sync::mpsc::unbounded_channel();
        let first = AtomicBool::new(true);
        let [tunnel, _] = Channel::pair("a");
        let upstream = Upstream::new(node, Arc::new(pod), move |_, _| {
            let (client, server) = tokio::io::duplex(1024);
            accepted.send(server).unwrap();
            let is_first = first.swap(false, Ordering::Relaxed);
            let channel = (!is_first).then(|| tunnel.clone());
            Box::pin(async move {
                Ok(Server {
                    io: Box::new(client),
                    h2: false,
                    channel,
                    fresh: true,
                })
            })
        });
        let (dial, mut pass) = (Dial::default(), |_| Ok(Label::BOTTOM));
        let request = || Request::get("/").body(full("")).unwrap();

        let connection = upstream.prepare(&dial, &mut pass).await.unwrap();
        let mut server = servers.recv().await.unwrap();
        let (response, _) = tokio::join!(
            upstream.send(&dial, connection, request(), None, &mut pass),
            async {
                server.read_u8().await.unwrap();
                let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
                server.write_all(answer).await.unwrap();
            }
        );
        assert_eq!(response.unwrap().0.status(), StatusCode::OK);

        let connection = upstream.prepare(&dial, &mut pass).await.unwrap();
        drop(server);
        let mut first_only = |framed: bool| match framed {
            true => Err(io::ErrorKind::PermissionDenied.into()),
            false => Ok(Label::BOTTOM),
        };
        let (response, sent) = tokio::join!(
            upstream.send(&dial, connection, request(), None, &mut first_only),
            async {
                let mut server = servers.recv().await.unwrap();
                server.read(&mut [0; 1]).await.unwrap()
            }
        );
        assert_eq!(sent, 0);
        assert_eq!(
            response.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[tokio::test]
    async fn envelope_belongs_to_the_connection_that_takes_the_request() {
        let node = Node::for_test(MAX_BODY);
        let key = node.keys.current(Usage::Live);
        let known = PublicKey {
            node: node.name.clone(),
            ..key.public.clone()
        };
        write(&node.store).verifier.set_key(&known).unwrap();
        let pod = Pod::new("pod/a".into(), Default::default(), None, node.pod_memory);
        let (pod, [client, server]) = (Arc::new(pod), Channel::pair(&node.name));
        let tls = Dial {
            security: Security::Proxy("a.test".to_owned()),
            ..Default::default()
        };
        for (dial, channels, is_signed) in [
            (Dial::default(), [Some(&client), None], [false, true]),
            (Dial::default(), [None, Some(&client)], [true, false]),
            (tls, [Some(&client), Some(&client)], [true, true]),
        ] {
            let (accepted, mut servers) = tokio::sync::mpsc::unbounded_channel();
            let channels = std::sync::Mutex::new(channels.map(|c| c.cloned()).into_iter());
            let upstream = Upstream::new(node.clone(), pod.clone(), move |_, _| {
                let (client, server) = tokio::io::duplex(4096);
                accepted.send(server).unwrap();
                let channel = lock(&channels).next().unwrap();
                Box::pin(async {
                    Ok(Server {
                        io: Box::new(client),
                        h2: false,
                        channel,
                        fresh: true,
                    })
                })
            });
            let (mut old, mut pass) = (None, |_| Ok(Label::BOTTOM));
            for is_signed in is_signed {
                let connection = upstream.prepare(&dial, &mut pass).await.unwrap();
                // The first connection closes before it takes the second request.
                drop(old.take());
                let envelope = node
                    .envelope(&pod, Usage::Live, Label::BOTTOM, [1; 32], None)
                    .unwrap();
                let request = Request::get("/").body(full("")).unwrap();
                let (sent, head) = tokio::join!(
                    upstream.send(&dial, connection, request, Some(envelope), &mut pass),
                    async {
                        let mut server = servers.recv().await.unwrap();
                        let mut head = Vec::new();
                        while !head.ends_with(b"\r\n\r\n") {
                            head.push(server.read_u8().await.unwrap());
                        }
                        let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
                        server.write_all(answer).await.unwrap();
                        old = Some(server);
                        String::from_utf8(head).unwrap()
                    }
                );
                assert_eq!(sent.unwrap().1.is_none(), is_signed);
                let value = head.split_once("x-rhodamine-flow-bin: ").unwrap().1;
                let value = value.split("\r\n").next().unwrap();
                let envelope = lattice::decode_header(value.as_bytes()).unwrap();
                let tunnel = (!is_signed).then_some(&*server);
                let got = node.verify(&envelope, Usage::Live, &[1; 32], tunnel);
                assert_eq!(got, Ok(Label::BOTTOM));
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn other_tasks_run_during_the_parser_of_a_large_body() {
        let (runs, wait) = std::sync::mpsc::channel();
        let request = tokio::spawn(async move {
            tokio::spawn(async move { runs.send(()).unwrap() });
            let body = vec![b' '; LARGE_BODY + 1];
            parse(&body, || wait.recv_timeout(Duration::from_secs(5)))
        });
        request.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn collect_keeps_a_large_body_and_stops_at_the_memory_limit() {
        let chunked = |size| {
            let chunk = Bytes::from(vec![7; 64 << 10]);
            let chunks = std::iter::repeat_n(chunk.clone(), size / chunk.len());
            StreamBody::new(tokio_stream::iter(chunks.map(|c| Ok(Frame::data(c))))).boxed_unsync()
        };
        let node = Node::for_test(4 * MAX_BODY);
        let pod = Pod::new("pod/a".into(), Default::default(), None, node.pod_memory);
        let rest = collect(&node, &pod, chunked(2 * MAX_BODY))
            .await
            .unwrap()
            .err()
            .unwrap();
        assert_eq!(rest.collect().await.unwrap().to_bytes().len(), 2 * MAX_BODY);

        let held = [
            collect(&node, &pod, chunked(MAX_BODY))
                .await
                .unwrap()
                .ok()
                .unwrap(),
            collect(&node, &pod, chunked(MAX_BODY))
                .await
                .unwrap()
                .ok()
                .unwrap(),
        ];
        assert!(collect(&node, &pod, chunked(64 << 10)).await.is_err());
        drop(held);
        assert_eq!(
            collect(&node, &pod, chunked(64 << 10))
                .await
                .unwrap()
                .ok()
                .unwrap(),
            vec![7; 64 << 10]
        );
    }
}
