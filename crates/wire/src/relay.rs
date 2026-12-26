//! Label and guard checks on the data of one connection or one message.

use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use lattice::proto::TlsMode;
use lattice::{Guard, Label};
use socket2::SockRef;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep_until, timeout};
use tokio_util::sync::{CancellationToken, DropGuard};
use tokio_util::task::task_tracker::TaskTrackerToken;

use crate::config::Store;
use crate::maps::{Flow, TCP};
use crate::node::{Description, Node};
use crate::outbound::SILENCE;
use crate::pod::{Connection, Pod, Subject};
use crate::policy::{Checks, Policy, Rules, Traffic, Violation};
use crate::sync::{lock, read};
use crate::tls::TUNNEL;

const COPY_BUFFER: usize = 64 << 10;
const MAX_FIRST_BYTES: usize = 64 << 10;
/// The time for the rest of a request line or a TLS ClientHello after its first byte.
const FIRST_BYTES_TIMEOUT: Duration = Duration::from_secs(10);

/// A byte stream.
pub trait Stream: AsyncRead + AsyncWrite + Send + Unpin {
    /// Makes the end of the stream an error for the peer, so that it does not accept partial data.
    fn abort(&mut self) {}
}

/// Any byte stream.
pub type Io = Box<dyn Stream>;

impl Stream for TcpStream {
    fn abort(&mut self) {
        // The connection closes in all cases. Without a reset, the peer sees a normal end.
        let _ = SockRef::from(&*self).set_linger(Some(Duration::ZERO));
    }
}

impl Stream for Io {
    fn abort(&mut self) {
        (**self).abort();
    }
}

impl<T: Stream> Stream for tokio_rustls::client::TlsStream<T> {
    fn abort(&mut self) {
        self.get_mut().0.abort();
    }
}

impl<T: Stream> Stream for tokio_rustls::server::TlsStream<T> {
    fn abort(&mut self) {
        self.get_mut().0.abort();
    }
}

impl Stream for hyper_util::rt::TokioIo<hyper::upgrade::Upgraded> {}

impl Stream for tokio::io::Empty {}

/// A stream that gives `prefix` first.
pub struct Prefixed {
    prefix: Bytes,
    io: Io,
}

impl Prefixed {
    /// Puts bytes back in front of a stream.
    pub fn boxed(prefix: impl Into<Bytes>, io: Io) -> Io {
        Box::new(Self {
            prefix: prefix.into(),
            io,
        })
    }
}

impl Stream for Prefixed {
    fn abort(&mut self) {
        self.io.abort();
    }
}

impl AsyncRead for Prefixed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.prefix.is_empty() {
            return Pin::new(&mut self.io).poll_read(cx, buf);
        }
        let n = self.prefix.len().min(buf.remaining());
        buf.put_slice(&self.prefix[..n]);
        self.prefix.advance(n);
        Poll::Ready(Ok(()))
    }
}

/// Implements `AsyncWrite` with the field `io`, and with a check before each write.
macro_rules! write_through {
    ($type:ty $(, $check:ident)?) => {
        impl AsyncWrite for $type {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                $(self.$check(cx)?;)?
                Pin::new(&mut self.io).poll_write(cx, buf)
            }

            fn poll_write_vectored(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                bufs: &[io::IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                $(self.$check(cx)?;)?
                Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
            }

            fn is_write_vectored(&self) -> bool {
                self.io.is_write_vectored()
            }

            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.io).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.io).poll_shutdown(cx)
            }
        }
    };
}

/// The socket of a connection with an application.
pub struct Tracked {
    io: TcpStream,
    /// The last label comes after the last read.
    connection: Connection,
    _closed: Option<DropGuard>,
}

impl Tracked {
    /// Keeps the connection of the process and `closed` as long as the socket.
    pub fn new(connection: Connection, io: TcpStream, closed: Option<DropGuard>) -> Self {
        Self {
            io,
            connection,
            _closed: closed,
        }
    }
}

impl Stream for Tracked {
    fn abort(&mut self) {
        self.io.abort();
    }
}

impl AsyncRead for Tracked {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.io).poll_read(cx, buf))?;
        if buf.filled().len() > before {
            self.connection.received();
        }
        Poll::Ready(Ok(()))
    }
}

write_through!(Tracked);

write_through!(Prefixed);

/// Reports a connection with a governed pod that cannot carry labels.
pub fn no_tunnel(node: &Node, pod: &Pod, remote: SocketAddr) -> io::Error {
    let about = Description {
        destination: remote.to_string(),
        protocol: "tcp",
        ..Default::default()
    };
    node.rejected(pod, &about, "no_tunnel");
    denied("a connection with a governed pod has no tunnel")
}

type Check = Box<dyn FnMut(&mut Context<'_>) -> io::Result<()> + Send>;

/// A connection that can become forbidden while it is open. The check comes before each read and
/// write, and a failure closes the connection.
pub struct Watched {
    io: Io,
    check: Check,
}

impl Watched {
    /// A connection without a tunnel. It ends when `remote` is a governed address, also if there is
    /// no data.
    pub fn without_tunnel(io: Io, node: &Arc<Node>, pod: &Arc<Pod>, remote: SocketAddr) -> Io {
        let mut governed = Some(Box::pin(read(&node.store).governed(remote, TCP)));
        let (node, pod) = (node.clone(), pod.clone());
        let check: Check = Box::new(move |cx| {
            let Some(wait) = &mut governed else {
                return Err(ErrorKind::ConnectionAborted.into());
            };
            if wait.as_mut().poll(cx).is_pending() {
                return Ok(());
            }
            governed = None;
            Err(no_tunnel(&node, &pod, remote))
        });
        Box::new(Self { io, check })
    }

    /// A connection to a server without TLS. It ends when the rules need TLS.
    pub fn without_tls(io: Io, node: &Arc<Node>, pod: &Arc<Pod>, remote: &Arc<Remote>) -> Io {
        let (node, pod, remote) = (node.clone(), pod.clone(), remote.clone());
        let check: Check = Box::new(move |_| remote.permit_plain(&node, &pod));
        Box::new(Self { io, check })
    }

    fn before_io(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        (self.check)(cx).inspect_err(|_| self.io.abort())
    }
}

impl Stream for Watched {
    fn abort(&mut self) {
        self.io.abort();
    }
}

impl AsyncRead for Watched {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.before_io(cx)?;
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

write_through!(Watched, before_io);

/// The protocol of a client.
#[derive(Debug, PartialEq)]
pub enum Protocol {
    Http,
    Tls,
    /// TLS with the ALPN value of the tunnel.
    Tunnel,
    Opaque,
    /// The server speaks first, or the client ended its side without data.
    Server,
}

/// Finds the first line of a client if an HTTP server can use it as a request line with headers after
/// it. Some servers ignore empty lines before it, or accept different spaces, a target with spaces, or
/// the version in lowercase.
#[derive(Default)]
struct RequestLine {
    /// The number of words until now.
    words: usize,
    /// The first bytes of the last word.
    word: Vec<u8>,
    in_word: bool,
    /// The second word is a path or a URL.
    has_url: bool,
}

impl RequestLine {
    /// Reads more bytes. Returns `None` until the result is known.
    fn read(&mut self, bytes: &[u8]) -> Option<bool> {
        const VERSION: &[u8] = b"http/";
        for &b in bytes {
            // Python has the most separators.
            let is_space = matches!(b, b'\t'..=b'\r' | 0x1c..=b' ' | 0x85 | 0xa0);
            if !is_space {
                if !self.in_word {
                    self.has_url |= self.words == 2
                        && (self.word[0] == b'/'
                            || self.word.eq_ignore_ascii_case(b"http:/")
                            || self.word.eq_ignore_ascii_case(b"https:"));
                    self.words += 1;
                    self.word.clear();
                }
                if self.words == 1 && !is_token(b) {
                    return Some(false);
                }
                if self.word.len() <= VERSION.len() {
                    self.word.push(b);
                }
            }
            self.in_word = !is_space;
            if !matches!(b, b'\r' | b'\n') {
                continue;
            }
            let is_version = self.word.last().is_some_and(u8::is_ascii_digit)
                && self.word[..self.word.len() - 1].eq_ignore_ascii_case(VERSION);
            // A line of a log can also end with the version, but its second word is not a URL.
            if is_version && (self.words == 3 || self.words > 3 && self.has_url) {
                return Some(true);
            }
            if b == b'\n' && self.words > 0 {
                return Some(false);
            }
        }
        None
    }
}

fn is_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Finds the protocol from the first bytes. Returns `None` if it needs more bytes. A client that
/// hides HTTP from this function gets the guards for opaque traffic, which are stricter. A governed
/// server gets such HTTP only through [`NotHttp`].
fn classify(bytes: &[u8]) -> Option<Protocol> {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    const MAX_METHOD: usize = 32;
    if bytes.len() >= MAX_FIRST_BYTES {
        return Some(Protocol::Opaque);
    }
    if bytes.starts_with(PREFACE) {
        return Some(Protocol::Http);
    }
    if PREFACE.starts_with(bytes) {
        return None;
    }
    if bytes[0] == 0x16 {
        let mut acceptor = rustls::server::Acceptor::default();
        let mut rest = bytes;
        while !rest.is_empty() {
            if acceptor.read_tls(&mut rest).is_err() {
                return Some(Protocol::Opaque);
            }
        }
        return match acceptor.accept() {
            Ok(None) => None,
            Err(_) => Some(Protocol::Opaque),
            Ok(Some(hello)) => {
                let tunnel = hello
                    .client_hello()
                    .alpn()
                    .is_some_and(|mut names| names.any(|n| n == TUNNEL));
                Some(if tunnel {
                    Protocol::Tunnel
                } else {
                    Protocol::Tls
                })
            }
        };
    }
    let method = bytes.iter().take_while(|b| is_token(**b)).count();
    match (RequestLine::default().read(bytes), bytes.get(method)) {
        (Some(true), _) => Some(Protocol::Http),
        // The request line can be incomplete.
        (None, None) if method <= MAX_METHOD => None,
        (None, Some(b' ')) if (1..=MAX_METHOD).contains(&method) => None,
        _ => Some(Protocol::Opaque),
    }
}

/// The client of an opaque connection to a governed application. The connection ends before the
/// application gets a complete request line of HTTP, because the proxy does not read the headers.
pub struct NotHttp {
    io: Io,
    /// Absent when the first line is not HTTP.
    line: Option<RequestLine>,
    refuse: Box<dyn Fn() + Send>,
}

impl NotHttp {
    /// Examines the first line of `io`. `refuse` runs before the connection ends.
    pub fn boxed(io: Io, refuse: impl Fn() + Send + 'static) -> Io {
        Box::new(Self {
            io,
            line: Some(RequestLine::default()),
            refuse: Box::new(refuse),
        })
    }
}

impl Stream for NotHttp {
    fn abort(&mut self) {
        self.io.abort();
    }
}

impl AsyncRead for NotHttp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.io).poll_read(cx, buf))?;
        let is_http = |line: &mut RequestLine| line.read(&buf.filled()[before..]);
        match self.line.as_mut().and_then(is_http) {
            Some(true) => {
                (self.refuse)();
                buf.set_filled(before);
                return Poll::Ready(Err(denied("HTTP on an opaque connection")));
            }
            Some(false) => self.line = None,
            None => {}
        }
        Poll::Ready(Ok(()))
    }
}

write_through!(NotHttp);

/// Reports whether an HTTP server can send these bytes before its client speaks: `SETTINGS` of
/// HTTP/2, or the answer of a server that is too busy.
fn is_from_http(bytes: &[u8]) -> bool {
    matches!(bytes, [0, 0, _, 4, ..]) || bytes.starts_with(b"HTTP/")
}

/// A stream that opens.
pub type Opening = Pin<Box<dyn Future<Output = io::Result<Io>> + Send>>;

/// A connection to a server that the proxy opens before the client speaks.
pub struct Early {
    /// The address, and its position among the endpoints of the destination. A connection without this
    /// is only for a server that speaks first.
    pub endpoint: Option<(SocketAddr, usize)>,
    stream: Result<Io, Opening>,
}

impl Early {
    /// Makes a connection that starts with the first poll of `opening`.
    pub fn new(address: SocketAddr, position: usize, opening: Opening) -> Self {
        Self {
            endpoint: Some((address, position)),
            stream: Err(opening),
        }
    }

    /// Waits for the connection.
    pub async fn open(self) -> io::Result<Io> {
        match self.stream {
            Ok(io) => Ok(io),
            Err(opening) => opening.await,
        }
    }

    /// Waits for data of the server. The caller can drop the future and call this again.
    async fn read(&mut self, reply: &mut BytesMut) -> io::Result<usize> {
        loop {
            match &mut self.stream {
                Ok(io) => return io.read_buf(reply).await,
                Err(opening) => self.stream = Ok(opening.await?),
            }
        }
    }
}

/// The start of a connection.
pub struct First {
    pub protocol: Protocol,
    pub client: Io,
    /// The stream of a server that speaks first, if `dial` opened it.
    pub server: Option<Io>,
}

/// Finds the protocol of a client that sent `buffer`. Reads more bytes if it needs them.
async fn detect(client: &mut Io, buffer: &mut BytesMut) -> io::Result<Protocol> {
    loop {
        if let Some(protocol) = classify(buffer) {
            return Ok(protocol);
        }
        if client.read_buf(buffer).await? == 0 {
            return Ok(Protocol::Opaque);
        }
    }
}

/// Finds the protocol of `client`. If the server speaks first on `early`, that connection stays there.
/// Without `early`, this opens the server side with `dial` when the client is silent for `wait`. If
/// `dial` returns `None`, only the client can start.
///
/// A slow HTTP client must get its answer, also if the server failed or sent `SETTINGS` before. Such an
/// event thus decides only after [`SILENCE`], and `dial` gets true after this time.
pub async fn first_bytes<T: Future<Output = io::Result<Option<Io>>>>(
    mut client: Io,
    early: &mut Option<Early>,
    wait: Duration,
    dial: impl Fn(bool) -> T,
) -> io::Result<First> {
    let start = Instant::now();
    let (mut next, late) = (start + wait, start + SILENCE);
    let mut buffer = BytesMut::with_capacity(4096);
    let mut reply = BytesMut::new();
    let is_server = loop {
        let end = if early.is_some() { late } else { next };
        let is_waiting = early.is_none() || !reply.is_empty();
        let server = async {
            match early {
                Some(early) if reply.is_empty() => early.read(&mut reply).await,
                _ => std::future::pending().await,
            }
        };
        let read = tokio::select! {
            biased;
            n = client.read_buf(&mut buffer) => {
                break n? == 0 && early.as_ref().is_some_and(|e| e.endpoint.is_none());
            }
            read = server => read,
            () = sleep_until(end), if is_waiting => {
                if early.is_some() {
                    break true;
                }
                let is_late = Instant::now() >= late;
                match dial(is_late).await {
                    Ok(Some(io)) => *early = Some(Early { endpoint: None, stream: Ok(io) }),
                    Ok(None) => {
                        client.read_buf(&mut buffer).await?;
                        break false;
                    }
                    Err(_) if !is_late => next = late,
                    Err(error) => {
                        client.abort();
                        return Err(error);
                    }
                }
                continue;
            }
        };
        let is_late = Instant::now() >= late;
        match read {
            Ok(1..) if !is_late && is_from_http(&reply) => {}
            Ok(n) if n > 0 || is_late => break true,
            Err(error) if is_late => {
                client.abort();
                return Err(error);
            }
            _ => (*early, next) = (None, late),
        }
    };
    if !reply.is_empty()
        && let Some(Early { stream: Ok(io), .. }) = early
    {
        let server = std::mem::replace(io, Box::new(tokio::io::empty()));
        *io = Prefixed::boxed(reply, server);
    }
    let mut dialed = early.take_if(|e| e.endpoint.is_none());
    let protocol = if is_server {
        Protocol::Server
    } else {
        if let Some(Early { stream: Ok(io), .. }) = &mut dialed {
            // A tunnel that ends in this way can carry the next connection.
            drop(io.shutdown().await);
        }
        let protocol = timeout(FIRST_BYTES_TIMEOUT, detect(&mut client, &mut buffer)).await;
        protocol.unwrap_or(Ok(Protocol::Opaque))?
    };
    Ok(First {
        server: dialed.filter(|_| is_server).and_then(|e| e.stream.ok()),
        protocol,
        client: Prefixed::boxed(buffer, client),
    })
}

/// The label of one direction of a connection, for the tunnel frames.
pub struct Mark(Mutex<(Label, u64)>);

impl Default for Mark {
    fn default() -> Self {
        Self(Mutex::new((Label::BOTTOM, 0)))
    }
}

impl Mark {
    /// Joins a label.
    pub fn raise(&self, store: &Store, label: Label) {
        let mut state = lock(&self.0);
        let joined = store.join(state.0, label);
        if joined.with_epoch(0) != state.0.with_epoch(0) {
            *state = (joined, state.1 + 1);
        }
    }

    /// The label, and the number of its changes.
    pub fn get(&self) -> (Label, u64) {
        *lock(&self.0)
    }
}

/// Reports whether `upper` is at or above `label` in the lattice.
pub fn covers(upper: Label, label: Label) -> bool {
    label.satisfies(Guard {
        max_secrecy: upper.secrecy,
        min_integrity: upper.integrity,
        allowed_compartments: upper.compartments,
        closed: false,
    })
}

/// The other side of a connection, and the rules of the pod for it.
pub struct Remote {
    pub address: SocketAddr,
    protocol: u8,
    found: Mutex<Found>,
    /// The address of the pod, if the pod accepted the connection.
    accepted: Option<SocketAddr>,
    is_node: OnceLock<bool>,
    /// Asks the connection to end.
    pub drain: CancellationToken,
    _open: TaskTrackerToken,
    /// The label of data to the other side.
    pub send: Mark,
    /// The label of data from the other side.
    pub receive: Mark,
}

struct Found {
    /// The endpoints that the proxy selected, if the destination is a Service.
    endpoints: Vec<SocketAddr>,
    /// DNS rules since the start of the connection. They stay when the address leaves the answers.
    names: Rules,
    last: Option<(Arc<Policy>, u64, Arc<Rules>)>,
}

impl Remote {
    /// Makes the state for a new connection. `flow` has the rules that eBPF used.
    pub fn new(
        node: &Node,
        address: SocketAddr,
        protocol: u8,
        flow: Option<&Flow>,
    ) -> io::Result<Self> {
        let mut names = Rules::default();
        if let Some(flow) = flow
            && let Some(policy) = read(&node.store).policy_by_id(flow.policy)
        {
            names = policy.rules(flow.rules.into_iter().filter(|i| policy.is_fqdn(*i)))?;
        }
        let (drain, open) = node.connection();
        Ok(Self {
            address,
            protocol,
            found: Mutex::new(Found {
                endpoints: Vec::new(),
                names,
                last: None,
            }),
            accepted: None,
            is_node: OnceLock::new(),
            drain,
            _open: open,
            send: Mark::default(),
            receive: Mark::default(),
        })
    }

    /// Makes the state for a client that connected to `local`.
    pub fn client(node: &Node, address: SocketAddr, local: SocketAddr) -> io::Result<Self> {
        Ok(Self {
            accepted: Some(local),
            ..Self::new(node, address, TCP, None)?
        })
    }

    /// Reports whether the pod accepted the connection from a process of the node, for example from
    /// the kubelet. No guard applies to the replies.
    fn is_node(&self, node: &Node) -> bool {
        let Some(local) = self.accepted else {
            return false;
        };
        *self.is_node.get_or_init(|| {
            read(&node.store).peer(self.address.ip()).is_none()
                && node.is_client(local, self.address).unwrap_or_else(|error| {
                    tracing::warn!(%error, "client not identified");
                    false
                })
        })
    }

    /// Describes the connection for events.
    pub fn describe(&self, protocol: &'static str) -> Description {
        Description {
            destination: self.address.to_string(),
            protocol,
            ..Default::default()
        }
    }

    /// Adds the rules of an endpoint, before it gets data.
    pub fn add_endpoint(&self, endpoint: SocketAddr) {
        let mut found = lock(&self.found);
        if endpoint != self.address && !found.endpoints.contains(&endpoint) {
            found.endpoints.push(endpoint);
            found.last = None;
        }
    }

    /// The rules in a policy set.
    pub fn rules(&self, node: &Node, policy: &Arc<Policy>) -> io::Result<Arc<Rules>> {
        let found = &mut *lock(&self.found);
        let version = node.names.version();
        if let Some((known, at, rules)) = &found.last
            && Arc::ptr_eq(known, policy)
            && *at == version
        {
            return Ok(rules.clone());
        }
        let maps = node.maps()?;
        let mut rules = Rules::default();
        for &address in std::iter::once(&self.address).chain(&found.endpoints) {
            // The default policy set of a pod without policies has no entries in the maps.
            if policy.id != 0 {
                rules.extend(&policy.rules(maps.lookup(policy.id, address, self.protocol)?)?);
            }
            found
                .names
                .extend(&node.names.rules(&maps, policy, address, self.protocol)?);
        }
        rules.extend(&found.names);
        let rules = Arc::new(read(&node.store).current(rules));
        found.last = Some((policy.clone(), version, rules.clone()));
        Ok(rules)
    }

    /// Fails if the rules need TLS that the proxy starts.
    pub fn permit_plain(&self, node: &Node, pod: &Pod) -> io::Result<()> {
        if self
            .rules(node, &pod.policy()?)?
            .has_tls(TlsMode::Originate)
        {
            return Err(denied("the policy needs TLS to the server"));
        }
        Ok(())
    }
}

/// The checks on data that a subject sends in one message or one opaque connection.
#[derive(Clone)]
pub struct Gate {
    pub node: Arc<Node>,
    pub subject: Subject,
    pub remote: Arc<Remote>,
    pub traffic: Traffic,
    pub about: Arc<Description>,
    /// The label in the envelope of the message.
    pub sent: Option<Label>,
    /// A tunnel carries this message. It is false until the message has a connection, and all copies
    /// of the gate share it.
    framed: Arc<AtomicBool>,
    last: Option<(Arc<Rules>, Checks, Option<Label>)>,
}

impl Gate {
    /// Makes the checks for a message or an opaque connection.
    pub fn new(
        node: &Arc<Node>,
        subject: &Subject,
        remote: &Arc<Remote>,
        traffic: Traffic,
        about: &Arc<Description>,
    ) -> Self {
        Self {
            node: node.clone(),
            subject: subject.clone(),
            remote: remote.clone(),
            traffic,
            about: about.clone(),
            sent: None,
            framed: Arc::default(),
            last: None,
        }
    }

    /// Records whether a tunnel carries the connection of the message.
    pub fn set_framed(&self, framed: bool) {
        self.framed.store(framed, Ordering::Release);
    }

    /// Reads the label of the subject.
    pub fn label(&self) -> io::Result<Label> {
        self.subject.label(&self.node)
    }

    /// Compares a label with the current guards. A violation that does not block comes one time.
    pub fn evaluate(&mut self, label: Label) -> io::Result<Option<Violation>> {
        let rules = self.remote.rules(&self.node, &self.subject.pod.policy()?)?;
        let label = self.node.stamp(label);
        let (checks, accepted) = match self.last.take() {
            Some((known, checks, accepted)) if Arc::ptr_eq(&known, &rules) => (checks, accepted),
            _ => (rules.checks(&self.traffic), None),
        };
        let violation = if accepted == Some(label) {
            None
        } else {
            checks
                .violation(label)
                .filter(|_| !self.remote.is_node(&self.node))
        };
        let blocked = violation.as_ref().is_some_and(|v| v.blocked);
        self.last = Some((rules, checks, (!blocked).then_some(label)));
        Ok(violation)
    }

    /// Reports a violation.
    pub fn report(&self, label: Label, violation: &Violation) {
        self.node
            .violation(&self.subject.pod, label, &self.about, violation);
    }

    /// Compares a label with the current guards. Reports each violation, and returns one that blocks.
    pub fn check(&mut self, label: Label) -> io::Result<Option<Violation>> {
        let violation = self.evaluate(label)?;
        if let Some(violation) = &violation {
            self.report(label, violation);
        }
        Ok(violation.filter(|v| v.blocked))
    }

    /// Fails if a guard does not accept a label. Does not report the violation. Returns the label.
    pub fn accept(&mut self, label: Label) -> io::Result<Label> {
        match self.evaluate(label)? {
            Some(violation) if violation.blocked => Err(denied("a guard of the endpoint")),
            _ => Ok(label),
        }
    }

    /// Fails if a guard does not accept the label of the subject. Returns the label.
    pub fn permit(&mut self) -> io::Result<Label> {
        let label = self.label()?;
        if self.check(label)?.is_some() {
            return Err(denied("the label of the subject does not satisfy a guard"));
        }
        Ok(label)
    }

    /// Compares a part of the body, or its end, with the guards before the server gets it.
    pub fn read(&mut self, part: Option<&[u8]>) -> io::Result<()> {
        if let Traffic::Http { json, .. } = &mut self.traffic
            && json.read(part)
        {
            self.last = None;
        }
        self.chunk()
    }

    /// Checks a chunk that the subject sent.
    pub fn chunk(&mut self) -> io::Result<()> {
        let label = self.permit()?;
        match self.sent.map(|sent| self.node.stamp(sent)) {
            Some(sent) if covers(sent, label) => {}
            // The envelope went out before, and only a tunnel can carry the new label.
            Some(_) if !self.framed.load(Ordering::Acquire) => {
                return Err(denied(
                    "the label of the subject rose above the label of the message",
                ));
            }
            _ => self.remote.send.raise(&read(&self.node.store), label),
        }
        Ok(())
    }
}

/// An error for data that a guard stops.
pub fn denied(reason: &'static str) -> io::Error {
    io::Error::new(ErrorKind::PermissionDenied, reason)
}

/// Reports whether [`denied`] made the error, and not the kernel.
pub fn is_denied(error: &io::Error) -> bool {
    error.kind() == ErrorKind::PermissionDenied && error.raw_os_error().is_none()
}

/// Joins labels before a subject receives data.
#[derive(Clone)]
pub struct Intake {
    pub node: Arc<Node>,
    pub subject: Subject,
    pub remote: Arc<Remote>,
    pub about: Arc<Description>,
    /// The join of all labels that the subject received here.
    pub received: Label,
    last: Option<(Arc<Rules>, u64)>,
}

impl Intake {
    /// Makes the state for a message or an opaque connection.
    pub fn new(
        node: &Arc<Node>,
        subject: &Subject,
        remote: &Arc<Remote>,
        about: &Arc<Description>,
    ) -> Self {
        Self {
            node: node.clone(),
            subject: subject.clone(),
            remote: remote.clone(),
            about: about.clone(),
            received: Label::BOTTOM,
            last: None,
        }
    }

    /// Joins the source label of the remote side, and the label of its tunnel, if one of them changed.
    pub fn chunk(&mut self) -> io::Result<()> {
        let rules = self.remote.rules(&self.node, &self.subject.pod.policy()?)?;
        let (label, count) = self.remote.receive.get();
        if self
            .last
            .as_ref()
            .is_some_and(|(r, c)| Arc::ptr_eq(r, &rules) && *c == count)
        {
            return Ok(());
        }
        let label = {
            let store = read(&self.node.store);
            store.join(store.source(&rules), label)
        };
        self.join(label, rules.sources())?;
        self.last = Some((rules, count));
        Ok(())
    }

    /// Joins the label of one message.
    pub fn join(&mut self, label: Label, sources: Vec<String>) -> io::Result<()> {
        self.received = read(&self.node.store).join(self.received, label);
        self.subject.join(&self.node, label, &self.about, sources)
    }
}

/// The application side of an opaque connection.
pub struct Guarded {
    io: Io,
    gate: Gate,
    intake: Intake,
}

impl Guarded {
    /// Adds the checks to the stream of an application.
    pub fn new(io: Io, gate: Gate, intake: Intake) -> Self {
        Self { io, gate, intake }
    }

    /// Gives the stream back.
    pub fn into_inner(self) -> Io {
        self.io
    }

    fn before_io(&mut self, _: &mut Context<'_>) -> io::Result<()> {
        self.intake.chunk()
    }
}

impl Stream for Guarded {
    fn abort(&mut self) {
        self.io.abort();
    }
}

impl AsyncRead for Guarded {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.io).poll_read(cx, buf))?;
        if buf.filled().len() > before {
            // The label is read after the data, so it is not older than the data.
            self.gate.chunk()?;
        }
        Poll::Ready(Ok(()))
    }
}

write_through!(Guarded, before_io);

/// Runs `copy` on both sides of an opaque connection, and stops it when a new policy set does not
/// permit the connection.
pub async fn supervise<E: From<io::Error>>(
    gate: &Gate,
    copy: impl Future<Output = Result<(), E>>,
) -> Result<(), E> {
    let mut gate = gate.clone();
    let mut changes = gate.subject.pod.changes();
    let watch = async {
        while changes.changed().await.is_ok() {
            gate.chunk()?;
        }
        std::future::pending::<io::Result<()>>().await
    };
    tokio::select! {
        r = copy => r,
        r = watch => r.map_err(E::from),
    }
}

/// Copies an opaque connection in both directions.
pub async fn relay(app: Io, mut network: Io, mut gate: Gate, intake: Intake) -> io::Result<()> {
    let first = gate.chunk();
    let mut app = Guarded::new(app, gate.clone(), intake);
    let result = supervise(&gate, async {
        first?;
        tokio::io::copy_bidirectional_with_sizes(&mut app, &mut network, COPY_BUFFER, COPY_BUFFER)
            .await
            .map(drop)
    })
    .await;
    if result.is_err() {
        app.abort();
        network.abort();
    }
    result
}

#[cfg(test)]
mod tests {
    use std::io::IoSlice;

    use super::*;

    #[tokio::test]
    async fn forbidden_connection_moves_no_data() {
        let (near, mut far) = tokio::io::duplex(64);
        far.write_all(b"in").await.unwrap();
        let mut stream = Watched {
            io: Box::new(near),
            check: Box::new(|_| Err(denied("test"))),
        };
        assert!(stream.write(b"out").await.is_err());
        let parts = [IoSlice::new(b"o"), IoSlice::new(b"ut")];
        assert!(stream.write_vectored(&parts).await.is_err());
        let mut data = Vec::new();
        assert!(stream.read_buf(&mut data).await.is_err());
        drop(stream);
        far.read_to_end(&mut data).await.unwrap();
        assert!(data.is_empty());
    }

    #[test]
    fn protocols() {
        let hello = |alpn: Vec<Vec<u8>>| {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth();
            config.alpn_protocols = alpn;
            let mut client =
                rustls::ClientConnection::new(Arc::new(config), "example.com".try_into().unwrap())
                    .unwrap();
            let mut bytes = Vec::new();
            client.write_tls(&mut bytes).unwrap();
            bytes
        };
        let (plain, tunnel) = (hello(vec![b"h2".to_vec()]), hello(vec![TUNNEL.to_vec()]));
        for (bytes, want) in [
            (&b"GET / HTTP/1.1\r\n"[..], Some(Protocol::Http)),
            (b"POST /a?b=c HTTP/1.0\n", Some(Protocol::Http)),
            (b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", Some(Protocol::Http)),
            (b"PRI * HTTP/2.0\r\n", None),
            (b"GET /", None),
            (b"GET / HTTP/1.1", None),
            (b"\r\nGET / HTTP/1.1\r\n", Some(Protocol::Http)),
            (b"\r\n\r\n\0\r\nQUIT\n", Some(Protocol::Opaque)),
            (b" GET\t/  http/1.1 \n", Some(Protocol::Http)),
            (b"GET / HTTP/1.1\rHost: a\r\n", Some(Protocol::Http)),
            (b"GET\r/\xa0HTTP/1.1\n", Some(Protocol::Http)),
            (b"GET /a b HTTP/1.1\r\n", Some(Protocol::Http)),
            (b"GET http://a/b c HTTP/1.1\r\n", Some(Protocol::Http)),
            (b"PRI * HTTP/2.0\r\n\r\nXX", Some(Protocol::Http)),
            (b"INFO request GET / HTTP/1.1\n", Some(Protocol::Opaque)),
            (b"GET /a HTTP/1.1 200 34\n", Some(Protocol::Opaque)),
            (b"<13>a GET / HTTP/1.1\n", Some(Protocol::Opaque)),
            (b"SET key value\r\n", Some(Protocol::Opaque)),
            (b"GET /\r\n", Some(Protocol::Opaque)),
            (b"\x00\x00\x00\x08\x04\xd2\x16\x2f", Some(Protocol::Opaque)),
            (b"\x16\x03\x01\xff\xff\xff\xff", Some(Protocol::Opaque)),
            (&[b'A'; 40], Some(Protocol::Opaque)),
            (&plain, Some(Protocol::Tls)),
            (&plain[..50], None),
            (&tunnel, Some(Protocol::Tunnel)),
        ] {
            assert_eq!(
                classify(bytes),
                want,
                "{:?}",
                String::from_utf8_lossy(bytes)
            );
        }
    }
}
