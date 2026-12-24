//! Frames between two proxies (RFC section 5.3): a type byte, a 32-bit length, and the payload.
//! Each side sends `HELLO` first, and `LABEL` before the first data that follows a label change. After
//! `END` from both sides, the client can send `HELLO` for its next connection.

use std::io;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker, ready};
use std::time::{Duration, Instant};

use bytes::{Buf, BufMut, BytesMut};
use lattice::Label;
use lattice::proto::TunnelHello;
use prost::Message;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::oneshot;
use tokio::task::coop::unconstrained;
use tokio::time::{sleep, timeout};

use crate::config::Route;
use crate::node::Node;
use crate::pod::{Pod, Reservation};
use crate::relay::{Io, Remote, Stream};
use crate::sync::{lock, read};
use crate::tls::Channel;

const HELLO: u8 = 1;
const LABEL: u8 = 2;
const DATA: u8 = 3;
const END: u8 = 4;

const HEADER: usize = 5;
const MAX_DATA: usize = 64 << 10;
const MAX_CONTROL: usize = 4 << 10;

/// A client closes a link after one to two times this value without a connection.
const IDLE: Duration = Duration::from_secs(10);
/// The time that a server keeps a link without a connection. It is longer than the time of the client,
/// so that the server does not close a link that the client starts to use.
pub const SERVER_IDLE: Duration = Duration::from_secs(30);
/// A link of this age gets no new connection. A key stays valid for longer after its last use.
const MAX_AGE: Duration = Duration::from_secs(60);
/// After this time without a connection, the server of a link must answer before the link gets data. Its
/// node can be gone, and TCP finds that only after minutes.
const RECENT: Duration = Duration::from_secs(1);
/// The time for this answer. TCP can send `HELLO` two more times in it.
const ANSWER: Duration = Duration::from_secs(1);
/// The memory of a link without a connection.
pub const IDLE_MEMORY: usize = 32 << 10;
const MAX_IDLE: usize = 64;

/// What the peer of a link sends next.
#[derive(Clone, Copy, PartialEq)]
enum State {
    Hello,
    Frames,
    /// The peer ended its data, and it can start a new connection.
    Ended,
    Closed,
}

enum Frame {
    Hello(TunnelHello),
    Label(Label),
    Data,
    End,
}

/// An authenticated stream between two proxies, which carries one connection of an application at a
/// time.
pub struct Link {
    io: Io,
    pub channel: Arc<Channel>,
    opened: Instant,
    output: BytesMut,
    input: BytesMut,
    /// The rest of the current `DATA` frame.
    data: usize,
    state: State,
}

impl Link {
    /// Makes a link on a stream after its TLS handshake.
    pub fn new(io: Io, channel: Arc<Channel>) -> Self {
        Self {
            io,
            channel,
            opened: Instant::now(),
            output: BytesMut::new(),
            input: BytesMut::new(),
            data: 0,
            state: State::Hello,
        }
    }

    /// Moves the stream out of a tunnel that ends. A link without a connection keeps no output buffer.
    fn take(&mut self) -> Self {
        Self {
            io: std::mem::replace(&mut self.io, Box::new(tokio::io::empty())),
            channel: self.channel.clone(),
            opened: self.opened,
            output: BytesMut::new(),
            input: std::mem::take(&mut self.input),
            data: self.data,
            state: self.state,
        }
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.output.is_empty() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, &self.output))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.output.advance(n);
        }
        Poll::Ready(Ok(()))
    }

    /// Reads until `input` has `length` bytes. Returns false at the end of the stream.
    fn poll_fill(&mut self, cx: &mut Context<'_>, length: usize) -> Poll<io::Result<bool>> {
        while self.input.len() < length {
            let mut chunk = [0; MAX_CONTROL];
            let mut buf = ReadBuf::new(&mut chunk[..length - self.input.len()]);
            ready!(Pin::new(&mut self.io).poll_read(cx, &mut buf))?;
            if buf.filled().is_empty() {
                return Poll::Ready(Ok(false));
            }
            self.input.extend_from_slice(buf.filled());
        }
        Poll::Ready(Ok(true))
    }

    /// Reads one frame header, and the payload of a control frame. The end of the stream is the end
    /// of the data too.
    fn poll_frame(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Frame>> {
        if !ready!(self.poll_fill(cx, HEADER))? {
            if !self.input.is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.state = State::Closed;
            return Poll::Ready(Ok(Frame::End));
        }
        let mut header = &self.input[..];
        let (kind, length) = (header.get_u8(), header.get_u32() as usize);
        if (kind == HELLO) != (self.state == State::Hello) {
            return Poll::Ready(Err(invalid("a connection starts with one HELLO")));
        }
        if kind == DATA && length <= MAX_DATA {
            self.input.clear();
            self.data = length;
            return Poll::Ready(Ok(Frame::Data));
        }
        if length > MAX_CONTROL - HEADER {
            return Poll::Ready(Err(invalid("the tunnel frame is too long")));
        }
        if !ready!(self.poll_fill(cx, HEADER + length))? {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        let payload = &self.input[HEADER..];
        let (frame, state) = match kind {
            HELLO => {
                let hello = TunnelHello::decode(payload);
                let hello = hello.map_err(|_| invalid("the HELLO is not valid"))?;
                (Frame::Hello(hello), State::Frames)
            }
            LABEL => (Frame::Label(label(payload)?), State::Frames),
            END => (Frame::End, State::Ended),
            _ => return Poll::Ready(Err(invalid("the tunnel frame is not valid"))),
        };
        self.input.clear();
        self.state = state;
        Poll::Ready(Ok(frame))
    }

    /// Waits until the peer also ended its connection, and prepares the link for the next one. Data
    /// that nobody reads is an error, and the link then closes.
    pub async fn renew(mut self) -> io::Result<Self> {
        std::future::poll_fn(|cx| {
            while matches!(self.state, State::Hello | State::Frames) {
                if self.data > 0 || matches!(ready!(self.poll_frame(cx))?, Frame::Data) {
                    return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
                }
            }
            Poll::Ready(match self.state {
                State::Closed => Err(io::ErrorKind::NotConnected.into()),
                _ => io::Result::Ok(()),
            })
        })
        .await?;
        self.state = State::Hello;
        Ok(self)
    }

    /// Waits for the next connection of the peer.
    pub async fn next(self) -> io::Result<Self> {
        let mut link = self.renew().await?;
        if !std::future::poll_fn(|cx| link.poll_fill(cx, HEADER)).await? {
            return Err(io::ErrorKind::NotConnected.into());
        }
        Ok(link)
    }

    /// Reports whether the peer sent nothing after the last connection, not even the end of the stream.
    fn is_quiet(&mut self) -> bool {
        let mut cx = Context::from_waker(Waker::noop());
        // A task that used its budget gets no data from a socket, also if there is some.
        let next = unconstrained(std::future::poll_fn(|cx| self.poll_fill(cx, HEADER)));
        let is_pending = pin!(next).poll(&mut cx).is_pending();
        is_pending && self.input.is_empty()
    }
}

/// A stream that carries its label. The marks of `remote` belong to the connection of the
/// application, so they stay when that connection uses a new tunnel.
pub struct Tunnel {
    link: Link,
    node: Arc<Node>,
    remote: Arc<Remote>,
    hello: TunnelHello,
    /// The number of changes of the mark in the last frame. `None` before `HELLO`.
    sent: Option<u64>,
    peer: Option<TunnelHello>,
    /// Gets the link after the connection.
    back: Option<oneshot::Sender<Link>>,
    /// This side sent `END`.
    ended: bool,
}

impl Tunnel {
    /// Makes a tunnel for one connection. `HELLO` goes out with the first data, or with
    /// [`Self::greet`]. `back` gets the link if a new connection can use it.
    pub fn new(
        link: Link,
        node: &Arc<Node>,
        pod: &Pod,
        remote: &Arc<Remote>,
        opaque: bool,
        back: oneshot::Sender<Link>,
    ) -> Self {
        let hello = TunnelHello {
            source_workload_id: pod.workload_id(node),
            label: Vec::new(),
            opaque,
        };
        Self {
            back: (link.opened.elapsed() < MAX_AGE).then_some(back),
            link,
            node: node.clone(),
            remote: remote.clone(),
            hello,
            sent: None,
            peer: None,
            ended: false,
        }
    }

    /// Sends `HELLO` before there is data.
    pub async fn greet(&mut self) -> io::Result<()> {
        self.announce();
        self.flush().await
    }

    /// Sends `HELLO` if the peer waits for it. If the data of the peer is here, `HELLO` goes out with
    /// the answer.
    pub async fn answer(&mut self) -> io::Result<()> {
        match std::future::poll_fn(|cx| Poll::Ready(self.poll_next(cx))).await {
            Poll::Pending => self.greet().await,
            Poll::Ready(next) => next.map(drop),
        }
    }

    /// Sends `HELLO`, and reports whether the peer answers.
    pub async fn is_answered(&mut self) -> bool {
        let answer = async {
            self.greet().await?;
            self.peer().await
        };
        matches!(timeout(ANSWER, answer).await, Ok(Ok(_)))
    }

    /// Reads the `HELLO` of the peer.
    pub async fn peer(&mut self) -> io::Result<TunnelHello> {
        std::future::poll_fn(|cx| {
            while self.peer.is_none() {
                if ready!(self.poll_next(cx))? {
                    return Poll::Ready(Err(invalid("the tunnel has no HELLO")));
                }
            }
            Poll::Ready(io::Result::Ok(()))
        })
        .await?;
        self.peer
            .clone()
            .ok_or_else(|| invalid("the tunnel has no HELLO"))
    }

    /// Adds a `HELLO` or `LABEL` frame if the label changed after the last frame.
    fn announce(&mut self) {
        let (label, count) = self.remote.send.get();
        if self.sent == Some(count) {
            return;
        }
        let label = self.node.stamp(label).to_bytes();
        if self.sent.is_none() {
            self.hello.label = label.to_vec();
            let hello = self.hello.encode_to_vec();
            frame(&mut self.link.output, HELLO, &hello);
        } else {
            frame(&mut self.link.output, LABEL, &label);
        }
        self.sent = Some(count);
    }

    /// Reads one frame. Returns true at the end of the data.
    fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        if matches!(self.link.state, State::Ended | State::Closed) {
            return Poll::Ready(Ok(true));
        }
        match ready!(self.link.poll_frame(cx))? {
            Frame::Hello(hello) => {
                self.absorb(label(&hello.label)?)?;
                self.peer = Some(hello);
            }
            Frame::Label(label) => self.absorb(label)?,
            Frame::Data => {}
            Frame::End => return Poll::Ready(Ok(true)),
        }
        Poll::Ready(Ok(false))
    }

    fn absorb(&self, label: Label) -> io::Result<()> {
        let store = read(&self.node.store);
        let label = store.verifier.translate(label).map_err(io::Error::other)?;
        self.remote.receive.raise(&store, label);
        Ok(())
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        // Without `END`, the peer must see that the data is not complete, so the stream closes.
        if self.ended
            && self.link.output.is_empty()
            && let Some(back) = self.back.take()
        {
            drop(back.send(self.link.take()));
        }
    }
}

fn label(payload: &[u8]) -> io::Result<Label> {
    let bytes = payload
        .try_into()
        .map_err(|_| invalid("the label in a tunnel frame is not valid"))?;
    Ok(Label::from_bytes(bytes))
}

fn frame(output: &mut BytesMut, kind: u8, payload: &[u8]) {
    output.put_u8(kind);
    output.put_u32(payload.len() as u32);
    output.put_slice(payload);
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

impl Stream for Tunnel {
    fn abort(&mut self) {
        self.back = None;
        self.link.io.abort();
    }
}

impl AsyncRead for Tunnel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while this.link.data == 0 {
            if ready!(this.poll_next(cx))? {
                return Poll::Ready(Ok(()));
            }
        }
        let mut part = buf.take(this.link.data);
        ready!(Pin::new(&mut this.link.io).poll_read(cx, &mut part))?;
        let n = part.filled().len();
        if n == 0 && buf.remaining() > 0 {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        // SAFETY: `part` is the unfilled part of `buf`, and the reader initialized `n` bytes of it.
        unsafe { buf.assume_init(n) };
        buf.advance(n);
        this.link.data -= n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Tunnel {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_vectored(cx, &[io::IoSlice::new(buf)])
    }

    /// Puts all buffers in one frame, so that a small message is one TLS record.
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        ready!(this.link.poll_drain(cx))?;
        let n = bufs.iter().map(|b| b.len()).sum::<usize>().min(MAX_DATA);
        this.announce();
        let output = &mut this.link.output;
        output.put_u8(DATA);
        output.put_u32(n as u32);
        let mut rest = n;
        for buf in bufs {
            let part = &buf[..buf.len().min(rest)];
            output.put_slice(part);
            rest -= part.len();
        }
        // The frame is in the buffer, so the bytes are accepted. The next call continues.
        if let Poll::Ready(Err(error)) = this.link.poll_drain(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(n))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.link.poll_drain(cx))?;
        Pin::new(&mut self.link.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.sent.is_none() {
            self.announce();
        }
        if !self.ended && self.back.is_some() && !self.node.drain.is_cancelled() {
            frame(&mut self.link.output, END, &[]);
            self.ended = true;
        }
        if self.ended {
            return self.poll_flush(cx);
        }
        ready!(self.link.poll_drain(cx))?;
        Pin::new(&mut self.link.io).poll_shutdown(cx)
    }
}

struct Idle {
    to: SocketAddr,
    since: Instant,
    link: Link,
    _memory: Reservation,
}

/// The links of a pod that wait for the next connection to the same endpoint.
#[derive(Default)]
pub struct Links(Mutex<Pool>);

#[derive(Default)]
struct Pool {
    /// The oldest link is the first.
    idle: Vec<Idle>,
    /// A task closes the old links.
    is_swept: bool,
}

impl Links {
    /// Finds a link for `route` whose peer still has the key of that node. Reports whether it carried a
    /// connection a short time ago.
    pub fn take(&self, node: &Node, route: &Route) -> Option<(Link, bool)> {
        let idle = &mut lock(&self.0).idle;
        loop {
            let last = idle.iter().rposition(|i| i.to == route.address)?;
            let Idle {
                since, mut link, ..
            } = idle.remove(last);
            if link.opened.elapsed() < MAX_AGE
                && route.node.as_ref() == Some(&link.channel.node)
                && node.tls.knows(&link.channel)
                && link.is_quiet()
            {
                return Some((link, since.elapsed() < RECENT));
            }
        }
    }

    /// Adds a link in place of the oldest one if there are too many. Returns true if the caller must
    /// call [`Self::sweep`] at intervals of [`IDLE`].
    fn push(&self, new: Idle) -> bool {
        let pool = &mut *lock(&self.0);
        if pool.idle.len() == MAX_IDLE {
            pool.idle.remove(0);
        }
        pool.idle.push(new);
        !std::mem::replace(&mut pool.is_swept, true)
    }

    /// Closes the old links. Returns false if no link is left.
    fn sweep(&self) -> bool {
        let pool = &mut *lock(&self.0);
        pool.idle.retain(|i| i.since.elapsed() < IDLE);
        pool.is_swept = !pool.idle.is_empty();
        pool.is_swept
    }

    /// Closes all links.
    pub fn clear(&self) {
        lock(&self.0).idle.clear();
    }
}

/// Waits for the end of the connection in a link, and keeps the link for the next one.
pub async fn keep(node: Arc<Node>, pod: Arc<Pod>, to: SocketAddr, link: oneshot::Receiver<Link>) {
    let Ok(link) = link.await else { return };
    let Ok(Ok(link)) = timeout(IDLE, link.renew()).await else {
        return;
    };
    let Ok(memory) = pod.reserve(&node, IDLE_MEMORY) else {
        return;
    };
    let new = Idle {
        to,
        since: Instant::now(),
        link,
        _memory: memory,
    };
    if pod.links.push(new) {
        let owner = pod.clone();
        pod.spawn_until_stop(async move {
            while node.drain.run_until_cancelled(sleep(IDLE)).await.is_some() {
                if !owner.links.sweep() {
                    return;
                }
            }
            owner.links.clear();
        });
    }
}

#[cfg(test)]
mod tests {
    use std::io::IoSlice;

    use lattice::proto::resource::Kind;
    use lattice::proto::{self, ConfigDelta, Resource};
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpStream};

    use super::*;
    use crate::relay::Prefixed;

    async fn node() -> Arc<Node> {
        let node = Node::for_test(0);
        let keys = node.keys.public(&node.name).keys;
        let upserts = keys.into_iter().map(|key| Resource {
            name: format!("key/{}", key.usage),
            kind: Some(Kind::PublicKey(proto::PublicKey {
                node: node.name.clone(),
                ..key
            })),
        });
        let upserts = upserts.collect();
        node.apply(ConfigDelta {
            upserts,
            ..Default::default()
        })
        .await;
        node
    }

    /// The two ends of a tunnel in TCP.
    async fn links(node: &Node) -> (Link, Link) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = listener.local_addr().unwrap();
        let (near, far) = tokio::join!(TcpStream::connect(to), listener.accept());
        let far = Box::new(far.unwrap().0);
        let connect = node.tls.connect(near.unwrap(), to.ip(), &node.name);
        let (client, server) = tokio::join!(connect, node.tls.accept(far));
        (client.unwrap(), server.unwrap())
    }

    type Side = (Tunnel, Arc<Remote>, oneshot::Receiver<Link>);

    fn side(node: &Arc<Node>, link: Link) -> Side {
        let pod = Pod::new("pod/a".into(), proto::Pod::default(), None, 0);
        let remote = Remote::new(node, ([192, 0, 2, 1], 80).into(), 6, None).unwrap();
        let (remote, (back, next)) = (Arc::new(remote), oneshot::channel());
        let tunnel = Tunnel::new(link, node, &pod, &remote, true, back);
        (tunnel, remote, next)
    }

    async fn all(tunnel: &mut Tunnel) -> io::Result<String> {
        let mut data = String::new();
        tunnel.read_to_string(&mut data).await?;
        Ok(data)
    }

    #[tokio::test]
    async fn link_carries_one_connection_after_the_other() {
        let node = node().await;
        let (mut near, mut far) = links(&node).await;
        let secret = Label {
            secrecy: 128,
            ..Label::BOTTOM
        };
        for (request, answer, sent) in [("a", "b", secret), ("c", "d", Label::BOTTOM)] {
            let (mut client, from, client_link) = side(&node, near);
            let (mut server, to, server_link) = side(&node, far);
            from.send.raise(&read(&node.store), sent);
            client.write_all(request.as_bytes()).await.unwrap();
            client.shutdown().await.unwrap();
            assert!(server.peer().await.unwrap().opaque);
            assert_eq!(all(&mut server).await.unwrap(), request);
            assert_eq!(to.receive.get().0.with_epoch(0), sent, "{request}");
            server.write_all(answer.as_bytes()).await.unwrap();
            server.shutdown().await.unwrap();
            assert_eq!(all(&mut client).await.unwrap(), answer);
            drop((client, server));
            near = client_link.await.unwrap().renew().await.unwrap();
            assert!(near.is_quiet());
            far = server_link.await.unwrap().renew().await.unwrap();
        }
        drop(far);
        near.io.read_u8().await.unwrap_err();
        assert!(!near.is_quiet(), "the server closed the link");
    }

    #[tokio::test]
    async fn link_closes_after_a_connection_that_did_not_end() {
        let node = node().await;
        let (near, far) = links(&node).await;
        let (mut client, _, link) = side(&node, near);
        let (mut server, ..) = side(&node, far);
        client.write_all(b"part").await.unwrap();
        drop(client);
        assert!(link.await.is_err());
        assert!(all(&mut server).await.is_err(), "the data is not complete");

        let (near, far) = links(&node).await;
        let (mut client, _, link) = side(&node, near);
        let (mut server, ..) = side(&node, far);
        client.shutdown().await.unwrap();
        drop(client);
        server.write_all(b"late").await.unwrap();
        assert!(link.await.unwrap().renew().await.is_err());
        // The first write can succeed, because the reset comes after it.
        let write = async {
            loop {
                server.write_all(b"more").await?;
                tokio::task::yield_now().await;
            }
        };
        let result: io::Result<()> = timeout(Duration::from_secs(5), write).await.unwrap();
        assert!(result.is_err());

        let (near, _far) = links(&node).await;
        let (mut client, _, link) = side(&node, near);
        client.shutdown().await.unwrap();
        client.abort();
        drop(client);
        assert!(link.await.is_err());
    }

    #[tokio::test]
    async fn idle_links_have_limits() {
        let node = node().await;
        let channel = links(&node).await.0.channel;
        let pod = Pod::new("pod/a".into(), proto::Pod::default(), None, 4 << 20);
        let to = |port| SocketAddr::from(([192, 0, 2, 1], port));
        let mut servers = Vec::new();
        let mut push = |port| {
            let (near, far) = tokio::io::duplex(1);
            servers.push(far);
            pod.links.push(Idle {
                to: to(port),
                since: Instant::now(),
                link: Link::new(Box::new(near), channel.clone()),
                _memory: pod.reserve(&node, IDLE_MEMORY).unwrap(),
            })
        };
        assert!(push(1));
        assert!((0..MAX_IDLE).all(|_| !push(2)));
        let take = |port| {
            let route = Route {
                address: to(port),
                node: Some(node.name.clone()),
            };
            pod.links.take(&node, &route)
        };
        assert!(take(1).is_none(), "the oldest link closed");
        let last = |change: fn(&mut Idle)| change(lock(&pod.links.0).idle.last_mut().unwrap());
        assert!(take(2).unwrap().1);
        last(|i| i.since -= RECENT);
        assert!(!take(2).unwrap().1);

        let age = |links: &mut [Idle]| links.iter_mut().for_each(|i| i.since -= IDLE);
        age(&mut lock(&pod.links.0).idle[1..]);
        assert!(pod.links.sweep());
        assert_eq!(lock(&pod.links.0).idle.len(), 1);
        age(&mut lock(&pod.links.0).idle);
        assert!(!pod.links.sweep());
        assert!(push(3), "the next link needs a new task");
        last(|i| i.link.opened -= MAX_AGE);
        assert!(take(3).is_none(), "the link is too old");
        assert!(!push(3));
        pod.disconnect();
        assert!(take(3).is_none());
        assert!(!push(3), "the task continues");

        servers.clear();
        let busy = tokio::sync::Semaphore::new(1);
        while tokio::task::coop::has_budget_remaining() {
            drop(busy.acquire().await);
        }
        assert!(take(3).is_none(), "the server closed the link");
    }

    #[tokio::test]
    async fn connection_starts_with_one_hello() {
        let node = node().await;
        let channel = links(&node).await.0.channel;
        let hello = TunnelHello {
            label: Label::BOTTOM.to_bytes().to_vec(),
            ..Default::default()
        };
        let hello = hello.encode_to_vec();
        for (kinds, is_valid) in [
            (&[HELLO, DATA, END][..], true),
            (&[HELLO, HELLO], false),
            (&[LABEL], false),
            (&[DATA], false),
            (&[END], false),
        ] {
            let mut input = BytesMut::new();
            for kind in kinds {
                frame(&mut input, *kind, if *kind == HELLO { &hello } else { b"" });
            }
            let (near, mut far) = tokio::io::duplex(1024);
            far.write_all(&input).await.unwrap();
            drop(far);
            let (mut tunnel, ..) = side(&node, Link::new(Box::new(near), channel.clone()));
            assert_eq!(all(&mut tunnel).await.is_ok(), is_valid, "{kinds:?}");
        }
    }

    #[tokio::test]
    async fn link_without_an_answer_is_not_used() {
        let node = node().await;
        let (near, far) = links(&node).await;
        let ((mut client, ..), (mut server, ..)) = (side(&node, near), side(&node, far));
        let answer = async {
            server.peer().await?;
            server.answer().await
        };
        let (is_answered, answer) = tokio::join!(client.is_answered(), answer);
        answer.unwrap();
        assert!(is_answered);

        let (near, _far) = links(&node).await;
        let (mut client, ..) = side(&node, near);
        assert!(!client.is_answered().await);
    }

    #[tokio::test]
    async fn head_and_body_go_out_in_one_frame() {
        let node = Node::for_test(0);
        let (near, mut far) = tokio::io::duplex(4 * MAX_DATA);
        let [channel, _] = Channel::pair("b");
        let (mut tunnel, ..) = side(&node, Link::new(Box::new(near), channel));
        tunnel.greet().await.unwrap();
        let mut stream = Prefixed::boxed("", Box::new(tunnel));
        assert!(stream.is_write_vectored());
        let mut buf = vec![0; 4 * MAX_DATA];
        assert_eq!(far.read_u8().await.unwrap(), HELLO);
        let hello = far.read_u32().await.unwrap() as usize;
        far.read_exact(&mut buf[..hello]).await.unwrap();

        let body = vec![b'b'; MAX_DATA];
        for size in [2, MAX_DATA] {
            let parts = [IoSlice::new(b"head"), IoSlice::new(&body[..size])];
            let sent = stream.write_vectored(&parts).await.unwrap();
            assert_eq!(sent, (4 + size).min(MAX_DATA));
            let n = far.read(&mut buf).await.unwrap();
            let mut want = BytesMut::new();
            frame(&mut want, DATA, &[b"head", &body[..sent - 4]].concat());
            assert_eq!(buf[..n], want[..]);
        }
    }
}
