//! Frames between two proxies (RFC section 5.3): a type byte, a 32-bit length, and the payload.
//! Each side sends `HELLO` first, and `LABEL` before the first data that follows a label change.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::{Buf, BufMut, BytesMut};
use lattice::Label;
use lattice::proto::TunnelHello;
use prost::Message;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::node::Node;
use crate::pod::Pod;
use crate::relay::{Io, Remote, Stream};
use crate::sync::read;

const HELLO: u8 = 1;
const LABEL: u8 = 2;
const DATA: u8 = 3;

const HEADER: usize = 5;
const MAX_DATA: usize = 64 << 10;
const MAX_CONTROL: usize = 4 << 10;

/// A stream that carries its label. The marks of `remote` belong to the connection of the
/// application, so they stay when that connection uses a new tunnel.
pub struct Tunnel {
    io: Io,
    node: Arc<Node>,
    remote: Arc<Remote>,
    hello: TunnelHello,
    output: BytesMut,
    /// The number of changes of the mark in the last frame. `None` before `HELLO`.
    sent: Option<u64>,
    input: BytesMut,
    /// The rest of the current `DATA` frame.
    data: usize,
    peer: Option<TunnelHello>,
}

impl Tunnel {
    /// Makes a tunnel on an authenticated stream, and sends `HELLO`.
    pub async fn open(
        io: Io,
        node: &Arc<Node>,
        pod: &Pod,
        remote: &Arc<Remote>,
        opaque: bool,
    ) -> io::Result<Self> {
        let hello = TunnelHello {
            source_workload_id: pod.workload_id(node),
            label: Vec::new(),
            opaque,
        };
        let (output, input) = (BytesMut::new(), BytesMut::new());
        let mut tunnel = Self {
            io,
            node: node.clone(),
            remote: remote.clone(),
            hello,
            output,
            sent: None,
            input,
            data: 0,
            peer: None,
        };
        tunnel.announce();
        tunnel.flush().await?;
        Ok(tunnel)
    }

    /// Reads the `HELLO` of the peer.
    pub async fn peer(&mut self) -> io::Result<TunnelHello> {
        std::future::poll_fn(|cx| {
            while self.peer.is_none() {
                ready!(self.poll_frame(cx))?;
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
            frame(&mut self.output, HELLO, &hello);
        } else {
            frame(&mut self.output, LABEL, &label);
        }
        self.sent = Some(count);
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

    /// Reads one frame header, and the payload of a control frame. Returns false at the end.
    fn poll_frame(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        if !ready!(self.poll_fill(cx, HEADER))? {
            let end = if self.input.is_empty() {
                Ok(false)
            } else {
                Err(io::ErrorKind::UnexpectedEof.into())
            };
            return Poll::Ready(end);
        }
        let mut header = &self.input[..];
        let (kind, length) = (header.get_u8(), header.get_u32() as usize);
        if (kind == HELLO) != self.peer.is_none() {
            return Poll::Ready(Err(invalid("a tunnel starts with one HELLO")));
        }
        if kind == DATA && length <= MAX_DATA {
            self.input.clear();
            self.data = length;
            return Poll::Ready(Ok(true));
        }
        if !matches!(kind, HELLO | LABEL) || length > MAX_CONTROL - HEADER {
            return Poll::Ready(Err(invalid("the tunnel frame is not valid")));
        }
        if !ready!(self.poll_fill(cx, HEADER + length))? {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        let payload = &self.input[HEADER..];
        if kind == HELLO {
            let hello =
                TunnelHello::decode(payload).map_err(|_| invalid("the HELLO is not valid"))?;
            self.absorb(&hello.label)?;
            self.peer = Some(hello);
        } else {
            self.absorb(payload)?;
        }
        self.input.clear();
        Poll::Ready(Ok(true))
    }

    fn absorb(&self, label: &[u8]) -> io::Result<()> {
        let label = label
            .try_into()
            .map_err(|_| invalid("the label in a tunnel frame is not valid"))?;
        let store = read(&self.node.store);
        let label = store
            .verifier
            .translate(Label::from_bytes(label))
            .map_err(io::Error::other)?;
        self.remote.receive.raise(&store, label);
        Ok(())
    }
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
        self.io.abort();
    }
}

impl AsyncRead for Tunnel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while this.data == 0 {
            if !ready!(this.poll_frame(cx))? {
                return Poll::Ready(Ok(()));
            }
        }
        let mut part = buf.take(this.data);
        ready!(Pin::new(&mut this.io).poll_read(cx, &mut part))?;
        let n = part.filled().len();
        if n == 0 && buf.remaining() > 0 {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        // SAFETY: `part` is the unfilled part of `buf`, and the reader initialized `n` bytes of it.
        unsafe { buf.assume_init(n) };
        buf.advance(n);
        this.data -= n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Tunnel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        ready!(this.poll_drain(cx))?;
        let n = buf.len().min(MAX_DATA);
        this.announce();
        frame(&mut this.output, DATA, &buf[..n]);
        // The frame is in the buffer, so the bytes are accepted. The next call continues.
        if let Poll::Ready(Err(error)) = this.poll_drain(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
