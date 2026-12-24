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
        ready!(this.poll_drain(cx))?;
        let n = bufs.iter().map(|b| b.len()).sum::<usize>().min(MAX_DATA);
        this.announce();
        this.output.put_u8(DATA);
        this.output.put_u32(n as u32);
        let mut rest = n;
        for buf in bufs {
            let part = &buf[..buf.len().min(rest)];
            this.output.put_slice(part);
            rest -= part.len();
        }
        // The frame is in the buffer, so the bytes are accepted. The next call continues.
        if let Poll::Ready(Err(error)) = this.poll_drain(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(n))
    }

    fn is_write_vectored(&self) -> bool {
        true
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

#[cfg(test)]
mod tests {
    use std::io::IoSlice;

    use lattice::proto;
    use tokio::io::AsyncReadExt;

    use super::*;
    use crate::relay::Prefixed;

    #[tokio::test]
    async fn head_and_body_go_out_in_one_frame() {
        let node = Node::for_test(0);
        let pod = Pod::new("pod/a".into(), proto::Pod::default(), None, 0);
        let remote = Remote::new(&node, ([192, 0, 2, 1], 80).into(), 6, None).unwrap();
        let (near, mut far) = tokio::io::duplex(4 * MAX_DATA);
        let tunnel = Tunnel::open(Box::new(near), &node, &pod, &Arc::new(remote), false)
            .await
            .unwrap();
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
