//! Sockets in the network namespace of a pod.

use std::fs::File;
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsFd, AsRawFd};
use std::path::Path;
use std::sync::LazyLock;

use socket2::{Domain, Protocol, SockRef, Socket, TcpKeepalive, Type};

use crate::maps::{Flow, Maps};

const SO_NETNS_COOKIE: libc::c_int = 71;
const LISTEN_BACKLOG: i32 = 4096;

static HOME: LazyLock<io::Result<File>> = LazyLock::new(|| File::open("/proc/self/ns/net"));

/// A network namespace.
pub struct Netns {
    file: Option<File>,
    /// The cookie that identifies the namespace in the `flows` map.
    pub cookie: u64,
}

impl Netns {
    /// Opens the namespace at `path`.
    pub fn open(path: &Path) -> io::Result<Self> {
        Self::new(Some(File::open(path)?))
    }

    /// The namespace of this process.
    pub fn current() -> io::Result<Self> {
        Self::new(None)
    }

    fn new(file: Option<File>) -> io::Result<Self> {
        let mut netns = Self { file, cookie: 0 };
        let socket = netns.run(|| Socket::new(Domain::IPV4, Type::DGRAM, None))?;
        let mut len = size_of::<u64>() as libc::socklen_t;
        // SAFETY: the buffer is a u64, and `len` is its size.
        let r = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                SO_NETNS_COOKIE,
                (&raw mut netns.cookie).cast(),
                &mut len,
            )
        };
        if r < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(netns)
        }
    }

    /// Runs `f` with this thread in the namespace. `f` must not block, and it must not be async.
    fn run<T>(&self, f: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        struct Return<'a>(&'a File);
        impl Drop for Return<'_> {
            fn drop(&mut self) {
                if setns(self.0).is_err() {
                    // The thread would open the sockets of other pods in this namespace.
                    std::process::abort();
                }
            }
        }
        let Some(file) = &self.file else { return f() };
        let home = HOME
            .as_ref()
            .map_err(|e| io::Error::new(e.kind(), e.to_string()))?;
        setns(file)?;
        let _return = Return(home);
        f()
    }

    /// Makes a non-blocking socket in the namespace.
    pub fn socket(&self, family: SocketAddr, tcp: bool) -> io::Result<Socket> {
        let (kind, protocol) = if tcp {
            (Type::STREAM, Protocol::TCP)
        } else {
            (Type::DGRAM, Protocol::UDP)
        };
        let socket = self.run(|| {
            Socket::new(
                Domain::for_address(family),
                kind.nonblocking(),
                Some(protocol),
            )
        })?;
        if family.is_ipv6() {
            socket.set_only_v6(true)?;
        }
        Ok(socket)
    }

    /// Opens a TCP listener in the namespace. With `maps`, it accepts data of applications.
    pub fn listen(
        &self,
        addr: SocketAddr,
        maps: Option<&Maps>,
    ) -> io::Result<tokio::net::TcpListener> {
        let socket = self.socket(addr, true)?;
        maps.map_or(Ok(()), |maps| maps.mark(&socket, &Flow::default()))?;
        socket.set_reuse_address(true)?;
        socket.bind(&addr.into())?;
        socket.listen(LISTEN_BACKLOG)?;
        tokio::net::TcpListener::from_std(socket.into())
    }

    /// Opens a UDP socket in the namespace that accepts data of applications. A different process
    /// cannot use the port at the same time, because the socket has no `SO_REUSEADDR`.
    pub fn bind_udp(&self, addr: SocketAddr, maps: &Maps) -> io::Result<tokio::net::UdpSocket> {
        let socket = self.socket(addr, false)?;
        maps.mark(&socket, &Flow::default())?;
        socket.bind(&addr.into())?;
        tokio::net::UdpSocket::from_std(socket.into())
    }

    /// Connects to `addr` from the namespace.
    pub async fn connect(&self, addr: SocketAddr) -> io::Result<tokio::net::TcpStream> {
        connect(self.socket(addr, true)?, addr).await
    }
}

/// Connects a socket to `addr`.
pub async fn connect(socket: Socket, addr: SocketAddr) -> io::Result<tokio::net::TcpStream> {
    let stream = tokio::net::TcpSocket::from_std_stream(socket.into())
        .connect(addr)
        .await?;
    configure(&stream)?;
    Ok(stream)
}

fn setns(ns: &File) -> io::Result<()> {
    // SAFETY: setns(2) with an open file descriptor has no memory effects.
    if unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNET) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Sets the options of each proxied connection. Keepalive finds peers that
/// disappeared, because idle connections have no timeout.
pub fn configure(stream: &impl AsFd) -> io::Result<()> {
    let socket = SockRef::from(stream);
    socket.set_tcp_nodelay(true)?;
    socket.set_tcp_keepalive(
        &TcpKeepalive::new()
            .with_time(std::time::Duration::from_secs(60))
            .with_interval(std::time::Duration::from_secs(15))
            .with_retries(4),
    )
}
