//! Sockets in the network namespace of a pod.

use std::fs::File;
use std::io;
use std::mem::{MaybeUninit, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::path::Path;
use std::sync::LazyLock;

use socket2::{
    Domain, MaybeUninitSlice, MsgHdrMut, Protocol, SockAddr, SockRef, Socket, TcpKeepalive, Type,
};
use tokio::io::Interest;
use tokio::net::UdpSocket;

use crate::maps::{Flow, Maps};

const SO_NETNS_COOKIE: libc::c_int = 71;
const LISTEN_BACKLOG: i32 = 4096;
/// The sources of the connections to a sandbox. The network stack of a sandbox has the address of the
/// pod itself.
pub(crate) const GUEST_CLIENT: (Ipv4Addr, Ipv6Addr) = (
    Ipv4Addr::new(169, 254, 77, 1),
    Ipv6Addr::new(0xfd77, 0x6972, 0, 0, 0, 0, 0, 1),
);

static HOME: LazyLock<io::Result<File>> = LazyLock::new(|| File::open("/proc/self/ns/net"));

/// A network namespace.
pub struct Netns {
    file: Option<File>,
    /// The containers of the pod have a different network stack. The sockets here thus have the
    /// addresses of other hosts.
    is_sandbox: bool,
    /// The cookie that identifies the namespace in the `flows` map.
    pub cookie: u64,
}

impl Netns {
    /// Opens the namespace of a pod at `path`.
    pub fn open(path: &Path, is_sandbox: bool) -> io::Result<Self> {
        Self::new(Some(File::open(path)?), is_sandbox)
    }

    /// The namespace of this process.
    pub fn current() -> io::Result<Self> {
        Self::new(None, false)
    }

    fn new(file: Option<File>, is_sandbox: bool) -> io::Result<Self> {
        let mut netns = Self {
            file,
            is_sandbox,
            cookie: 0,
        };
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
        if self.is_sandbox {
            set_transparent(&socket, addr)?;
        }
        maps.map_or(Ok(()), |maps| maps.mark(&socket, &Flow::default()))?;
        socket.set_reuse_address(true)?;
        socket.bind(&addr.into())?;
        socket.listen(LISTEN_BACKLOG)?;
        tokio::net::TcpListener::from_std(socket.into())
    }

    /// Opens a UDP socket in the namespace that accepts data of applications. A different process
    /// cannot use the port at the same time, because the socket has no `SO_REUSEADDR`.
    pub fn bind_udp(&self, addr: SocketAddr, maps: &Maps) -> io::Result<Queries> {
        let socket = self.socket(addr, false)?;
        maps.mark(&socket, &Flow::default())?;
        let sandbox = if self.is_sandbox {
            match addr {
                SocketAddr::V4(_) => enable(&socket, libc::SOL_IP, libc::IP_RECVORIGDSTADDR)?,
                SocketAddr::V6(_) => enable(&socket, libc::SOL_IPV6, libc::IPV6_RECVORIGDSTADDR)?,
            }
            let file = self.file.as_ref().map(File::try_clone).transpose()?;
            Some(Self { file, ..*self })
        } else {
            None
        };
        socket.bind(&addr.into())?;
        let socket = UdpSocket::from_std(socket.into())?;
        Ok(Queries { socket, sandbox })
    }

    /// Makes a TCP socket for a connection to the application at `addr`. The kernel selects its source,
    /// unless the application is in a sandbox.
    pub fn client(&self, addr: SocketAddr) -> io::Result<Socket> {
        let socket = self.socket(addr, true)?;
        if self.is_sandbox {
            let source: IpAddr = match addr {
                SocketAddr::V4(_) => GUEST_CLIENT.0.into(),
                SocketAddr::V6(_) => GUEST_CLIENT.1.into(),
            };
            set_transparent(&socket, addr)?;
            // Without this option, the kernel does not use the port of a closed connection for some time.
            enable(&socket, libc::SOL_IP, libc::IP_BIND_ADDRESS_NO_PORT)?;
            socket.bind(&SocketAddr::new(source, 0).into())?;
        }
        Ok(socket)
    }

    /// Connects to `addr` from the namespace.
    pub async fn connect(&self, addr: SocketAddr) -> io::Result<tokio::net::TcpStream> {
        connect(self.socket(addr, true)?, addr).await
    }
}

/// A socket for the DNS queries of a network namespace.
pub struct Queries {
    socket: UdpSocket,
    /// The namespace of a sandbox.
    sandbox: Option<Netns>,
}

impl AsRawFd for Queries {
    fn as_raw_fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }
}

impl AsFd for Queries {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

#[cfg(test)]
impl From<UdpSocket> for Queries {
    fn from(socket: UdpSocket) -> Self {
        Self {
            socket,
            sandbox: None,
        }
    }
}

impl Queries {
    /// Receives a query. Returns its size, its client, and the resolver if the client is in a sandbox.
    pub async fn receive(
        &self,
        buffer: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, Option<SocketAddr>)> {
        if self.sandbox.is_none() {
            let (size, client) = self.socket.recv_from(buffer).await?;
            return Ok((size, client, None));
        }
        let receive = || receive_with_destination(&self.socket, buffer);
        self.socket.async_io(Interest::READABLE, receive).await
    }

    /// Sends an answer of `resolver`.
    pub async fn answer(
        &self,
        data: &[u8],
        client: SocketAddr,
        resolver: Option<SocketAddr>,
    ) -> io::Result<usize> {
        let (Some(netns), Some(resolver)) = (&self.sandbox, resolver) else {
            return self.socket.send_to(data, client).await;
        };
        let socket = netns.socket(resolver, false)?;
        set_transparent(&socket, resolver)?;
        // Answers of one resolver can have the same time.
        socket.set_reuse_address(true)?;
        socket.bind(&resolver.into())?;
        socket.send_to(data, &client.into())
    }

    /// Refuses new queries. The kernel then accepts only packets that the socket sends to itself.
    pub async fn stop(&self) -> io::Result<()> {
        self.socket.connect(self.socket.local_addr()?).await
    }

    /// Reports whether a query waits.
    pub fn is_waiting(&self) -> bool {
        // With an empty buffer, a socket in a map of eBPF always reports a query.
        let mut byte = [MaybeUninit::uninit()];
        SockRef::from(&self.socket).peek(&mut byte).is_ok()
    }
}

/// Permits addresses of other hosts as the local address of a socket.
fn set_transparent(socket: &Socket, family: SocketAddr) -> io::Result<()> {
    match family {
        SocketAddr::V4(_) => socket.set_ip_transparent_v4(true),
        SocketAddr::V6(_) => socket.set_ip_transparent_v6(true),
    }
}

/// Sets an option of the kernel that `socket2` does not have.
fn enable(socket: &Socket, level: libc::c_int, option: libc::c_int) -> io::Result<()> {
    let on: libc::c_int = 1;
    // SAFETY: the value is an int, and the size is its size.
    let r = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            option,
            (&raw const on).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn receive_with_destination(
    socket: &UdpSocket,
    buffer: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<SocketAddr>)> {
    let mut control = [MaybeUninit::new(0); 64];
    // SAFETY: the kernel writes only bytes that have a value.
    let data = unsafe { &mut *(std::ptr::from_mut(buffer) as *mut [MaybeUninit<u8>]) };
    let mut from = SockAddr::from(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0));
    let mut buffers = [MaybeUninitSlice::new(data)];
    let mut message = MsgHdrMut::new()
        .with_addr(&mut from)
        .with_buffers(&mut buffers)
        .with_control(&mut control);
    let size = SockRef::from(socket).recvmsg(&mut message, 0)?;
    let is_complete = message.control_len() > size_of::<libc::cmsghdr>();
    // SAFETY: all bytes had a value before the call, and the kernel writes only bytes that have one.
    let control = control.map(|byte| unsafe { byte.assume_init() });
    // The socket has one option with a control message: a `sockaddr_in` or a `sockaddr_in6`.
    let value = &control[size_of::<libc::cmsghdr>()..];
    let port = u16::from_be_bytes([value[2], value[3]]);
    let missing = || io::Error::other("a datagram has no address");
    let from = from
        .as_socket()
        .filter(|_| is_complete)
        .ok_or_else(missing)?;
    let to: Option<IpAddr> = match from {
        SocketAddr::V4(_) => value[4..].first_chunk::<4>().map(|ip| (*ip).into()),
        SocketAddr::V6(_) => value[8..].first_chunk::<16>().map(|ip| (*ip).into()),
    };
    Ok((size, from, Some((to.ok_or_else(missing)?, port).into())))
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
