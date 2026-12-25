//! Command line, background tasks, and shutdown.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::Parser;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tracing_subscriber::EnvFilter;
use wire::config;
use wire::keys::{Keys, Lifetime};
use wire::names::Names;
use wire::node::Node;

const HOUR: Duration = Duration::from_secs(3600);
/// The controller sets the end of each key. The values here are the values before its answer.
const LIVE_KEY: Lifetime = Lifetime {
    rotation: Duration::from_secs(1800),
    validity: Duration::from_secs(600),
};
const STORED_KEY: Lifetime = Lifetime {
    rotation: HOUR.saturating_mul(24),
    validity: HOUR.saturating_mul(24 * 7),
};
/// Events and receipts that wait for the agent.
const REPORTS: usize = 8192;
/// The time to send the last events and receipts.
const FLUSH: Duration = Duration::from_secs(3);
const MAX_CLIENTS: usize = 16;

/// Node proxy of Rhodamine. It reads its configuration from the agent.
#[derive(Parser)]
#[command(name = "wire", version)]
struct Args {
    /// Name of this node
    #[arg(long, env = "NODE_NAME")]
    node_name: String,
    /// Directory of the agent socket
    #[arg(long, default_value = "/run/rhodamine")]
    state_dir: PathBuf,
    /// Directory of the pinned maps
    #[arg(long, default_value = "/sys/fs/bpf/rhodamine")]
    pin_path: PathBuf,
    /// Address of /metrics
    #[arg(long, default_value = ":9465")]
    metrics_listen_address: String,
    /// Address of /healthz and /readyz
    #[arg(long, default_value = "127.0.0.1:9468")]
    health_listen_address: String,
    /// Resolver for the exact DNS names in policies; the default is the first one in /etc/resolv.conf
    #[arg(long)]
    resolver: Option<IpAddr>,
    /// Memory limit for the buffers of each pod, in MiB
    #[arg(long, default_value_t = 512, value_parser = clap::value_parser!(u32).range(256..=1 << 20))]
    pod_memory_mib: u32,
    /// Seconds that open connections get to end after SIGTERM
    #[arg(long, default_value_t = 25)]
    drain_seconds: u64,
    /// Log filter, for example `info` or `wire=debug`
    #[arg(long, default_value = "info")]
    log_level: EnvFilter,
}

/// Runs the proxy until SIGTERM or SIGINT.
pub fn main() -> Result<()> {
    let args = Args::parse();
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(args.log_level.clone())
        .with_writer(io::stderr)
        .init();
    raise_file_limit().context("raising the limit of open files")?;
    tokio::runtime::Builder::new_multi_thread()
        // More threads for large bodies would let one pod use the memory of the others.
        .max_blocking_threads(16)
        .enable_all()
        .build()?
        .block_on(run(args))
}

async fn run(args: Args) -> Result<()> {
    let resolver = match args.resolver {
        Some(ip) => ip,
        None => {
            let conf =
                std::fs::read_to_string("/etc/resolv.conf").context("reading /etc/resolv.conf")?;
            nameserver(&conf).context("/etc/resolv.conf has no nameserver; set --resolver")?
        }
    };
    let (mut terminate, mut interrupt) = (
        signal(SignalKind::terminate())?,
        signal(SignalKind::interrupt())?,
    );
    let metrics_listener = listen(&args.metrics_listen_address)
        .await
        .context("opening the metrics address")?;
    let health_listener = listen(&args.health_listen_address)
        .await
        .context("opening the health address")?;
    let (sender, reports) = mpsc::channel(REPORTS);
    let memory = args.pod_memory_mib as usize * (1 << 20);
    let keys = Keys::new(LIVE_KEY, STORED_KEY)?;
    let node = Node::new(
        args.node_name,
        args.pin_path,
        SocketAddr::new(resolver, 53),
        memory,
        keys,
        sender,
    )?;

    let mut background = JoinSet::new();
    background.spawn(serve(node.clone(), metrics_listener, metrics));
    background.spawn(serve(node.clone(), health_listener, health));
    background.spawn(node.clone().beat());
    background.spawn(Names::clean(node.clone()));
    let mut stream = tokio::spawn(config::run(
        node.clone(),
        args.state_dir.join("agent.sock"),
        reports,
    ));
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
        ended = background.join_next() => bail!("a background task ended: {ended:?}"),
        ended = &mut stream => bail!("the configuration task ended: {ended:?}"),
    }
    tracing::info!("draining");
    node.shutdown(Duration::from_secs(args.drain_seconds)).await;
    if timeout(FLUSH, stream).await.is_err() {
        tracing::warn!("the agent did not get the last events");
    }
    Ok(())
}

/// Each connection needs two or more files, and the soft limit is often 1024.
fn raise_file_limit() -> io::Result<()> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is valid for writes.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } < 0 {
        return Err(io::Error::last_os_error());
    }
    limit.rlim_cur = limit.rlim_max;
    // SAFETY: `limit` is valid for reads.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn nameserver(conf: &str) -> Option<IpAddr> {
    conf.lines().find_map(|line| {
        let mut words = line.split_ascii_whitespace();
        (words.next() == Some("nameserver")).then(|| words.next()?.parse().ok())?
    })
}

/// Opens `host:port`, or `:port` on all addresses.
async fn listen(address: &str) -> Result<TcpListener> {
    if let Some(port) = address.strip_prefix(':') {
        let port = port.parse()?;
        let all: [SocketAddr; 2] = [
            (Ipv6Addr::UNSPECIFIED, port).into(),
            (Ipv4Addr::UNSPECIFIED, port).into(),
        ];
        return Ok(TcpListener::bind(&all[..]).await?);
    }
    Ok(TcpListener::bind(address).await?)
}

/// Gives the response for a path.
type Answer = fn(&Node, &str) -> (StatusCode, String);

/// Serves one address. Each address has its own limit of clients, so that the clients of the metrics
/// cannot stop the probes of the kubelet.
async fn serve(node: Arc<Node>, listener: TcpListener, answer: Answer) {
    let clients = Arc::new(Semaphore::new(MAX_CLIENTS));
    loop {
        let Ok(permit) = clients.clone().acquire_owned().await else {
            return;
        };
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                tracing::warn!(%error, "connection for metrics or health not accepted");
                // A loop without a delay blocks a CPU while there are no free files.
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let node = node.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let service = service_fn(|request: Request<Incoming>| {
                let (status, text) = answer(&node, request.uri().path());
                let response = Response::builder()
                    .status(status)
                    .header("content-type", "text/plain; version=0.0.4")
                    .body(Full::<Bytes>::from(text));
                async { response }
            });
            let mut builder = http1::Builder::new();
            builder.timer(TokioTimer::new()).keep_alive(false);
            drop(
                timeout(
                    Duration::from_secs(10),
                    builder.serve_connection(TokioIo::new(stream), service),
                )
                .await,
            );
        });
    }
}

fn metrics(node: &Node, path: &str) -> (StatusCode, String) {
    match path {
        "/metrics" => (StatusCode::OK, node.metrics.text()),
        _ => (StatusCode::NOT_FOUND, String::new()),
    }
}

fn health(node: &Node, path: &str) -> (StatusCode, String) {
    match path {
        "/healthz" => (StatusCode::OK, String::new()),
        "/readyz" if node.is_ready() => (StatusCode::OK, String::new()),
        "/readyz" => (
            StatusCode::SERVICE_UNAVAILABLE,
            "the configuration or the keys are not complete\n".into(),
        ),
        _ => (StatusCode::NOT_FOUND, String::new()),
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::*;

    #[tokio::test]
    async fn clients_of_the_metrics_do_not_stop_the_probes() {
        let node = Node::new(
            "a".into(),
            "/".into(),
            ([127, 0, 0, 1], 53).into(),
            1 << 20,
            Keys::new(LIVE_KEY, STORED_KEY).unwrap(),
            mpsc::channel(1).0,
        )
        .unwrap();
        let mut addresses = Vec::new();
        for answer in [metrics as Answer, health] {
            let listener = listen("127.0.0.1:0").await.unwrap();
            addresses.push(listener.local_addr().unwrap());
            tokio::spawn(serve(node.clone(), listener, answer));
        }
        let get = async |address, path| {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let request = format!("GET {path} HTTP/1.1\r\nhost: a\r\n\r\n");
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut status = [0; 12];
            stream.read_exact(&mut status).await.unwrap();
            String::from_utf8_lossy(&status[9..]).into_owned()
        };
        for (at, path, status) in [
            (0, "/metrics", "200"),
            (0, "/healthz", "404"),
            (1, "/readyz", "503"),
            (1, "/metrics", "404"),
        ] {
            assert_eq!(get(addresses[at], path).await, status, "{at} {path}");
        }
        let mut silent = Vec::new();
        for _ in 0..MAX_CLIENTS + 1 {
            silent.push(TcpStream::connect(addresses[0]).await.unwrap());
        }
        // The server takes the permit for a client before it waits for the client.
        for _ in 0..2 {
            let probe = timeout(Duration::from_secs(5), get(addresses[1], "/healthz"));
            assert_eq!(probe.await.unwrap(), "200");
        }
    }

    #[test]
    fn first_nameserver() {
        let conf = "# nameserver 1.1.1.1\nsearch a b\nnameserver fe80::1%eth0\nnameserver\t10.0.0.10\nnameserver 10.0.0.11";
        assert_eq!(nameserver(conf), Some(Ipv4Addr::new(10, 0, 0, 10).into()));
        assert_eq!(nameserver("search a"), None);
    }
}
