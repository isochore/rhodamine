//! Governed pods of this node, and the subjects in them.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use lattice::Label;
use lattice::proto::{self, Event, Granularity, PodState, event::Kind, pod_state::State};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::config::Store;
use crate::lease::{Lease, Leases};
use crate::maps::{Maps, TCP, UDP};
use crate::names::Resolver;
use crate::netns::{self, Netns};
use crate::node::{Description, Listener, Node};
use crate::policy::{Policy, Traffic, Violation};
use crate::relay::denied;
use crate::sync::{lock, read};
use crate::tunnel::Links;
use crate::{inbound, outbound};

pub(crate) const OUTBOUND_PORT: u16 = 15480;
pub(crate) const DNS_PORT: u16 = 15481;
/// The buffers of one connection on both sides, and of its TLS sessions.
pub(crate) const CONNECTION: usize = 128 << 10;
/// The unit of the memory limit of a pod.
const KIB: usize = 1 << 10;
/// The events and receipts of one pod in the queue for the agent. All pods of the node share the queue.
pub const MAX_REPORTS: usize = 1024;
const RETRY: Duration = Duration::from_secs(1);
const LOOPBACK: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::LOCALHOST),
    IpAddr::V6(Ipv6Addr::LOCALHOST),
];

/// The configuration of a pod that can change.
pub struct Conf {
    pub pod: proto::Pod,
    /// `None` if the policy set of the pod is not available. All flows then fail.
    pub policy: Option<Arc<Policy>>,
}

/// A governed pod.
pub struct Pod {
    pub name: String,
    pub slot: u32,
    pub cgroup_id: u64,
    netns_path: String,
    /// The containers have their own network stack, so the node sees no process of the pod.
    is_sandbox: bool,
    conf: watch::Sender<Arc<Conf>>,
    netns: OnceLock<Netns>,
    pub leases: Arc<Leases>,
    pub links: Links,
    pub tasks: TaskTracker,
    stop: CancellationToken,
    /// Stops the open connections.
    disconnect: Mutex<CancellationToken>,
    /// The memory that is left, in KiB.
    pub memory: Arc<Semaphore>,
    /// The events and receipts that the pod can add to the queue for the agent.
    pub reports: Arc<Semaphore>,
    /// The accept loops own the listeners, so that a drain closes them.
    inbound: OnceLock<Vec<Weak<TcpListener>>>,
    outbound: OnceLock<Vec<Outbound>>,
    listening: AtomicBool,
}

/// A listener for the application, with its address and its protocol.
type Outbound = (SocketAddr, u8, Weak<Listener>);

impl Pod {
    /// Makes a pod without listeners. `memory` is the limit in bytes.
    pub fn new(name: String, pod: proto::Pod, policy: Option<Arc<Policy>>, memory: usize) -> Self {
        let stop = CancellationToken::new();
        Self {
            name,
            slot: pod.slot,
            cgroup_id: pod.cgroup_id,
            netns_path: pod.netns_path.clone(),
            is_sandbox: pod.sandbox,
            conf: watch::Sender::new(Arc::new(Conf { pod, policy })),
            netns: OnceLock::new(),
            leases: Arc::default(),
            links: Links::default(),
            tasks: TaskTracker::new(),
            disconnect: Mutex::new(stop.child_token()),
            stop,
            memory: Arc::new(Semaphore::new(memory / KIB)),
            reports: Arc::new(Semaphore::new(MAX_REPORTS)),
            inbound: OnceLock::new(),
            outbound: OnceLock::new(),
            listening: AtomicBool::new(false),
        }
    }

    /// Reports whether the sockets and the label slot stay valid with a new configuration.
    pub fn is_same(&self, pod: &proto::Pod) -> bool {
        (self.slot, self.cgroup_id, &self.netns_path) == (pod.slot, pod.cgroup_id, &pod.netns_path)
            && self.is_sandbox == pod.sandbox
    }

    /// Replaces the configuration.
    pub fn set(&self, pod: proto::Pod, policy: Option<Arc<Policy>>) {
        self.conf.send_replace(Arc::new(Conf { pod, policy }));
    }

    /// The configuration.
    pub fn conf(&self) -> impl std::ops::Deref<Target = proto::Pod> {
        struct Current(Arc<Conf>);
        impl std::ops::Deref for Current {
            type Target = proto::Pod;
            fn deref(&self) -> &proto::Pod {
                &self.0.pod
            }
        }
        Current(self.conf.borrow().clone())
    }

    /// The SPIFFE ID.
    pub fn workload_id(&self, node: &Node) -> String {
        let conf = self.conf();
        node.workload_id(&conf.namespace, &conf.service_account)
    }

    /// Receives configuration changes.
    pub fn changes(&self) -> watch::Receiver<Arc<Conf>> {
        self.conf.subscribe()
    }

    /// The current policy set.
    pub fn policy(&self) -> io::Result<Arc<Policy>> {
        self.conf
            .borrow()
            .policy
            .clone()
            .ok_or_else(|| io::Error::other("the pod has no policy set"))
    }

    /// The scope of the labels with a policy set. A sandbox has no process on the node, so all its
    /// processes have one label.
    pub fn granularity(&self, policy: &Policy) -> Granularity {
        match policy.granularity {
            Granularity::Task if self.is_sandbox => Granularity::Sandbox,
            granularity => granularity,
        }
    }

    /// Reports whether the subjects of the pod are processes.
    pub fn is_task_scope(&self) -> io::Result<bool> {
        Ok(self.granularity(&*self.policy()?) == Granularity::Task)
    }

    /// The network namespace.
    pub fn netns(&self) -> io::Result<&Netns> {
        self.netns
            .get()
            .ok_or_else(|| io::Error::other("the network namespace is not open"))
    }

    /// Takes a part of the memory limit, so that one pod cannot use the memory of the others.
    pub fn reserve(&self, node: &Arc<Node>, bytes: usize) -> io::Result<Reservation> {
        let none = self
            .memory
            .clone()
            .try_acquire_many_owned(0)
            .map_err(io::Error::other)?;
        let mut reservation = Reservation {
            node: node.clone(),
            permit: none,
        };
        reservation.resize(bytes)?;
        Ok(reservation)
    }

    /// Permits one more connection.
    pub fn admit(&self, node: &Arc<Node>) -> io::Result<Reservation> {
        self.reserve(node, CONNECTION)
    }

    /// Runs a connection of the pod until it ends or the pod stops.
    pub fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
        let stop = lock(&self.disconnect).clone();
        self.tasks
            .spawn(async move { stop.run_until_cancelled_owned(task).await });
    }

    /// Runs a task until it ends or the pod stops. It continues after [`Self::disconnect`].
    pub fn spawn_until_stop(&self, task: impl Future<Output = ()> + Send + 'static) {
        let stop = self.stop.clone();
        self.tasks
            .spawn(async move { stop.run_until_cancelled_owned(task).await });
    }

    /// Ends the open connections, so that the applications connect again. The listeners continue.
    pub fn disconnect(&self) {
        let next = self.stop.child_token();
        std::mem::replace(&mut *lock(&self.disconnect), next).cancel();
        self.links.clear();
    }

    /// Steers inbound connections to the listeners of the pod. In a sandbox, no program can change the
    /// destination of an outbound connection, so the kernel steers it too.
    pub fn steer(&self, maps: &Maps) -> io::Result<()> {
        for ip in &self.conf().ips {
            let ip: IpAddr = ip.parse().map_err(io::Error::other)?;
            for listener in self
                .inbound
                .get()
                .into_iter()
                .flatten()
                .filter_map(Weak::upgrade)
            {
                if listener.local_addr()?.is_ipv4() == ip.is_ipv4() {
                    maps.listen(ip, listener.as_fd())?;
                }
            }
            let outbound = self.outbound.get().filter(|_| self.is_sandbox);
            for (local, protocol, listener) in outbound.into_iter().flatten() {
                if let Some(listener) = listener.upgrade()
                    && local.is_ipv4() == ip.is_ipv4()
                {
                    maps.listen_to_guest(ip, *local, *protocol, listener.as_fd())?;
                }
            }
        }
        Ok(())
    }

    /// Tells the agent that the current configuration is in effect.
    pub async fn report_listening(&self, node: &Node) {
        let conf = self.conf.borrow().clone();
        let governed = !conf.pod.policy_set.is_empty() && conf.policy.is_some();
        if governed && self.listening.load(Ordering::Acquire) {
            let (name, generation) = (self.name.clone(), conf.pod.generation);
            node.pod_state(PodState {
                name,
                state: State::Listening.into(),
                generation,
            })
            .await;
        }
    }

    /// Stops all tasks. It is possible to call this more than once.
    pub async fn close(&self) {
        self.stop.cancel();
        self.tasks.close();
        self.tasks.wait().await;
    }

    async fn open(self: &Arc<Self>, node: &Arc<Node>) -> io::Result<()> {
        if self.netns_path.is_empty() {
            let netns = Netns::current()?;
            node.host
                .get_or_try_init(|| async { serve(node, None, &netns).map(drop) })
                .await?;
            let _ = self.netns.set(netns);
            return Ok(());
        }
        let netns = Netns::open(Path::new(&self.netns_path), self.is_sandbox)?;
        let mut inbound = Vec::new();
        for ip in LOOPBACK {
            match netns.listen(SocketAddr::new(ip, 0), None) {
                Ok(listener) => inbound.push(Arc::new(listener)),
                Err(error) if is_absent(ip, &error) => {}
                Err(error) => return Err(error),
            }
        }
        let outbound = serve(node, Some(self), &netns)?;
        let _ = self.netns.set(netns);
        let _ = self.outbound.set(outbound);
        let _ = self
            .inbound
            .set(inbound.iter().map(Arc::downgrade).collect());
        for listener in inbound {
            let (node, pod) = (node.clone(), self.clone());
            self.spawn_until_stop(accept(node.clone(), listener, move |stream, client| {
                inbound::accept(&node, &pod, stream, client)
            }));
        }
        self.steer(&*node.maps()?)
    }
}

/// A part of the memory limit of a pod. It returns when this drops.
pub struct Reservation {
    node: Arc<Node>,
    permit: OwnedSemaphorePermit,
}

impl Reservation {
    /// Changes the part to `bytes`. This can fail only if the part increases.
    pub fn resize(&mut self, bytes: usize) -> io::Result<()> {
        let (old, new) = (self.permit.num_permits(), bytes.div_ceil(KIB));
        if new <= old {
            drop(self.permit.split(old - new));
            return Ok(());
        }
        let more = u32::try_from(new - old).ok().and_then(|n| {
            self.permit
                .semaphore()
                .clone()
                .try_acquire_many_owned(n)
                .ok()
        });
        let Some(more) = more else {
            self.node.metrics.count(|m| &m.memory_refused);
            return Err(io::Error::new(
                io::ErrorKind::QuotaExceeded,
                "the pod is at its memory limit",
            ));
        };
        self.permit.merge(more);
        Ok(())
    }
}

/// Opens the listeners of a pod. It tries again after an error, because the pod has no network until
/// they are open.
pub async fn run(node: Arc<Node>, pod: Arc<Pod>, previous: Option<Arc<Pod>>) {
    if let Some(previous) = previous {
        previous.close().await;
    }
    while let Err(error) = pod.open(&node).await {
        tracing::warn!(pod = pod.name, %error, "listeners not open");
        if pod
            .stop
            .run_until_cancelled(tokio::time::sleep(RETRY))
            .await
            .is_none()
        {
            return;
        }
    }
    pod.listening.store(true, Ordering::Release);
    pod.report_listening(&node).await;
}

/// Serves outbound connections and DNS in a namespace. Without `owner`, the flow gives the pod.
fn serve(node: &Arc<Node>, owner: Option<&Arc<Pod>>, netns: &Netns) -> io::Result<Vec<Outbound>> {
    let maps = node.maps()?;
    let mut outbound: Vec<Outbound> = Vec::new();
    let mut tcp = Vec::new();
    let mut dns = Vec::new();
    for ip in LOOPBACK {
        let address = SocketAddr::new(ip, OUTBOUND_PORT);
        let listener = match netns.listen(address, Some(&maps)) {
            Ok(listener) => Arc::new(listener),
            Err(error) if is_absent(ip, &error) => continue,
            Err(error) => return Err(error),
        };
        outbound.push((address, TCP, Arc::downgrade(&listener) as Weak<_>));
        tcp.push(listener);
        let address = SocketAddr::new(ip, DNS_PORT);
        let udp = Arc::new(netns.bind_udp(address, &maps)?);
        let listener = Arc::new(netns.listen(address, Some(&maps))?);
        outbound.push((address, UDP, Arc::downgrade(&udp) as Weak<_>));
        outbound.push((address, TCP, Arc::downgrade(&listener) as Weak<_>));
        dns.push((udp, listener));
    }
    for (_, _, listener) in &outbound {
        node.listens(listener.clone());
    }
    // From here, new maps get the marks again.
    maps.labels.check()?;
    let cookie = netns.cookie;
    let spawn = |task: std::pin::Pin<Box<dyn Future<Output = ()> + Send>>| match owner {
        Some(pod) => pod.spawn_until_stop(node.tasks.track_future(task)),
        None => drop(node.tasks.spawn(task)),
    };
    for listener in tcp {
        let (state, owner) = (node.clone(), owner.cloned());
        spawn(Box::pin(accept(
            node.clone(),
            listener,
            move |stream, _| outbound::accept(&state, owner.as_ref(), stream),
        )));
    }
    for (udp, listener) in dns {
        let forwarder = crate::dns::Dns::new(Resolver::new(node.clone(), owner.cloned(), cookie));
        let (node, other) = (node.clone(), forwarder.clone());
        spawn(Box::pin(async move {
            let udp = forwarder.serve_udp(udp, &node.stop);
            if let Err(error) = tokio::try_join!(udp, other.serve_tcp(listener, &node.stop)) {
                tracing::error!(%error, "DNS listener failed");
            }
        }));
    }
    Ok(outbound)
}

/// Reports whether an error means that the namespace has no IPv6.
fn is_absent(ip: IpAddr, error: &io::Error) -> bool {
    ip.is_ipv6()
        && matches!(
            error.raw_os_error(),
            Some(libc::EADDRNOTAVAIL | libc::EAFNOSUPPORT)
        )
}

async fn accept(
    node: Arc<Node>,
    listener: Arc<TcpListener>,
    handle: impl Fn(TcpStream, SocketAddr) -> io::Result<()> + Send + 'static,
) {
    while let Some(accepted) = node.stop.run_until_cancelled(listener.accept()).await {
        let handled = match accepted {
            Ok((stream, client)) => netns::configure(&stream).and_then(|()| handle(stream, client)),
            Err(error) => {
                // The usual reason is the limit of open files. A loop without a delay blocks a CPU.
                tokio::time::sleep(Duration::from_millis(50)).await;
                Err(error)
            }
        };
        if let Err(error) = handled {
            tracing::debug!(%error, "connection rejected");
        }
    }
}

/// The process at the other end of a connection. In `TaskScope`, eBPF gives the label of the data that
/// the process sends, and gets the label of the data that it receives.
pub struct Task(Mutex<TaskState>);

struct TaskState {
    /// This proxy can have more than one connection to the application for one client.
    open: Vec<Open>,
    /// The label of the data from connections that ended, because it can still be in a buffer.
    /// `None` if a label was not available.
    sent: Option<Label>,
    /// The label of all data that the process received.
    received: Label,
}

struct Open {
    /// The socket that opened the connection.
    cookie: u64,
    /// If this proxy opened the connection, this is false before the first data of the process. eBPF
    /// deletes the label of a connection that the process refuses.
    needs_label: bool,
}

impl Task {
    /// Makes the state. A UDP socket of the application has its cookie here, because eBPF deletes its
    /// labels.
    pub fn new(cookie: Option<u64>) -> Self {
        let needs_label = true;
        Self(Mutex::new(TaskState {
            open: Vec::from_iter(cookie.map(|cookie| Open {
                cookie,
                needs_label,
            })),
            sent: Some(Label::BOTTOM),
            received: Label::BOTTOM,
        }))
    }

    fn label(&self, maps: &Maps, store: &Store) -> io::Result<Label> {
        let state = lock(&self.0);
        let sent = state.sent.ok_or(io::ErrorKind::NotFound)?;
        let mut label = store.carry(sent);
        for open in &state.open {
            match maps.label_from(open.cookie)? {
                Some(from) => label = label.join(from),
                None if !open.needs_label => {}
                None => return Err(io::ErrorKind::NotFound.into()),
            }
        }
        Ok(label)
    }

    fn join(&self, maps: &Maps, store: &Store, label: Label) -> io::Result<bool> {
        let mut state = lock(&self.0);
        let joined = store.join(state.received, label);
        if joined.with_epoch(0) == state.received.with_epoch(0) {
            return Ok(false);
        }
        // The first connection to the application gets the label when it opens.
        let mut is_open = state.open.is_empty();
        for open in &state.open {
            is_open |= maps.join_label_to(open.cookie, joined)?;
        }
        if !is_open {
            return Err(io::ErrorKind::NotConnected.into());
        }
        state.received = joined;
        Ok(true)
    }
}

/// An open connection of a process.
pub struct Connection {
    node: Arc<Node>,
    task: Arc<Task>,
    cookie: u64,
    /// False for a connection that this proxy opened in a different scope than `TaskScope`.
    has_label: bool,
}

impl Connection {
    /// Adds a connection.
    pub fn new(node: &Arc<Node>, task: &Arc<Task>, cookie: u64, has_label: bool) -> Self {
        lock(&task.0).open.push(Open {
            cookie,
            needs_label: has_label,
        });
        Self {
            node: node.clone(),
            task: task.clone(),
            cookie,
            has_label,
        }
    }

    /// Adds a connection to a process of `cgroup_id` that this proxy opens in `TaskScope`. The kernel
    /// gets the label before the first data.
    pub fn with_label(
        node: &Arc<Node>,
        task: &Arc<Task>,
        cookie: u64,
        cgroup_id: u64,
    ) -> io::Result<Self> {
        let maps = node.maps()?;
        {
            let store = read(&node.store);
            let mut state = lock(&task.0);
            maps.set_label_to(cookie, cgroup_id, store.carry(state.received))?;
            state.open.push(Open {
                cookie,
                needs_label: false,
            });
        }
        Ok(Self {
            node: node.clone(),
            task: task.clone(),
            cookie,
            has_label: true,
        })
    }

    /// Records that the process sent data.
    pub fn received(&self) {
        let mut state = lock(&self.task.0);
        for open in &mut state.open {
            open.needs_label |= open.cookie == self.cookie;
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        let maps = self.has_label.then(|| self.node.maps());
        let store = read(&self.node.store);
        let mut state = lock(&self.task.0);
        let found = state.open.iter().position(|o| o.cookie == self.cookie);
        let needs_label = found.is_none_or(|i| state.open.swap_remove(i).needs_label);
        let Some(maps) = maps else { return };
        let last = maps.and_then(|maps| {
            let last = maps.label_from(self.cookie);
            maps.delete_label_from(self.cookie).and(last)
        });
        state.sent = match (state.sent, last) {
            (Some(sent), Ok(Some(last))) => {
                Some(store.join(sent, last.with_epoch(store.dictionary.epoch)))
            }
            (sent, Ok(None)) if !needs_label => sent,
            _ => None,
        };
    }
}

/// The part of a pod that has a label. The current policy selects it, because the granularity of a
/// pod can change while a connection is open.
#[derive(Clone)]
pub struct Subject {
    pub pod: Arc<Pod>,
    /// The process at the other end of the connection.
    task: Arc<Task>,
    lease: Option<Arc<Lease>>,
}

impl Subject {
    /// The subject of a connection.
    pub fn new(pod: Arc<Pod>, task: Arc<Task>) -> Self {
        Self {
            pod,
            task,
            lease: None,
        }
    }

    /// The subject of one request.
    pub fn with_lease(&self, lease: Option<Arc<Lease>>) -> Self {
        Self {
            lease,
            ..self.clone()
        }
    }

    /// The label of data that the subject sends now.
    pub fn label(&self, node: &Node) -> io::Result<Label> {
        let policy = self.pod.policy()?;
        let granularity = self.pod.granularity(&policy);
        let maps = node.maps()?;
        // The dictionary does not change between this read and the epoch of the result.
        let store = read(&node.store);
        let label = match &self.lease {
            Some(lease) if granularity == Granularity::Lease => lease
                .label(&store, policy.strict)?
                .join(maps.labels.get(self.pod.slot)?.direct),
            _ => {
                let sender = if granularity == Granularity::Task {
                    self.task.label(&maps, &store)?
                } else {
                    Label::BOTTOM
                };
                sender.join(maps.labels.get(self.pod.slot)?.all)
            }
        };
        Ok(label.with_epoch(store.dictionary.epoch))
    }

    /// Fails if the pod can write to a volume with a guard that does not accept `label`. `with_audit`
    /// also reports the guards in the audit mode.
    fn check_volumes(
        &self,
        node: &Node,
        maps: &Maps,
        label: Label,
        about: &Description,
        with_audit: bool,
    ) -> io::Result<()> {
        let [enforce, audit] = maps.limits(self.pod.slot)?;
        let blocked = enforce.refuses(label);
        if !blocked && !(with_audit && audit.refuses(label)) {
            return Ok(());
        }
        // The limit is for all volumes of the pod, but it has the rule of only one.
        let rule = if blocked { enforce.rule } else { audit.rule };
        let rules = self.pod.policy()?.rules([rule])?;
        let sinks = rules
            .checks(&Traffic::Opaque)
            .violation(label)
            .map_or_else(Vec::new, |v| v.sinks);
        node.violation(&self.pod, label, about, &Violation { blocked, sinks });
        if blocked {
            return Err(denied("the pod can write to a volume with a guard"));
        }
        Ok(())
    }

    /// Joins the label of data before the subject receives it. `sources` names the origin.
    pub fn join(
        &self,
        node: &Node,
        label: Label,
        about: &Description,
        sources: Vec<String>,
    ) -> io::Result<()> {
        let granularity = self.pod.granularity(&*self.pod.policy()?);
        let maps = node.maps()?;
        let (new, changed) = {
            let store = read(&node.store);
            let label = store.carry(label);
            // Without this, a refused join could change the label.
            self.check_volumes(node, &maps, label, about, true)?;
            let lease = self
                .lease
                .as_ref()
                .filter(|_| granularity == Granularity::Lease);
            if granularity == Granularity::Task {
                (label, self.task.join(&maps, &store, label)?)
            } else {
                if let Some(lease) = lease {
                    lease.join(&store, label);
                }
                maps.labels.join(self.pod.slot, label, lease.is_none())?
            }
        };
        if changed {
            let event = Event {
                rules: sources,
                ..Default::default()
            };
            node.event(&self.pod, Kind::LabelChange, new, about, event);
        }
        self.check_volumes(node, &maps, label, about, false)
    }
}
