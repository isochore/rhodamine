//! State that all tasks of the proxy share.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::os::fd::AsFd;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwapOption;
use lattice::proto::{
    self, ConfigDelta, Event, FlowEnvelope, NodeReport, PodState, Usage, event::Kind,
    node_report::Report, pod_state::State,
};
use lattice::{CLOCK_SKEW_MS, Label, NonceCache, ReplayId, VerifyError};
use tokio::net::TcpStream;
use tokio::sync::{OnceCell, OwnedSemaphorePermit, mpsc};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tokio_util::task::{TaskTracker, task_tracker::TaskTrackerToken};

use crate::config::Store;
use crate::keys::{Keys, now_ms, random};
use crate::maps::{Addr, Flow, FlowKey, Maps, NodeClient, UDP};
use crate::metrics::Metrics;
use crate::names::Names;
use crate::pod::{self, DNS_PORT, Pod};
use crate::policy::{Policy, Violation};
use crate::sync::{lock, read, write};
use crate::tls::{Channel, Tls};

/// The nonces of one workload: about 6500 requests each second through gateways.
const NONCES: usize = 1 << 17;
/// The most bytes of a field that a pod can choose in an event.
const MAX_FIELD: usize = 1 << 10;

/// The nonces of the requests that came through a gateway, for each workload that sent them. The time
/// to verify a signature limits their number for all workloads.
#[derive(Default)]
struct Nonces(HashMap<String, (i64, NonceCache)>);

impl Nonces {
    fn insert(&mut self, source: &str, id: ReplayId, now: i64) -> Result<(), VerifyError> {
        if !self.0.contains_key(source) {
            // A cache keeps an ID for less than two validity windows.
            let oldest = now - 5 * CLOCK_SKEW_MS;
            self.0.retain(|_, (last, _)| *last > oldest);
            let cache = NonceCache::new(NONCES);
            self.0.insert(source.to_owned(), (now, cache));
        }
        let (last, cache) = self.0.get_mut(source).ok_or(VerifyError::ReplayCacheFull)?;
        *last = now;
        cache.insert(id, now)
    }
}

/// The connections that a drain ends together.
#[derive(Clone, Default)]
struct Generation {
    drain: CancellationToken,
    open: TaskTracker,
}

impl Generation {
    /// Asks the connections to end, and waits for them.
    async fn end(&self) {
        self.drain.cancel();
        self.open.close();
        self.open.wait().await;
    }
}

/// The proxy of one node.
pub struct Node {
    pub name: String,
    pub pin_path: PathBuf,
    /// Resolves the exact names in policies.
    pub resolver: SocketAddr,
    /// The limit for the buffers of each pod, in bytes.
    pub pod_memory: usize,
    pub store: Arc<RwLock<Store>>,
    pub keys: Arc<Keys>,
    pub tls: Tls,
    pub names: Names,
    pub metrics: Metrics,
    /// Stops the listeners, the heartbeat, and the tunnels without a connection.
    pub stop: CancellationToken,
    /// The generation of new connections.
    connections: Mutex<Generation>,
    /// Ends the stream to the agent after the last report.
    pub finish: CancellationToken,
    pub tasks: TaskTracker,
    /// The listeners for host-network pods.
    pub host: OnceCell<()>,
    /// The listeners for applications in all namespaces.
    outbound: Mutex<Vec<Weak<Listener>>>,
    maps: ArcSwapOption<Maps>,
    /// Only one task opens the maps.
    opening: Mutex<()>,
    node_client: OnceLock<NodeClient>,
    nonces: Mutex<Nonces>,
    closing: Mutex<HashMap<String, Arc<Pod>>>,
    reports: mpsc::Sender<Queued>,
}

/// A report in the queue to the agent. An event or a receipt has a permit of its pod.
pub type Queued = (NodeReport, Option<OwnedSemaphorePermit>);

/// The part of an event that is specific to one flow.
#[derive(Clone, Debug, Default)]
pub struct Description {
    pub destination: String,
    pub protocol: &'static str,
    pub method: String,
    pub path: String,
}

/// A listener for applications.
pub type Listener = dyn AsFd + Send + Sync;

/// Logs a failure that closes one flow. While the loader replaces the maps, each access fails, and
/// that needs no log line.
pub fn log_failure(pod: &str, error: &io::Error, effect: &'static str) {
    if error.kind() != io::ErrorKind::StaleNetworkFileHandle {
        tracing::error!(pod, %error, "{effect}");
    }
}

impl Node {
    /// Makes the state. `reports` goes to the agent.
    pub fn new(
        name: String,
        pin_path: PathBuf,
        resolver: SocketAddr,
        pod_memory: usize,
        keys: Keys,
        reports: mpsc::Sender<Queued>,
    ) -> io::Result<Arc<Self>> {
        let (store, keys) = (Arc::<RwLock<Store>>::default(), Arc::new(keys));
        Ok(Arc::new(Self {
            tls: Tls::new(store.clone(), keys.clone())?,
            name,
            pin_path,
            resolver,
            pod_memory,
            store,
            keys,
            names: Names::default(),
            metrics: Metrics::default(),
            stop: CancellationToken::new(),
            connections: Mutex::default(),
            finish: CancellationToken::new(),
            tasks: TaskTracker::new(),
            host: OnceCell::new(),
            outbound: Mutex::default(),
            maps: ArcSwapOption::empty(),
            opening: Mutex::default(),
            node_client: OnceLock::new(),
            nonces: Mutex::default(),
            closing: Mutex::default(),
            reports,
        }))
    }

    /// A node without maps.
    #[cfg(test)]
    pub(crate) fn for_test(pod_memory: usize) -> Arc<Self> {
        let life = crate::keys::Lifetime {
            rotation: Duration::from_secs(3600),
            validity: Duration::from_secs(1),
        };
        let keys = Keys::new(life, life).unwrap();
        Self::new(
            "a".into(),
            "/".into(),
            ([127, 0, 0, 1], 53).into(),
            pod_memory,
            keys,
            mpsc::channel(8).0,
        )
        .unwrap()
    }

    /// The pinned maps. If the loader replaced them, this opens the new ones.
    pub fn maps(&self) -> io::Result<Arc<Maps>> {
        let maps = self
            .maps
            .load_full()
            .ok_or_else(|| io::Error::other("the maps are not open"))?;
        if maps.labels.check().is_ok() {
            Ok(maps)
        } else {
            self.open_maps()
        }
    }

    /// Adds a listener for applications. It gets its mark again in new maps.
    pub fn listens(&self, listener: Weak<Listener>) {
        let mut outbound = lock(&self.outbound);
        outbound.retain(|listener| listener.strong_count() > 0);
        outbound.push(listener);
    }

    /// Opens the maps at the pins, and moves the listeners to them. The loader copies the labels.
    pub fn open_maps(&self) -> io::Result<Arc<Maps>> {
        let _one = lock(&self.opening);
        let new = Arc::new(Maps::open(&self.pin_path)?);
        new.labels.check()?;
        match self.maps.load_full() {
            Some(old) if old.ids() == new.ids() => return Ok(old),
            Some(_) => {}
            // No connection of an earlier process is alive.
            None => new.delete_old_labels()?,
        }
        for listener in lock(&self.outbound).iter().filter_map(Weak::upgrade) {
            new.mark(&listener.as_fd(), &Flow::default())?;
        }
        for pod in read(&self.store).pods.values() {
            pod.steer(&new)?;
        }
        if self.maps.swap(Some(new.clone())).is_some() {
            // The new maps do not have the flows and the labels of the open connections.
            for pod in read(&self.store).pods.values() {
                pod.disconnect();
            }
        }
        Ok(new)
    }

    /// Reports whether `client` of a connection to `local` is a process of this node that is not in
    /// a pod. The proxy runs in the network namespace of the node.
    pub fn is_client(&self, local: SocketAddr, client: SocketAddr) -> io::Result<bool> {
        let program = match self.node_client.get() {
            Some(program) => program,
            None => {
                let program = NodeClient::open(&self.pin_path)?;
                self.node_client.get_or_init(|| program)
            }
        };
        program.matches(local, client)
    }

    /// Applies a configuration message.
    pub async fn apply(self: &Arc<Self>, delta: ConfigDelta) {
        let maps = self.maps();
        let (changes, old, carried) = {
            let mut store = write(&self.store);
            let old = store.dictionary.epoch;
            let changes = store.apply(delta);
            let same = store.dictionary.epoch == old;
            if !same {
                self.names.renew();
            }
            // Each join has a read lock, so none with the old bits comes after this.
            (
                changes,
                old,
                same || maps.and_then(|maps| store.carry_kernel(&maps, old)).is_ok(),
            )
        };
        // The loader can replace the maps at the same time. A join that replaces a label could hide it.
        if !carried
            && let Err(error) = self
                .maps()
                .and_then(|maps| write(&self.store).carry_kernel(&maps, old))
        {
            tracing::error!(%error, "compartments not moved in the labels");
        }
        for name in changes.removed {
            self.release(name);
        }
        for pod in changes.pods {
            self.update(pod).await;
        }
        self.names.watch(self);
    }

    async fn update(self: &Arc<Self>, conf: proto::Pod) {
        let name = format!("pod/{}", conf.uid);
        let governed = !conf.policy_set.is_empty();
        let policy = if governed {
            let policy = read(&self.store).policy(&conf.policy_set);
            if policy.is_none() {
                tracing::error!(pod = conf.uid, "the policy set of the pod is not available");
            }
            policy
        } else {
            Some(Arc::new(Policy::default()))
        };
        let existing = read(&self.store).pods.get(&name).cloned();
        match existing.filter(|p| p.is_same(&conf)) {
            Some(pod) => {
                if let (Ok(old), Some(new)) = (pod.policy(), &policy)
                    && let Err(error) = self
                        .maps()
                        .and_then(|maps| self.names.carry(self, &maps, &old, new))
                {
                    tracing::error!(pod = conf.uid, %error, "DNS rules not copied to the new policy set");
                    return;
                }
                let was_task = pod.is_task_scope().unwrap_or(false);
                pod.set(conf, policy);
                if !was_task && pod.is_task_scope().unwrap_or(false) {
                    // The kernel has no labels for the open connections.
                    pod.disconnect();
                }
                pod.report_listening(self).await;
            }
            None if !governed => {}
            None => {
                let pod = Arc::new(Pod::new(name.clone(), conf, policy, self.pod_memory));
                let previous = write(&self.store).pods.insert(name, pod.clone());
                pod.tasks
                    .spawn(pod::run(self.clone(), pod.clone(), previous));
            }
        }
    }

    /// Closes all connections of a pod, and then tells the agent that the label slot is free.
    fn release(self: &Arc<Self>, name: String) {
        let removed = write(&self.store).pods.remove(&name);
        let pod = {
            let mut closing = lock(&self.closing);
            closing.extend(removed.map(|pod| (name.clone(), pod)));
            closing.get(&name).cloned()
        };
        let node = self.clone();
        self.tasks.spawn(async move {
            if let Some(pod) = pod {
                pod.close().await;
                lock(&node.closing).remove(&name);
            }
            node.pod_state(PodState {
                name,
                state: State::Released.into(),
                generation: 0,
            })
            .await;
        });
    }

    /// Sends a pod state. It waits for space in the queue, because the agent depends on it.
    pub async fn pod_state(&self, state: PodState) {
        let report = Some(Report::PodState(state));
        // The receiver lives as long as the process.
        let _ = self.reports.send((NodeReport { report }, None)).await;
    }

    /// Queues an event or a receipt of a pod. Returns false, and counts it, if the queue is full or
    /// the pod has too many reports in it.
    pub fn report(&self, pod: &Pod, report: Report) -> bool {
        let report = Some(report);
        let sent = pod.reports.clone().try_acquire_owned().is_ok_and(|permit| {
            let report = (NodeReport { report }, Some(permit));
            self.reports.try_send(report).is_ok()
        });
        if !sent {
            self.metrics.count(|m| &m.reports_dropped);
        }
        sent
    }

    /// Reports an event of a pod.
    pub fn event(&self, pod: &Pod, kind: Kind, label: Label, about: &Description, event: Event) {
        let conf = pod.conf();
        let short = |text: &str| text[..text.floor_char_boundary(MAX_FIELD)].to_owned();
        let event = Report::Event(Event {
            time: Some(SystemTime::now().into()),
            kind: kind.into(),
            node: self.name.clone(),
            pod_uid: conf.uid.clone(),
            namespace: conf.namespace.clone(),
            pod: conf.name.clone(),
            label: Some(label.into()),
            destination: short(&about.destination),
            protocol: about.protocol.to_owned(),
            method: short(&about.method),
            path: short(&about.path),
            ..event
        });
        self.report(pod, event);
    }

    /// Counts and reports a violation.
    pub fn violation(&self, pod: &Pod, label: Label, about: &Description, violation: &Violation) {
        self.metrics.count(|m| {
            if violation.blocked {
                &m.blocked
            } else {
                &m.audited
            }
        });
        let event = Event {
            blocked: violation.blocked,
            rules: violation.names(),
            ..Default::default()
        };
        self.event(pod, Kind::Violation, label, about, event);
    }

    /// Counts and reports rejected data. `reason` has no text from a pod.
    pub fn rejected(&self, pod: &Pod, about: &Description, reason: &'static str) {
        self.metrics.reject(reason);
        let event = Event {
            blocked: true,
            reason: reason.to_owned(),
            ..Default::default()
        };
        self.event(pod, Kind::EnvelopeRejected, Label::BOTTOM, about, event);
    }

    /// The SPIFFE ID of a ServiceAccount.
    pub fn workload_id(&self, namespace: &str, service_account: &str) -> String {
        format!(
            "spiffe://{}/ns/{namespace}/sa/{service_account}",
            read(&self.store).trust_domain
        )
    }

    /// The label in the current dictionary, for emission and for the guards.
    pub fn stamp(&self, label: Label) -> Label {
        read(&self.store).carry(label)
    }

    /// Makes the envelope for a label of a pod and one message. [`Self::seal`] must complete it. Only a
    /// live envelope has a destination: the address that the application used.
    pub fn envelope(
        &self,
        pod: &Pod,
        usage: Usage,
        label: Label,
        binding: [u8; 32],
        destination: Option<SocketAddr>,
    ) -> io::Result<FlowEnvelope> {
        let destination = destination.map(|to| {
            let (ip, port) = (Addr::from(to.ip()).0, to.port().to_be_bytes());
            [&ip[..], &port].concat()
        });
        Ok(FlowEnvelope {
            usage: usage.into(),
            label: self.stamp(label).to_bytes().to_vec(),
            issued_at_unix_ms: now_ms(),
            nonce: random::<16>()?.to_vec(),
            binding_sha256: binding.to_vec(),
            source_workload_id: pod.workload_id(self),
            attesting_node_id: self.name.clone(),
            destination: destination.unwrap_or_default(),
            ..Default::default()
        })
    }

    /// Authenticates an envelope: with the key of the tunnel if its two ends are the proxies that
    /// make and verify the envelope, and with a signature for all other receivers.
    pub fn seal(&self, envelope: &mut FlowEnvelope, channel: Option<&Channel>) -> io::Result<()> {
        let key = self.keys.current(envelope.usage());
        envelope.key_epoch = key.public.epoch;
        match channel {
            Some(channel) => lattice::seal(envelope, |message| Ok(channel.seal(message))),
            None => lattice::sign(&key.signing, envelope),
        }
        .map_err(io::Error::other)
    }

    /// Makes an envelope without a destination, and authenticates it.
    pub fn sign(
        &self,
        pod: &Pod,
        usage: Usage,
        label: Label,
        binding: [u8; 32],
        channel: Option<&Channel>,
    ) -> io::Result<FlowEnvelope> {
        let mut envelope = self.envelope(pod, usage, label, binding, None)?;
        self.seal(&mut envelope, channel)?;
        Ok(envelope)
    }

    /// Signs a live envelope without its destination.
    pub fn sign_copy(&self, mut envelope: FlowEnvelope) -> io::Result<FlowEnvelope> {
        envelope.destination.clear();
        self.seal(&mut envelope, None)?;
        Ok(envelope)
    }

    /// Verifies an envelope that must have this usage. The proxy at the other end of `channel` must have
    /// made it, or without a tunnel, it must have a signature. A live envelope with a signature is valid
    /// one time. TLS does this for a tunnel, and a response has the nonce of one request.
    pub fn verify(
        &self,
        envelope: &FlowEnvelope,
        usage: Usage,
        binding: &[u8; 32],
        channel: Option<&Channel>,
    ) -> Result<Label, VerifyError> {
        if envelope.usage() != usage {
            return Err(VerifyError::Binding);
        }
        let now = now_ms();
        let verifier = &read(&self.store).verifier;
        let result = match channel {
            Some(channel) => verifier.verify_in_channel(envelope, binding, now, |message| {
                channel.is_authentic(envelope, message)
            }),
            None => verifier.verify(envelope, binding, now, |id| match usage {
                Usage::Live => lock(&self.nonces).insert(&envelope.source_workload_id, id, now),
                _ => Ok(()),
            }),
        };
        // Before these results, the verifier found that the envelope is authentic.
        if usage != Usage::Stored && matches!(result, Ok(_) | Err(VerifyError::Clock)) {
            let difference = now.abs_diff(envelope.issued_at_unix_ms);
            self.metrics.clock(Duration::from_millis(difference));
        }
        result
    }

    /// Finds the pod and the flow of a connection from an application. Without `owner`, the flow
    /// gives the pod.
    pub fn accepted(
        &self,
        owner: Option<&Arc<Pod>>,
        stream: &TcpStream,
    ) -> io::Result<(Arc<Pod>, Flow)> {
        let maps = self.maps()?;
        let flow = maps.accepted(stream)?.ok_or(io::ErrorKind::NotFound)?;
        match self.find_pod(owner, &flow) {
            Some(pod) => Ok((pod, flow)),
            None => {
                maps.delete_label_from(flow.cookie)?;
                Err(io::ErrorKind::PermissionDenied.into())
            }
        }
    }

    /// Finds the pod and the flow of a UDP query from `client`. A query from a sandbox has no socket
    /// on the node and thus no flow, and `resolver` is its destination.
    pub fn queried(
        &self,
        owner: Option<&Arc<Pod>>,
        netns: u64,
        client: SocketAddr,
        resolver: Option<SocketAddr>,
    ) -> io::Result<(Arc<Pod>, Flow)> {
        if let (Some(pod), Some(to)) = (owner, resolver) {
            let policy = self.maps()?.pods.read(&pod.cgroup_id)?;
            let flow = Flow {
                daddr: to.ip().into(),
                dport: to.port().to_be_bytes(),
                policy: policy.ok_or(io::ErrorKind::NotFound)?.policy,
                cgroup_id: pod.cgroup_id,
                ..Default::default()
            };
            return Ok((pod.clone(), flow));
        }
        let key = FlowKey::new(netns, client, DNS_PORT, UDP);
        let flow = self.maps()?.flows.read(&key)?;
        let flow = flow.ok_or(io::ErrorKind::NotFound)?;
        let pod = self.find_pod(owner, &flow);
        Ok((pod.ok_or(io::ErrorKind::PermissionDenied)?, flow))
    }

    fn find_pod(&self, owner: Option<&Arc<Pod>>, flow: &Flow) -> Option<Arc<Pod>> {
        match owner {
            Some(pod) => Some(pod.clone()).filter(|p| p.cgroup_id == flow.cgroup_id),
            None => read(&self.store)
                .pods
                .values()
                .find(|p| p.cgroup_id == flow.cgroup_id)
                .cloned(),
        }
    }

    /// Reports whether the proxy has its configuration and the other nodes can have its keys.
    pub fn is_ready(&self) -> bool {
        let store = read(&self.store);
        store.synced
            && [Usage::Live, Usage::Stored]
                .iter()
                .all(|usage| store.knows(&self.name, &self.keys.current(*usage).public))
    }

    /// Counts a connection until the caller drops the second token. The first one asks it to end. One
    /// lock gives both, so a drain waits for each connection that it asks.
    pub fn connection(&self) -> (CancellationToken, TaskTrackerToken) {
        let current = lock(&self.connections);
        (current.drain.clone(), current.open.token())
    }

    /// Ends the proxy in `grace`. New connections get normal service while the open ones end. The pods
    /// have no proxy after that, so the time for the new connections to end is short.
    pub async fn shutdown(self: &Arc<Self>, grace: Duration) {
        let old = std::mem::take(&mut *lock(&self.connections));
        let _ = timeout(grace * 4 / 5, old.end()).await;
        self.stop.cancel();
        self.tasks.close();
        let new = lock(&self.connections).clone();
        let ended = async { tokio::join!(new.end(), self.tasks.wait()) };
        let ended = timeout(grace / 5, ended).await;
        if ended.is_err() || !old.open.is_empty() {
            tracing::info!("closing the connections that did not end");
        }
        let pods = Vec::from_iter(read(&self.store).pods.values().cloned());
        for pod in &pods {
            pod.close().await;
        }
        self.finish.cancel();
    }

    /// Writes the heartbeat until the listeners stop.
    pub async fn beat(self: Arc<Self>) {
        let mut ticks = tokio::time::interval(Duration::from_secs(1));
        while self.stop.run_until_cancelled(ticks.tick()).await.is_some() {
            if let Ok(maps) = self.maps() {
                maps.beat();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pod::MAX_REPORTS;

    #[test]
    fn workload_cannot_use_the_nonces_of_the_others() {
        let mut nonces = Nonces::default();
        let id = |n: usize| (n as u128).to_be_bytes();
        for n in 0..NONCES {
            nonces.insert("a", id(n), 1).unwrap();
        }
        let full = Err(VerifyError::ReplayCacheFull);
        assert_eq!(nonces.insert("a", id(NONCES), 1), full);
        assert_eq!(nonces.insert("b", id(0), 1), Ok(()));
        assert_eq!(nonces.insert("b", id(0), 1), Err(VerifyError::Replay));

        let later = 1 + 5 * CLOCK_SKEW_MS;
        nonces.insert("c", id(0), later).unwrap();
        assert_eq!(nonces.0.len(), 1, "the others are idle");
    }

    #[test]
    fn reports_of_a_pod_have_a_size_and_a_number() {
        let (sender, mut reports) = mpsc::channel(2 * MAX_REPORTS);
        let mut node = Node::for_test(0);
        Arc::get_mut(&mut node).unwrap().reports = sender;
        let pod = |name: &str| Pod::new(name.into(), proto::Pod::default(), None, 0);
        let (pod, other) = (pod("pod/a"), pod("pod/b"));
        let long = Description {
            destination: format!("a{}", "\u{e9}".repeat(MAX_FIELD)),
            protocol: "http",
            method: "M".repeat(MAX_FIELD + 1),
            path: "/".repeat(MAX_FIELD),
        };
        let send = |pod: &Pod| node.rejected(pod, &long, "reason");
        let dropped = |count: usize| {
            let line = format!("rhodamine_wire_reports_dropped_total {count}\n");
            node.metrics.text().contains(&line)
        };
        (0..MAX_REPORTS).for_each(|_| send(&pod));
        assert!(dropped(0));
        send(&pod);
        send(&other);
        assert!(dropped(1));
        let receipt = || Report::Receipt(proto::Receipt::default());
        assert!(!node.report(&pod, receipt()));
        assert!(node.report(&other, receipt()));
        assert!(dropped(2));
        let Some((NodeReport { report }, permit)) = reports.blocking_recv() else {
            panic!("no report");
        };
        let Some(Report::Event(event)) = report else {
            panic!("no event");
        };
        let sizes = [&event.destination, &event.method, &event.path].map(String::len);
        assert_eq!(sizes, [MAX_FIELD - 1, MAX_FIELD, MAX_FIELD]);
        drop(permit);
        assert!(node.report(&pod, receipt()));
        assert!(dropped(2));
    }

    #[test]
    fn signature_is_for_one_use_outside_of_a_tunnel() {
        let node = Node::for_test(0);
        let pod = Pod::new("pod/a".into(), proto::Pod::default(), None, 0);
        let [client, server] = Channel::pair(&node.name);
        let sign = |usage, channel| {
            node.sign(&pod, usage, Label::BOTTOM, [1; 32], channel)
                .unwrap()
        };
        let signed = sign(Usage::Live, None);
        let sealed = sign(Usage::Live, Some(&client));
        let response = sign(Usage::Response, None);
        let key = node.keys.current(Usage::Live);
        let known = proto::PublicKey {
            node: node.name.clone(),
            ..key.public.clone()
        };
        write(&node.store).verifier.set_key(&known).unwrap();
        let tunnel = Some(&*server);
        let (valid, wrong) = (Ok(Label::BOTTOM), Err(VerifyError::Signature));
        for (name, envelope, channel, want) in [
            ("signed", &signed, None, valid),
            ("signed again", &signed, None, Err(VerifyError::Replay)),
            ("signed in a tunnel", &signed, tunnel, wrong),
            ("sealed", &sealed, tunnel, valid),
            ("sealed again", &sealed, tunnel, valid),
            ("sealed without a tunnel", &sealed, None, wrong),
            ("response", &response, None, valid),
            ("response again", &response, None, valid),
        ] {
            let got = node.verify(envelope, envelope.usage(), &[1; 32], channel);
            assert_eq!(got, want, "{name}");
        }
        assert_eq!(
            node.verify(&sealed, Usage::Live, &[2; 32], tunnel),
            Err(VerifyError::Binding)
        );
        write(&node.store)
            .verifier
            .remove_key(&node.name, Usage::Live, known.epoch);
        assert_eq!(
            node.verify(&sealed, Usage::Live, &[1; 32], tunnel),
            Err(VerifyError::UnknownKey)
        );
    }
}
