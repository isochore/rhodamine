//! Configuration from the agent.

use std::collections::{BTreeMap, HashMap, HashSet, hash_map};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use lattice::proto::{
    self, ConfigDelta, DeclassifierBinding, Dictionary, NodeReport, PublicKey, Resource, Usage,
    hello::Role, node_report::Report, resource::Kind,
};
use lattice::{Guard, Label, Verifier};
use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Endpoint;

use crate::credential::{self, Credential};
use crate::intercept::CertStore;
use crate::keys::now_ms;
use crate::maps::{Maps, TCP};
use crate::node::{Node, Queued};
use crate::pod::Pod;
use crate::policy::{Policy, Rule, Rules, Sink};
use crate::rpc::node_local_client::NodeLocalClient;
use crate::sync::{read, write};
use crate::tls;
use crate::web::Problem;

const MAX_MESSAGE: usize = 64 << 20;
const RECONNECT: Duration = Duration::from_secs(1);
const TICK: Duration = Duration::from_secs(5);

/// An address block.
struct Block {
    address: u128,
    mask: u128,
}

impl Block {
    fn parse(text: &str) -> Option<Self> {
        let (address, length) = text.split_once('/')?;
        let address: IpAddr = address.parse().ok()?;
        let base = if address.is_ipv4() { 96 } else { 0 };
        let length = length
            .parse::<u32>()
            .ok()?
            .checked_add(base)
            .filter(|l| *l <= 128)?;
        let mask = u128::MAX.checked_shl(128 - length).unwrap_or(0);
        Some(Self {
            address: bits(address) & mask,
            mask,
        })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        bits(ip) & self.mask == self.address
    }
}

/// Reads the address in a complete reverse name.
fn reverse(name: &str) -> Option<IpAddr> {
    if let Some(labels) = name.strip_suffix(".in-addr.arpa") {
        let octets = Vec::from_iter(labels.rsplit('.')).join(".");
        return octets.parse().ok().map(IpAddr::V4);
    }
    let digits: String = name.strip_suffix(".ip6.arpa")?.rsplit('.').collect();
    let is_complete = name.len() == 2 * digits.len() + "ip6.arpa".len() && digits.len() == 32;
    let is_hex = digits.bytes().all(|b| b.is_ascii_hexdigit());
    let bits = u128::from_str_radix(&digits, 16).ok()?;
    (is_complete && is_hex).then(|| IpAddr::V6(bits.into()))
}

fn bits(ip: IpAddr) -> u128 {
    u128::from_be_bytes(crate::maps::Addr::from(ip).0)
}

/// A live key of a node, for the tunnel.
struct TunnelKey {
    node: String,
    not_after: i64,
}

/// The addresses of governed pods, and of the Services that have one.
#[derive(Default)]
struct Governed {
    /// The node of each pod.
    peers: HashMap<IpAddr, String>,
    /// The name of the Service that has each address now, and its endpoints.
    services: HashMap<SocketAddr, (Arc<str>, Targets)>,
    /// The names of the Services that have each address. A Service can have only ports of UDP, and
    /// `services` has only those of TCP.
    frontends: HashMap<IpAddr, HashSet<String>>,
}

/// The endpoints of one Service port, in groups with the same address family and port. A Service can
/// have thousands of ports and endpoints, so all ports share the addresses of a group.
type Targets = Arc<[(Arc<[IpAddr]>, u16)]>;

/// The last configuration.
#[derive(Default)]
pub struct Store {
    resources: HashMap<String, Resource>,
    /// Names in the snapshot that is not complete.
    snapshot: Option<HashSet<String>>,
    pub synced: bool,
    /// True while the stream is open and its snapshot is complete, so that no key is missing and no
    /// attestation is old.
    pub current: bool,
    pub pods: HashMap<String, Arc<Pod>>,
    policies: HashMap<String, Arc<Policy>>,
    pub verifier: Verifier,
    pub dictionary: Dictionary,
    /// The epoch and the bits of each dictionary before the current one.
    earlier: Vec<(u32, BTreeMap<String, u32>)>,
    pub trust_domain: String,
    cluster_domain: String,
    internal: Vec<Block>,
    governed: watch::Sender<Governed>,
    tunnel_keys: HashMap<Vec<u8>, TunnelKey>,
    bindings: HashMap<String, Arc<DeclassifierBinding>>,
    pub interception: Option<Arc<CertStore>>,
    credentials: HashMap<String, Arc<Credential>>,
}

/// The effect of a message on the local pods.
#[derive(Default)]
pub struct Changes {
    /// Resources of governed pods to apply.
    pub pods: Vec<proto::Pod>,
    /// Names of pods to release.
    pub removed: Vec<String>,
}

impl Store {
    /// Applies a message. A new stream starts with `begin`.
    pub fn apply(&mut self, delta: ConfigDelta) -> Changes {
        let mut changes = Changes::default();
        let mut removed = delta.removed;
        if let Some(names) = &mut self.snapshot {
            names.extend(delta.upserts.iter().map(|r| r.name.clone()));
        }
        if delta.synced {
            (self.synced, self.current) = (true, true);
            if let Some(names) = self.snapshot.take() {
                removed.extend(
                    self.resources
                        .keys()
                        .filter(|n| !names.contains(*n))
                        .cloned(),
                );
            }
        }
        for name in removed {
            if let Some(kind) = self.resources.remove(&name).and_then(|r| r.kind) {
                self.unindex(&name, &kind);
            }
            if name.starts_with("pod/") {
                changes.removed.push(name);
            }
        }
        for resource in delta.upserts {
            let Some(kind) = &resource.kind else { continue };
            let old = self
                .resources
                .get(&resource.name)
                .and_then(|r| r.kind.clone());
            if old.as_ref() != Some(kind) {
                if let Some(old) = old {
                    self.unindex(&resource.name, &old);
                }
                if let Err(error) = self.index(&resource.name, kind) {
                    // Without the resource, the traffic that needs it fails closed.
                    tracing::error!(
                        name = resource.name,
                        error,
                        "configuration resource rejected"
                    );
                }
            }
            if let Kind::Pod(pod) = kind {
                changes.pods.push(pod.clone());
            }
            self.resources.insert(resource.name.clone(), resource);
        }
        changes
    }

    /// Starts a snapshot. The old configuration stays valid until the snapshot is complete.
    pub fn begin(&mut self) {
        self.snapshot = Some(HashSet::new());
    }

    fn index(&mut self, name: &str, kind: &Kind) -> Result<(), String> {
        let text = |e: &dyn std::fmt::Display| e.to_string();
        match kind {
            Kind::Settings(s) => {
                self.trust_domain.clone_from(&s.trust_domain);
                self.cluster_domain = s.cluster_domain.trim_end_matches('.').to_ascii_lowercase();
                let blocks: Option<_> = s.internal_cidrs.iter().map(|c| Block::parse(c)).collect();
                self.internal = blocks.ok_or("an internal CIDR block is not valid")?;
            }
            Kind::Dictionary(d) => {
                self.verifier.set_dictionary(d).map_err(|e| text(&e))?;
                let old = match self.dictionary.epoch {
                    0 => (d.previous_epoch, d.previous_bits.clone()),
                    epoch => (epoch, self.dictionary.bits.clone()),
                };
                if old.0 != d.epoch {
                    self.earlier.push(old);
                }
                self.dictionary.clone_from(d);
            }
            Kind::PolicySet(set) => {
                let policy = Policy::new(set).map_err(|e| text(&e))?;
                self.policies.insert(name.to_owned(), Arc::new(policy));
            }
            Kind::Peer(p) => {
                let ip = parse_ip(&p.ip)?;
                self.governed
                    .send_modify(|g| drop(g.peers.insert(ip, p.node.clone())));
            }
            Kind::Service(s) => {
                let ports = service_ports(s)?;
                let ips = s.cluster_ips.iter().map(|ip| parse_ip(ip));
                let ips = ips.collect::<Result<Vec<_>, _>>()?;
                let shared = Arc::<str>::from(name);
                let ports = ports.into_iter().map(|(a, t)| (a, (shared.clone(), t)));
                self.governed.send_modify(|g| {
                    g.services.extend(ports);
                    for ip in ips {
                        g.frontends.entry(ip).or_default().insert(name.to_owned());
                    }
                });
            }
            Kind::PublicKey(k) => {
                self.verifier.set_key(k).map_err(|e| text(&e))?;
                if k.usage() == Usage::Live {
                    let key = TunnelKey {
                        node: k.node.clone(),
                        not_after: k.not_after_unix_ms,
                    };
                    self.tunnel_keys.insert(k.key.clone(), key);
                }
            }
            Kind::Binding(b) => {
                self.bindings
                    .insert(format!("{}/{}", b.namespace, b.name), Arc::new(b.clone()));
            }
            Kind::InterceptionCa(ca) => {
                let pem = |b: &'_ [u8]| {
                    String::from_utf8(b.to_vec()).map_err(|_| "the CA is not PEM text".to_owned())
                };
                let store = CertStore::new(
                    &pem(&ca.certificate_pem)?,
                    &pem(&ca.key_pem)?,
                    tls::provider(),
                );
                self.interception = Some(store.map_err(|_| "the interception CA is not valid")?);
            }
            Kind::Credential(c) => {
                let credential = Credential::new(c)?;
                self.credentials
                    .insert(name.to_owned(), Arc::new(credential));
            }
            Kind::Pod(_) | Kind::NamespaceDefault(_) | Kind::GeneveKey(_) => {}
        }
        Ok(())
    }

    fn unindex(&mut self, name: &str, kind: &Kind) {
        match kind {
            Kind::PolicySet(_) => drop(self.policies.remove(name)),
            Kind::Peer(p) => {
                if let Ok(ip) = parse_ip(&p.ip) {
                    self.governed.send_modify(|g| drop(g.peers.remove(&ip)));
                }
            }
            Kind::Service(s) => {
                self.governed.send_modify(|g| {
                    for (address, _) in service_ports(s).into_iter().flatten() {
                        // A different Service can have the address before this one goes away.
                        if g.services.get(&address).is_some_and(|s| *s.0 == *name) {
                            g.services.remove(&address);
                        }
                    }
                    for ip in s.cluster_ips.iter().flat_map(|ip| parse_ip(ip)) {
                        if let hash_map::Entry::Occupied(mut names) = g.frontends.entry(ip) {
                            names.get_mut().remove(name);
                            if names.get().is_empty() {
                                names.remove();
                            }
                        }
                    }
                });
            }
            Kind::PublicKey(k) => {
                self.verifier.remove_key(&k.node, k.usage(), k.epoch);
                self.tunnel_keys.remove(&k.key);
            }
            Kind::Binding(b) => drop(self.bindings.remove(&format!("{}/{}", b.namespace, b.name))),
            Kind::InterceptionCa(_) => self.interception = None,
            Kind::Credential(_) => drop(self.credentials.remove(name)),
            Kind::Settings(_)
            | Kind::Dictionary(_)
            | Kind::Pod(_)
            | Kind::NamespaceDefault(_)
            | Kind::GeneveKey(_) => {}
        }
    }

    /// Adds the current bit of each compartment in a label from an earlier dictionary.
    pub fn carry(&self, label: Label) -> Label {
        let is_from = |epoch: u32| label == label.with_epoch(epoch);
        if is_from(self.dictionary.epoch) {
            return label;
        }
        let known = self
            .earlier
            .iter()
            .rev()
            .find(|(epoch, _)| is_from(*epoch))
            .map(std::slice::from_ref);
        // An epoch that is not known gets the bits of all dictionaries.
        let bits = known
            .unwrap_or(&self.earlier)
            .iter()
            .map(|(_, bits)| self.moved(bits, label.compartments));
        let compartments = bits.fold(label.compartments, |all, moved| all | moved);
        Label {
            compartments,
            ..label
        }
        .with_epoch(self.dictionary.epoch)
    }

    /// The current bits of `compartments`, which have the bits of an earlier dictionary.
    fn moved(&self, bits: &BTreeMap<String, u32>, compartments: u64) -> u64 {
        let names = bits
            .iter()
            .filter(|(_, from)| compartments >> **from & 1 == 1);
        names
            .filter_map(|(name, _)| self.dictionary.bits.get(name))
            .fold(0, |all, to| all | 1 << to)
    }

    /// Changes the rules of earlier policy sets to the current dictionary. A bit without a name can
    /// have a new meaning, so the new guards do not permit it.
    pub fn current(&self, rules: Rules) -> Rules {
        let epoch = self.dictionary.epoch;
        if rules.iter().all(|rule| rule.epoch == epoch) {
            return rules;
        }
        let change = |rule: &Arc<Rule>| {
            if rule.epoch == epoch {
                return rule.clone();
            }
            let bits = self
                .earlier
                .iter()
                .rev()
                .find(|(known, _)| *known == rule.epoch);
            let guard = |guard: Guard| match guard.allowed_compartments {
                // This guard permits all compartments, also the ones that are new.
                u64::MAX => guard,
                allowed => Guard {
                    allowed_compartments: bits.map_or(0, |(_, b)| self.moved(b, allowed)),
                    ..guard
                },
            };
            Arc::new(Rule {
                epoch,
                source: self.carry(rule.source),
                enforce: guard(rule.enforce),
                audit: guard(rule.audit),
                opaque_enforce: guard(rule.opaque_enforce),
                opaque_audit: guard(rule.opaque_audit),
                sinks: rule
                    .sinks
                    .iter()
                    .map(|s| {
                        Arc::new(Sink {
                            bounds: guard(s.bounds),
                            ..(**s).clone()
                        })
                    })
                    .collect(),
                ..(**rule).clone()
            })
        };
        let mut current = Rules::default();
        current.add(rules.iter().map(change));
        current
    }

    /// Joins labels that can be from different epochs.
    pub fn join(&self, a: Label, b: Label) -> Label {
        self.carry(a)
            .join(self.carry(b))
            .with_epoch(self.dictionary.epoch)
    }

    /// The label of data from the destination of `rules`.
    pub fn source(&self, rules: &Rules) -> Label {
        rules
            .iter()
            .fold(Label::BOTTOM, |label, rule| self.join(label, rule.source))
    }

    /// Adds the new bits to the kernel labels that this proxy changes. The agent did this before it
    /// sent the dictionary, but this proxy could join a label with old bits after that.
    pub fn carry_kernel(&self, maps: &Maps, epoch: u32) -> io::Result<()> {
        for pod in self.pods.values() {
            let label = maps.labels.get(pod.slot)?;
            maps.labels
                .join(pod.slot, self.carry(label.direct.with_epoch(epoch)), true)?;
            maps.labels
                .join(pod.slot, self.carry(label.all.with_epoch(epoch)), false)?;
        }
        maps.carry_labels_to(|label| self.carry(label.with_epoch(epoch)))
    }

    /// Selects the credential for a request to `host`, or `None` if no guard has a credential for it.
    pub fn credential(
        &self,
        rules: &Rules,
        host: &str,
    ) -> Result<Option<Arc<Credential>>, Problem> {
        credential::select(rules.named(host), host, |guard| {
            self.credentials
                .get(&format!("credential/{guard}"))
                .cloned()
        })
    }

    /// Finds a policy set by resource name.
    pub fn policy(&self, name: &str) -> Option<Arc<Policy>> {
        self.policies.get(name).cloned()
    }

    /// Finds a policy set by the identifier in the kernel maps.
    pub fn policy_by_id(&self, id: u32) -> Option<Arc<Policy>> {
        self.policies.values().find(|p| p.id == id).cloned()
    }

    /// All policy sets.
    pub fn policies(&self) -> impl Iterator<Item = &Arc<Policy>> {
        self.policies.values()
    }

    /// Finds a declassifier binding by `<namespace>/<name>`.
    pub fn binding(&self, name: &str) -> Option<Arc<DeclassifierBinding>> {
        self.bindings.get(name).cloned()
    }

    /// The node of a governed pod.
    pub fn peer(&self, ip: IpAddr) -> Option<String> {
        self.governed
            .borrow()
            .peers
            .get(&ip.to_canonical())
            .cloned()
    }

    /// Waits until an address is that of a governed pod on `node`. The result is false if the
    /// configuration ends first.
    pub fn is_on(&self, ip: IpAddr, node: String) -> impl Future<Output = bool> + Send + use<> {
        let (ip, mut governed) = (ip.to_canonical(), self.governed.subscribe());
        async move {
            let is_known = |g: &Governed| g.peers.get(&ip) == Some(&node);
            governed.wait_for(is_known).await.is_ok()
        }
    }

    /// Waits until an address is that of a governed pod, or of a Service that has one.
    pub fn governed(
        &self,
        address: SocketAddr,
        protocol: u8,
    ) -> impl Future<Output = ()> + Send + use<> {
        let (ip, mut governed) = (address.ip().to_canonical(), self.governed.subscribe());
        let address = SocketAddr::new(ip, address.port());
        async move {
            let is_known = |g: &Governed| {
                g.peers.contains_key(&ip)
                    || match protocol {
                        TCP => g.services.contains_key(&address),
                        _ => g.frontends.contains_key(&ip),
                    }
            };
            drop(governed.wait_for(is_known).await);
        }
    }

    /// Reports whether an address is in the cluster.
    pub fn is_internal(&self, to: SocketAddr) -> bool {
        self.peer(to.ip()).is_some()
            || self.governed.borrow().services.contains_key(&to)
            || self.internal.iter().any(|b| b.contains(to.ip()))
    }

    /// Reports whether a DNS name is in the cluster, or is the reverse name of an address in it. A
    /// part of a reverse name is external, because a pod can add data in front of it.
    pub fn is_internal_name(&self, name: &str) -> bool {
        let domain = &self.cluster_domain;
        let rest = if domain.is_empty() {
            None
        } else {
            name.strip_suffix(domain.as_str())
        };
        rest.is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
            || reverse(name).is_some_and(|ip| self.internal.iter().any(|b| b.contains(ip)))
    }

    /// The endpoints that serve a destination: at most `count`, from the position `start`.
    pub fn route(&self, to: SocketAddr, start: usize, count: usize) -> Vec<Route> {
        let targets = self
            .governed
            .borrow()
            .services
            .get(&to)
            .map(|s| s.1.clone());
        let endpoints = targets.map_or_else(
            || vec![to],
            |targets| {
                let all = targets.iter().flat_map(|(ips, port)| {
                    let ips = ips.iter().filter(|ip| ip.is_ipv4() == to.is_ipv4());
                    ips.map(|ip| SocketAddr::new(*ip, *port))
                });
                let start = start.checked_rem(all.clone().count()).unwrap_or(0);
                let rest = all.clone().take(start);
                all.skip(start).chain(rest).take(count).collect()
            },
        );
        let route = |address: SocketAddr| Route {
            address,
            node: self.peer(address.ip()),
        };
        endpoints.into_iter().map(route).collect()
    }

    /// Finds the service port with this cluster name, for example `scrubber.tools.svc.cluster.local`.
    pub fn service(&self, host: &str, port: u16) -> Option<SocketAddr> {
        let host = host
            .strip_suffix(self.cluster_domain.as_str())
            .map_or(host, |h| h.trim_end_matches('.'));
        let (name, namespace) = host.strip_suffix(".svc")?.split_once('.')?;
        let resource = self.resources.get(&format!("service/{namespace}/{name}"))?;
        let Some(Kind::Service(service)) = &resource.kind else {
            return None;
        };
        Some(SocketAddr::new(
            parse_ip(service.cluster_ips.first()?).ok()?,
            port,
        ))
    }

    /// The node that has this live key.
    pub fn tunnel_node(&self, key: &[u8]) -> Option<&str> {
        self.tunnel_keys
            .get(key)
            .filter(|k| now_ms() <= k.not_after)
            .map(|k| k.node.as_str())
    }

    /// Reports whether the controller distributed a key.
    pub fn knows(&self, node: &str, key: &PublicKey) -> bool {
        self.resources.values().any(|r| {
            matches!(&r.kind, Some(Kind::PublicKey(k)) if k.node == node && k.usage == key.usage && k.key == key.key)
        })
    }
}

/// An endpoint, with the node of its pod if the pod is governed.
#[derive(Clone, Debug, PartialEq)]
pub struct Route {
    pub address: SocketAddr,
    pub node: Option<String>,
}

fn parse_ip(text: &str) -> Result<IpAddr, String> {
    text.parse()
        .map(|ip: IpAddr| ip.to_canonical())
        .map_err(|_| "an address is not valid".to_owned())
}

fn parse_port(port: u32) -> Result<u16, String> {
    port.try_into()
        .map_err(|_| "a port is not valid".to_owned())
}

fn service_ports(s: &proto::Service) -> Result<Vec<(SocketAddr, Targets)>, String> {
    let mut targets: HashMap<u32, Vec<_>> = s.ports.iter().map(|p| (*p, Vec::new())).collect();
    for group in &s.endpoints {
        let ips = group.ips.iter().map(|ip| parse_ip(ip));
        let ips = ips.collect::<Result<Vec<_>, _>>()?;
        let (v4, v6): (Vec<_>, Vec<_>) = ips.into_iter().partition(IpAddr::is_ipv4);
        for ips in [v4, v6].into_iter().filter(|ips| !ips.is_empty()) {
            let ips = Arc::<[IpAddr]>::from(ips);
            for (port, target) in &group.ports {
                let target = (ips.clone(), parse_port(*target)?);
                targets.entry(*port).or_default().push(target);
            }
        }
    }
    let mut ports = Vec::new();
    for (port, targets) in targets {
        let (port, targets) = (parse_port(port)?, Targets::from(targets));
        for ip in &s.cluster_ips {
            ports.push((SocketAddr::new(parse_ip(ip)?, port), targets.clone()));
        }
    }
    Ok(ports)
}

/// Keeps a stream to the agent until the last report. The last configuration stays in use while
/// there is no stream.
pub async fn run(node: Arc<Node>, socket: PathBuf, mut reports: mpsc::Receiver<Queued>) {
    loop {
        if let Err(error) = attach(&node, &socket, &mut reports).await {
            // A transport error names its cause only in its sources.
            let error = format!("{:#}", anyhow::Error::from(error));
            tracing::warn!(error, "agent stream ended");
        }
        write(&node.store).current = false;
        node.metrics
            .connected
            .store(0, std::sync::atomic::Ordering::Relaxed);
        if node.finish.is_cancelled() {
            return;
        }
        tokio::time::sleep(RECONNECT).await;
    }
}

async fn attach(
    node: &Arc<Node>,
    socket: &Path,
    reports: &mut mpsc::Receiver<Queued>,
) -> io::Result<()> {
    let agent = Endpoint::from_shared(format!("unix:{}", socket.display()));
    let channel = agent.map_err(io::Error::other)?.connect().await;
    let channel = channel.map_err(io::Error::other)?;
    // The agent makes the maps before it opens the socket.
    node.open_maps()?;

    let (sender, receiver) = mpsc::channel(16);
    let hello = proto::Hello {
        role: Role::Wire.into(),
        version: env!("CARGO_PKG_VERSION").into(),
        ..Default::default()
    };
    let send = async |report| {
        sender
            .send(NodeReport {
                report: Some(report),
            })
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
    };
    send(Report::Hello(hello)).await?;
    send(Report::Keys(node.keys.public(&node.name))).await?;
    let mut client = NodeLocalClient::new(channel).max_decoding_message_size(MAX_MESSAGE);
    let mut deltas = client
        .attach(ReceiverStream::new(receiver))
        .await
        .map_err(status)?
        .into_inner();
    write(&node.store).begin();
    node.metrics
        .connected
        .store(1, std::sync::atomic::Ordering::Relaxed);

    let outgoing = async {
        let pipe = |_| io::Error::from(io::ErrorKind::BrokenPipe);
        while let Some(Some((report, _))) = node.finish.run_until_cancelled(reports.recv()).await {
            sender.send(report).await.map_err(pipe)?;
        }
        reports.close();
        while let Some((report, _)) = reports.recv().await {
            sender.send(report).await.map_err(pipe)?;
        }
        Ok::<_, io::Error>(())
    };
    let incoming = async {
        let mut ticks = tokio::time::interval(TICK);
        loop {
            tokio::select! {
                delta = deltas.message() => match delta.map_err(status)? {
                    Some(delta) => node.apply(delta).await,
                    None => return Err(io::ErrorKind::UnexpectedEof.into()),
                },
                _ = ticks.tick() => {
                    let known = |key: &PublicKey| read(&node.store).knows(&node.name, key);
                    if node.keys.rotate(Instant::now(), known)? {
                        send(Report::Keys(node.keys.public(&node.name))).await?;
                    }
                }
            }
        }
    };
    tokio::select! {
        r = outgoing => r?,
        r = incoming => return r,
    }
    // The agent ends the stream after it read all reports.
    drop(sender);
    while deltas.message().await.is_ok_and(|delta| delta.is_some()) {}
    Ok(())
}

fn status(s: tonic::Status) -> io::Error {
    io::Error::other(format!("{:?}: {}", s.code(), s.message()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maps::UDP;

    fn dictionary<S: ToString>(epoch: u32, bits: &[(S, u32)], previous: &[(S, u32)]) -> Resource {
        let map = |bits: &[(S, u32)]| {
            bits.iter()
                .map(|(name, bit)| (name.to_string(), *bit))
                .collect()
        };
        let dictionary = Dictionary {
            epoch,
            bits: map(bits),
            previous_epoch: epoch - 1,
            previous_bits: map(previous),
        };
        Resource {
            name: "dictionary".into(),
            kind: Some(Kind::Dictionary(dictionary)),
        }
    }

    fn policy(name: &str, dictionary_epoch: u32, compartments: u64) -> Resource {
        let source = Some(
            Label {
                compartments,
                ..Label::BOTTOM
            }
            .into(),
        );
        let enforce = Some(
            Guard {
                allowed_compartments: compartments,
                ..Guard::UNGUARDED
            }
            .into(),
        );
        let rules = vec![proto::Rule {
            index: 1,
            source,
            enforce,
            ..Default::default()
        }];
        Resource {
            name: name.into(),
            kind: Some(Kind::PolicySet(proto::PolicySet {
                rules,
                dictionary_epoch,
                ..Default::default()
            })),
        }
    }

    fn service(name: &str, cluster_ip: &str, endpoint: &str) -> Resource {
        let endpoints = vec![proto::service::Endpoints {
            ips: vec![endpoint.into()],
            ports: [(80, 80)].into(),
        }];
        Resource {
            name: format!("service/ns/{name}"),
            kind: Some(Kind::Service(proto::Service {
                cluster_ips: vec![cluster_ip.into()],
                ports: vec![80],
                endpoints,
                ..Default::default()
            })),
        }
    }

    #[test]
    fn route_selects_endpoints_of_a_port_and_a_family() {
        let group = |ips: &[&str], ports: &[(u32, u32)]| proto::service::Endpoints {
            ips: ips.iter().map(|ip| ip.to_string()).collect(),
            ports: ports.iter().copied().collect(),
        };
        let service = proto::Service {
            cluster_ips: vec!["10.0.0.1".into(), "fd00::1".into()],
            ports: vec![80, 443, 9000],
            endpoints: vec![
                group(
                    &["10.1.0.1", "fd00::a", "10.1.0.2"],
                    &[(80, 8080), (443, 8443)],
                ),
                group(&["10.1.0.3"], &[(80, 9080)]),
            ],
            ..Default::default()
        };
        let mut store = Store::default();
        let name = "service/ns/a".into();
        let kind = Some(Kind::Service(service));
        apply(&mut store, vec![Resource { name, kind }]);
        let all = ["10.1.0.1:8080", "10.1.0.2:8080", "10.1.0.3:9080"];
        for (to, start, count, want) in [
            ("10.0.0.1:80", 0, 9, &all[..]),
            ("10.0.0.1:80", 5, 9, &[all[2], all[0], all[1]]),
            ("10.0.0.1:80", 1, 2, &all[1..]),
            ("10.0.0.1:443", 0, 9, &["10.1.0.1:8443", "10.1.0.2:8443"]),
            ("[fd00::1]:80", usize::MAX, 9, &["[fd00::a]:8080"]),
            ("10.0.0.1:9000", 1, 9, &[]),
            ("10.0.0.1:81", 1, 9, &["10.0.0.1:81"]),
        ] {
            let routes = store.route(to.parse().unwrap(), start, count);
            let found = Vec::from_iter(routes.iter().map(|r| r.address.to_string()));
            assert_eq!(found, want, "{to} from {start}");
        }
    }

    #[test]
    fn service_address_moves_to_a_different_service() {
        let at = |ip: &str| SocketAddr::new(ip.parse().unwrap(), 80);
        let route = |store: &Store| {
            Vec::from_iter(store.route(at("10.0.0.1"), 0, 9).iter().map(|r| r.address))
        };
        // A Service can have a port that is not in the configuration, because its protocol is UDP.
        let is_governed = |store: &Store, protocol| {
            let address = SocketAddr::new(at("10.0.0.1").ip(), 53);
            let wait = std::pin::pin!(store.governed(address, protocol));
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            wait.poll(&mut context).is_ready()
        };
        let old = || service("old", "10.0.0.1", "10.1.0.1");
        let new = || service("new", "10.0.0.1", "10.1.0.2");
        let moved = || service("old", "10.0.0.2", "10.1.0.1");
        for deltas in [
            vec![(vec![new()], vec!["service/ns/old"])],
            vec![(vec![new()], vec![]), (vec![], vec!["service/ns/old"])],
            vec![(vec![new(), moved()], vec![])],
            vec![(vec![moved(), new()], vec![])],
        ] {
            let mut store = Store::default();
            apply(&mut store, vec![old()]);
            assert_eq!(route(&store), [at("10.1.0.1")]);
            for (upserts, removed) in deltas {
                store.apply(ConfigDelta {
                    upserts,
                    removed: removed.into_iter().map(str::to_owned).collect(),
                    synced: true,
                });
            }
            assert_eq!(route(&store), [at("10.1.0.2")]);
            assert!(is_governed(&store, UDP) && !is_governed(&store, TCP));
            store.apply(ConfigDelta {
                upserts: Vec::new(),
                removed: vec!["service/ns/new".into()],
                synced: true,
            });
            assert_eq!(route(&store), [at("10.0.0.1")]);
            assert!(!is_governed(&store, UDP));
        }
    }

    fn apply(store: &mut Store, upserts: Vec<Resource>) {
        store.apply(ConfigDelta {
            upserts,
            removed: Vec::new(),
            synced: true,
        });
    }

    #[test]
    fn moved_compartments_get_their_new_bit() {
        let bits = |compartments| Label {
            compartments,
            ..Label::BOTTOM
        };
        let mut store = Store::default();
        let source_and_guard = |store: &Store, name: &str| {
            let rules = store.current(store.policy(name).unwrap().rules([1]).unwrap());
            let rule = rules.iter().next().unwrap();
            assert_eq!(rule.audit, Guard::UNGUARDED);
            (
                store.source(&rules).compartments,
                rule.enforce.allowed_compartments,
            )
        };
        apply(
            &mut store,
            vec![
                policy("policy/1", 5, 0b01),
                dictionary(5, &[("A", 0), ("B", 1)], &[("A", 4)]),
            ],
        );
        assert_eq!(source_and_guard(&store, "policy/1"), (0b01, 0b01));
        // A label from a process before this one has an unknown epoch.
        assert_eq!(store.carry(bits(1 << 4)).compartments, 1 << 4 | 1);
        let held = store.join(bits(0b01), Label::BOTTOM);
        let clamped = Label {
            flags: Label::CLAMPED,
            ..bits(0)
        };

        // The compartments change their bits, and the old policy set stays for a time.
        let next = [("A", 1), ("B", 0)];
        let update = vec![
            policy("policy/1", 5, 0b01),
            policy("policy/2", 6, 0b10),
            policy("policy/3", 9, 0b01),
            dictionary(6, &next, &[("A", 0), ("B", 1)]),
        ];
        // A new proxy gets the same state from the first snapshot.
        let mut new = Store::default();
        for store in [&mut store, &mut new] {
            apply(store, update.clone());
            assert_eq!(source_and_guard(store, "policy/1"), (0b11, 0b10));
            assert_eq!(source_and_guard(store, "policy/2"), (0b10, 0b10));
        }
        // An epoch that is not known gets the bits of all dictionaries, and permits none.
        assert_eq!(source_and_guard(&store, "policy/3"), (0b11, 0));
        assert_eq!(store.carry(held), bits(0b11).with_epoch(6));
        assert_eq!(
            store.join(clamped, held),
            Label {
                flags: Label::CLAMPED,
                ..bits(0b11)
            }
            .with_epoch(6)
        );

        // Each change applies one time.
        apply(
            &mut store,
            vec![dictionary(7, &[("A", 2), ("B", 0)], &next)],
        );
        assert_eq!(store.carry(held).compartments, 0b101);
        assert_eq!(store.carry(store.carry(held)), store.carry(held));
        assert_eq!(source_and_guard(&store, "policy/2"), (0b110, 0b100));
    }

    #[test]
    fn a_skipped_epoch_keeps_each_compartment() {
        let vectors = include_str!("../../../test/vectors/dictionary.json");
        let vectors: Vec<serde_json::Value> = serde_json::from_str(vectors).unwrap();
        assert_ne!(vectors.len(), 0);
        for v in &vectors {
            let bits = |value: &serde_json::Value| -> Vec<(String, u32)> {
                let bits = value.as_object().unwrap().iter();
                bits.map(|(name, bit)| (name.clone(), bit.as_u64().unwrap() as u32))
                    .collect()
            };
            let [first, second] = [0, 1].map(|i| bits(&v["epochs"][i]));
            let mut store = Store::default();
            apply(&mut store, vec![dictionary(1, &first, &[])]);
            let label = Label {
                compartments: v["label"].as_u64().unwrap(),
                ..Label::BOTTOM
            };
            let held = store.join(label, Label::BOTTOM);
            apply(&mut store, vec![dictionary(3, &bits(&v["sent"]), &second)]);
            assert_eq!(store.carry(held).compartments, v["want"], "{v}");
        }
    }

    #[test]
    fn names_in_the_cluster() {
        let settings = proto::Settings {
            cluster_domain: "cluster.local".into(),
            internal_cidrs: vec!["10.0.0.0/8".into(), "fd00::/8".into()],
            ..Default::default()
        };
        let mut store = Store::default();
        apply(
            &mut store,
            vec![Resource {
                name: "settings".into(),
                kind: Some(Kind::Settings(settings)),
            }],
        );
        let v6 = |first: &str| format!("1.{}{first}.ip6.arpa", "0.".repeat(29));
        for (name, internal) in [
            ("a.svc.cluster.local", true),
            ("cluster.local", true),
            ("evilcluster.local", false),
            ("example.com", false),
            ("4.3.2.10.in-addr.arpa", true),
            ("4.3.2.11.in-addr.arpa", false),
            ("3.2.10.in-addr.arpa", false),
            ("data.4.3.2.10.in-addr.arpa", false),
            (&v6("d.f"), true),
            (&v6("0.2"), false),
            (&v6("dd.f"), false),
            (&v6("+.f"), false),
            (&format!("data.{}", v6("d.f")), false),
        ] {
            assert_eq!(store.is_internal_name(name), internal, "{name}");
        }
    }
}
