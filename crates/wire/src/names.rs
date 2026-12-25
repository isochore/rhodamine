//! Rules that come from DNS answers.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, hash_map};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_proto::rr::RecordType::{self, A, AAAA, HTTPS};
use lattice::proto::Protocol;
use lattice::{Guard, Label};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_util::task::AbortOnDropHandle;

use crate::dns::{self, Dns, Hooks, Permit};
use crate::maps::{
    FqdnValue, Maps, RULE_FAIL_OPEN, RULE_REDIRECT, RawRule, RuleKey, TCP, UDP, boottime_ns,
};
use crate::netns::Netns;
use crate::node::{Description, Node, log_failure};
use crate::outbound::Outbound;
use crate::pod::{Connection, Pod, Reservation, Subject, Task};
use crate::policy::{Policy, Rule, Rules, Traffic};
use crate::relay::{Intake, Remote};
use crate::sync::{lock, read};
use crate::web::{Dial, Security};

/// The time that a rule stays after the TTL of its answer.
const GRACE: Duration = Duration::from_secs(60);
const SWEEP: Duration = Duration::from_secs(10);
/// One policy set can thus use only a part of the kernel map. The queries of pods can use one half
/// of it, so that the exact names in policies, which the proxy resolves, always have the other half.
const MAX_NAMES: usize = 1 << 14;

/// The rules for an address, with the time at which each one ends.
#[derive(Default)]
struct Entry {
    rules: BTreeMap<u32, u64>,
    /// The value that a process before this one wrote. Its names are not known.
    inherited: Option<FqdnValue>,
}

impl Entry {
    fn load(maps: &Maps, key: &RuleKey) -> io::Result<Self> {
        Ok(Self {
            rules: BTreeMap::new(),
            inherited: maps.fqdn_rules.read(key)?,
        })
    }

    /// Adds a rule. Returns true if the address did not have it.
    fn add(&mut self, rule: u32, end: u64) -> bool {
        let known = self.rules.insert(rule, end);
        if let Some(known) = known.filter(|known| *known > end) {
            self.rules.insert(rule, known);
        }
        known.is_none()
    }

    /// Reports whether a rule ended.
    fn expire(&mut self, now: u64) -> bool {
        let before = self.rules.len();
        self.rules.retain(|_, end| *end > now);
        self.inherited.take_if(|v| v.expires_ns <= now).is_some() || self.rules.len() < before
    }

    /// The rules of all names. Hosts that share an address thus get the strict part of each rule.
    fn rules(&self, policy: &Policy, key: &RuleKey) -> io::Result<Rules> {
        let mut rules = policy.rules(self.rules.keys().copied())?;
        if let Some(value) = &self.inherited {
            // The value has all guards without an L7 condition. It has no conditions and no TLS modes,
            // and its index is that of one rule, so each rule that can be a part of it applies.
            rules.add([Arc::new(from_kernel(&value.rule, policy.epoch))]);
            for index in policy.fqdn_rules(u16::from_be_bytes(key.port), key.protocol) {
                rules.add(policy.rule(index)?.filter(|rule| {
                    index == value.rule.index || fold(value.rule, to_kernel(rule)) == value.rule
                }));
            }
        }
        Ok(rules)
    }

    /// Writes the rules to the kernel, or deletes them if none is left.
    fn write(&self, maps: &Maps, policy: &Policy, key: &RuleKey) -> io::Result<()> {
        let rules = policy.rules(self.rules.keys().copied())?;
        let rules = rules.iter().map(to_kernel);
        let rules = rules.chain(self.inherited.map(|v| v.rule));
        let Some(rule) = rules.reduce(fold) else {
            return maps.fqdn_rules.delete(key);
        };
        let ends = self
            .rules
            .values()
            .copied()
            .chain(self.inherited.map(|v| v.expires_ns));
        let expires_ns = ends.max().unwrap_or(0);
        maps.fqdn_rules.set(key, &FqdnValue { rule, expires_ns })?;
        maps.labels.check()
    }
}

fn to_kernel(rule: &Arc<Rule>) -> RawRule {
    RawRule {
        source: rule.source.into(),
        guards: [
            rule.enforce,
            rule.audit,
            rule.opaque_enforce,
            rule.opaque_audit,
        ]
        .map(Into::into),
        flags: rule.flags,
        index: rule.index,
    }
}

fn from_kernel(raw: &RawRule, epoch: u32) -> Rule {
    let [enforce, audit, opaque_enforce, opaque_audit] = raw.guards.map(Guard::from);
    Rule {
        epoch,
        source: Label::from(raw.source).with_epoch(epoch),
        enforce,
        audit,
        opaque_enforce,
        opaque_audit,
        flags: raw.flags,
        index: raw.index,
        protocol: Protocol::Auto,
        tls: Vec::new(),
        sinks: Vec::new(),
        sources: Vec::new(),
    }
}

/// Combines two rules for one address. The result is as strict as both.
fn fold(a: RawRule, b: RawRule) -> RawRule {
    let closed = |r: &RawRule| r.flags & (RULE_REDIRECT | RULE_FAIL_OPEN) == RULE_REDIRECT;
    let mut flags = a.flags | b.flags;
    if closed(&a) || closed(&b) {
        flags &= !RULE_FAIL_OPEN;
    }
    RawRule {
        source: Label::from(a.source).join(b.source.into()).into(),
        guards: std::array::from_fn(|i| Guard::from(a.guards[i]).meet(b.guards[i].into()).into()),
        flags,
        index: a.index,
    }
}

/// The addresses of one policy set.
#[derive(Default)]
struct Table {
    entries: HashMap<RuleKey, Entry>,
    /// The addresses of each name, with the time at which each one ends. A new policy set can have
    /// different rules for a name.
    names: HashMap<String, HashMap<IpAddr, u64>>,
    /// The number of addresses in `names`, up to [`MAX_NAMES`].
    count: usize,
}

impl Table {
    /// Adds an address of a name. Returns false if the table is full.
    fn add_name(&mut self, name: &str, ip: IpAddr, end: u64, limit: usize) -> bool {
        let known = match self.names.get_mut(name) {
            Some(known) => known,
            None => self.names.entry(name.to_owned()).or_default(),
        };
        match known.entry(ip) {
            hash_map::Entry::Occupied(mut known) => {
                let known = known.get_mut();
                *known = end.max(*known);
            }
            hash_map::Entry::Vacant(_) if self.count >= limit => return false,
            hash_map::Entry::Vacant(new) => {
                new.insert(end);
                self.count += 1;
            }
        }
        true
    }

    fn entry(&mut self, maps: &Maps, key: RuleKey) -> io::Result<&mut Entry> {
        Ok(match self.entries.entry(key) {
            hash_map::Entry::Occupied(entry) => entry.into_mut(),
            hash_map::Entry::Vacant(entry) => entry.insert(Entry::load(maps, &key)?),
        })
    }

    /// Deletes what ended.
    fn expire(&mut self, maps: &Maps, policy: &Policy, now: u64) -> io::Result<()> {
        self.names.retain(|_, known| {
            known.retain(|_, end| *end > now);
            !known.is_empty()
        });
        self.count = self.names.values().map(HashMap::len).sum();
        let mut result = Ok(());
        self.entries.retain(|key, entry| {
            if entry.expire(now) {
                let written = entry.write(maps, policy, key);
                if written.is_err() {
                    result = written;
                }
            }
            !entry.rules.is_empty() || entry.inherited.is_some()
        });
        result
    }
}

/// The addresses of the names in policies.
#[derive(Default)]
pub struct Names {
    /// Changes when an address gets a new rule, so that open connections look again.
    version: AtomicU64,
    /// The connections of all pods wait for this lock, so no task keeps it for a complete answer.
    tables: Mutex<HashMap<u32, Table>>,
    /// One task for each policy set that has exact names.
    watches: Mutex<HashMap<u32, AbortOnDropHandle<()>>>,
}

/// The number of addresses that a policy set can get from a query.
fn space(tables: &HashMap<u32, Table>, maps: &Maps, policy: u32, is_pod: bool) -> usize {
    let used = tables.get(&policy).map_or(0, |t| t.entries.len());
    if !is_pod {
        return MAX_NAMES.saturating_sub(used);
    }
    let all: usize = tables.values().map(|t| t.entries.len()).sum();
    let left = (MAX_NAMES / 2).saturating_sub(used);
    left.min((maps.fqdn_rules.max_entries / 2).saturating_sub(all))
}

impl Names {
    /// Makes open connections look for their rules again.
    pub fn renew(&self) {
        self.version.fetch_add(1, Ordering::Release);
    }

    /// Counts the changes that add rules.
    pub fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }

    /// Finds the rules for an address. This includes the ones that the kernel map combines.
    pub fn rules(
        &self,
        maps: &Maps,
        policy: &Policy,
        address: SocketAddr,
        protocol: u8,
    ) -> io::Result<Rules> {
        let mut rules = Rules::default();
        if policy.fqdns.is_empty() {
            return Ok(rules);
        }
        let tables = lock(&self.tables);
        let table = tables.get(&policy.id);
        for (port, protocol) in [(address.port(), protocol), (0, 0)] {
            let key = RuleKey::new(policy.id, port, protocol, address.ip());
            match table.and_then(|t| t.entries.get(&key)) {
                Some(entry) => rules.extend(&entry.rules(policy, &key)?),
                None => rules.extend(&Entry::load(maps, &key)?.rules(policy, &key)?),
            }
        }
        Ok(rules)
    }

    /// Makes the tables of policy sets, with the rules that the agent or an earlier process wrote.
    fn open(&self, maps: &Maps, policies: impl IntoIterator<Item = u32>) -> io::Result<()> {
        let mut new: HashMap<u32, Table> = {
            let tables = lock(&self.tables);
            let new = policies.into_iter().filter(|id| !tables.contains_key(id));
            new.map(|id| (id, Table::default())).collect()
        };
        if new.is_empty() {
            return Ok(());
        }
        for key in maps.fqdn_rules.keys()? {
            if let Some(table) = new.get_mut(&key.policy) {
                table.entry(maps, key)?;
            }
        }
        let mut tables = lock(&self.tables);
        for (id, table) in new {
            tables.entry(id).or_insert(table);
        }
        Ok(())
    }

    /// Records the addresses of `names` in the rules of a policy set. `is_pod` is false for the names
    /// that the proxy resolves.
    fn learn(
        &self,
        maps: &Maps,
        policy: &Policy,
        names: &[String],
        answers: &[(IpAddr, Duration)],
        is_pod: bool,
    ) -> io::Result<()> {
        let now = boottime_ns();
        let mut known = BTreeSet::new();
        let mut rules = BTreeSet::new();
        for name in names {
            for f in policy.matching(name) {
                known.insert(name);
                rules.insert((f.port as u16, f.protocol as u8, f.rule));
            }
        }
        if known.is_empty() {
            return Ok(());
        }
        self.open(maps, [policy.id])?;
        let full = || {
            let text = "the policy set has too many DNS names";
            io::Error::new(io::ErrorKind::QuotaExceeded, text)
        };
        let limit = if is_pod { MAX_NAMES / 2 } else { MAX_NAMES };
        let rules = Vec::from_iter(rules);
        for &(ip, ttl) in answers {
            let mut tables = lock(&self.tables);
            let mut space = space(&tables, maps, policy.id, is_pod);
            let table = tables.entry(policy.id).or_default();
            let end = now + (ttl + GRACE).as_nanos() as u64;
            for name in &known {
                if !table.add_name(name, ip, end, limit) {
                    return Err(full());
                }
            }
            for group in rules.chunk_by(|a, b| (a.0, a.1) == (b.0, b.1)) {
                let key = RuleKey::new(policy.id, group[0].0, group[0].1, ip);
                if !table.entries.contains_key(&key) {
                    space = space.checked_sub(1).ok_or_else(full)?;
                }
                let entry = table.entry(maps, key)?;
                let mut is_new = false;
                for &(_, _, rule) in group {
                    is_new |= entry.add(rule, end);
                }
                entry.expire(now);
                entry.write(maps, policy, &key)?;
                if is_new {
                    self.renew();
                }
            }
        }
        Ok(())
    }

    /// Copies the addresses to a new policy set of a pod, before the kernel uses the set. The new
    /// set can have different patterns, so the agent cannot do this.
    pub fn carry(&self, node: &Node, maps: &Maps, old: &Policy, new: &Policy) -> io::Result<()> {
        if old.id == new.id {
            return Ok(());
        }
        self.open(maps, [old.id, new.id])?;
        let now = boottime_ns();
        let (names, known) = {
            let mut tables = lock(&self.tables);
            let source = tables.entry(old.id).or_default();
            let known = source.entries.iter().map(|(key, entry)| {
                let policy = new.id;
                (RuleKey { policy, ..*key }, entry.inherited)
            });
            (source.names.clone(), HashMap::<_, _>::from_iter(known))
        };
        let mut changed = HashSet::new();
        for (&key, value) in &known {
            let Some(value) = value else { continue };
            let mut rules = Rules::default();
            rules.add([Arc::new(from_kernel(&value.rule, old.epoch))]);
            let current = read(&node.store).current(rules);
            let mut tables = lock(&self.tables);
            let entry = tables.entry(new.id).or_default().entry(maps, key)?;
            for rule in current.iter().map(to_kernel) {
                let known = entry.inherited.unwrap_or(FqdnValue { rule, ..*value });
                entry.inherited = Some(FqdnValue {
                    rule: fold(known.rule, rule),
                    expires_ns: known.expires_ns.max(value.expires_ns),
                });
            }
            changed.insert(key);
        }
        let mut skipped = 0;
        for (name, addresses) in names {
            let rules = Vec::from_iter(new.matching(&name));
            for (ip, end) in addresses {
                let mut tables = lock(&self.tables);
                let mut space = space(&tables, maps, new.id, true);
                let table = tables.entry(new.id).or_default();
                for f in &rules {
                    let key = RuleKey::new(new.id, f.port as u16, f.protocol as u8, ip);
                    // The address keeps a rule on each port that has one now.
                    if !known.contains_key(&key) && !table.entries.contains_key(&key) {
                        let Some(left) = space.checked_sub(1) else {
                            skipped += 1;
                            continue;
                        };
                        space = left;
                    }
                    table.add_name(&name, ip, end, usize::MAX);
                    table.entry(maps, key)?.add(f.rule, end);
                    changed.insert(key);
                }
            }
        }
        if skipped > 0 {
            tracing::warn!(
                policy = new.id,
                skipped,
                "the policy set has too many DNS names"
            );
        }
        for key in changed {
            let mut tables = lock(&self.tables);
            let entry = tables.entry(new.id).or_default().entry(maps, key)?;
            entry.expire(now);
            entry.write(maps, new, &key)?;
        }
        Ok(())
    }

    /// Deletes the rules that ended.
    fn sweep(&self, node: &Node) -> io::Result<()> {
        let maps = node.maps()?;
        let policy = |id| read(&node.store).policy_by_id(id);
        // The agent deletes the kernel rules of an old policy set.
        lock(&self.tables).retain(|id, _| policy(*id).is_some());
        let policies = Vec::from_iter(read(&node.store).policies().map(|p| p.id));
        self.open(&maps, policies)?;
        // The agent can copy rules to a set at each change of a pod.
        for key in maps.fqdn_rules.keys()? {
            if let Some(table) = lock(&self.tables).get_mut(&key.policy) {
                table.entry(&maps, key)?;
            }
        }
        let now = boottime_ns();
        let mut result = Ok(());
        for (id, table) in lock(&self.tables).iter_mut() {
            let Some(policy) = policy(*id) else { continue };
            result = result.and(table.expire(&maps, &policy, now));
        }
        result
    }

    /// Deletes old rules until the process stops.
    pub async fn clean(node: Arc<Node>) {
        loop {
            tokio::time::sleep(SWEEP).await;
            if let Err(error) = node.names.sweep(&node) {
                tracing::error!(%error, "old DNS rules not deleted");
            }
        }
    }

    /// Resolves the exact names of all policy sets at regular intervals.
    pub fn watch(&self, node: &Arc<Node>) {
        let policies = Vec::from_iter(read(&node.store).policies().cloned());
        let maps = node.maps();
        if let Err(error) = maps.and_then(|m| self.open(&m, policies.iter().map(|p| p.id))) {
            tracing::error!(%error, "DNS rules of the kernel not read");
        }
        let mut watches = lock(&self.watches);
        watches.retain(|id, _| policies.iter().any(|p| p.id == *id));
        for policy in policies
            .into_iter()
            .filter(|p| !watches.contains_key(&p.id))
            .collect::<Vec<_>>()
        {
            let names = Vec::from_iter(policy.exact_names().cloned());
            if names.is_empty() {
                continue;
            }
            let id = policy.id;
            let dns = Dns::new(Resolver::new(node.clone(), None, 0));
            let task = async move { dns.keep_resolved(&Session::Policy(policy), &names).await };
            watches.insert(id, AbortOnDropHandle::new(tokio::spawn(task)));
        }
    }
}

/// The policy decisions of the DNS forwarder in one network namespace.
pub struct Resolver {
    node: Arc<Node>,
    owner: Option<Arc<Pod>>,
    cookie: u64,
}

/// The origin of a query.
pub enum Session {
    /// The proxy resolves the names in a policy set.
    Policy(Arc<Policy>),
    /// A pod sent the query.
    Pod(Box<Client>),
}

/// A pod that sends queries, and the resolver that it selected.
pub struct Client {
    resolver: Outbound,
    policy: u32,
    _connection: Option<Connection>,
    _memory: Reservation,
}

impl Resolver {
    /// Makes the hooks for the listeners in a namespace. Without `owner`, the flow gives the pod.
    pub fn new(node: Arc<Node>, owner: Option<Arc<Pod>>, cookie: u64) -> Self {
        Self {
            node,
            owner,
            cookie,
        }
    }

    /// The rules for the names in a query or an answer.
    fn rules(&self, policy: &Policy, names: &[String]) -> io::Result<Rules> {
        let mut rules = Rules::default();
        for name in names {
            let external = !read(&self.node.store).is_internal_name(name);
            rules.extend(&policy.query(name, external)?);
        }
        Ok(read(&self.node.store).current(rules))
    }

    fn permits(&self, client: &Client, name: &str, kind: RecordType) -> io::Result<Permit> {
        let node = &self.node;
        let subject = &client.resolver.subject;
        let policy = subject.pod.policy()?;
        let resolver = client.resolver.remote.rules(node, &policy)?;
        // The proxy itself resolves this name at regular intervals. The same query of a pod thus tells
        // the owner of the name nothing but its time.
        let fixed = policy.is_guarded(name) && matches!(kind, A | AAAA | HTTPS);
        let external = !fixed && !read(&node.store).is_internal_name(name);
        let mut rules = read(&node.store).current(policy.query(name, external)?);
        rules.extend(&resolver);

        let label = subject.label(node)?;
        let about = Description {
            destination: name.to_owned(),
            protocol: "dns",
            ..Default::default()
        };
        if let Some(violation) = rules.checks(&Traffic::Other).violation(label) {
            node.violation(&subject.pod, label, &about, &violation);
            if violation.blocked {
                return Ok(Permit::Refused);
            }
        }
        let source = read(&node.store).source(&resolver);
        subject.join(node, source, &about, resolver.sources())?;
        Ok(if fixed { Permit::Fixed } else { Permit::Any })
    }
}

impl Hooks for Resolver {
    type Session = Session;

    fn session(&self, address: SocketAddr, stream: Option<&TcpStream>) -> io::Result<Session> {
        let owner = self.owner.as_ref();
        let (pod, flow, protocol) = match stream {
            Some(stream) => {
                let (pod, flow) = self.node.accepted(owner, stream)?;
                (pod, flow, TCP)
            }
            None => {
                let (pod, flow) = self.node.queried(owner, self.cookie, address)?;
                (pod, flow, UDP)
            }
        };
        // eBPF deletes the labels of a UDP socket.
        let task = Arc::new(Task::new(stream.is_none().then_some(flow.cookie)));
        let connection = stream
            .is_some()
            .then(|| Connection::new(&self.node, &task, flow.cookie, true));
        let to = SocketAddr::new(flow.daddr.into(), u16::from_be_bytes(flow.dport));
        let memory = pod.admit(&self.node)?;
        let remote = Remote::new(&self.node, to, protocol, Some(&flow))?;
        Ok(Session::Pod(Box::new(Client {
            resolver: Outbound::new(self.node.clone(), Subject::new(pod, task), remote),
            policy: flow.policy,
            _connection: connection,
            _memory: memory,
        })))
    }

    fn check(&self, session: &Session, name: &str, kind: RecordType) -> Permit {
        let Session::Pod(client) = session else {
            return Permit::Any;
        };
        self.permits(client, name, kind).unwrap_or_else(|error| {
            let pod = &client.resolver.subject.pod;
            log_failure(&pod.name, &error, "DNS query not checked");
            Permit::Refused
        })
    }

    fn learned(
        &self,
        session: &Session,
        names: &[String],
        answers: &[(IpAddr, Duration)],
        has_data: bool,
    ) -> io::Result<()> {
        let maps = self.node.maps()?;
        let known = &self.node.names;
        let learn = |policy: &Policy| known.learn(&maps, policy, names, answers, true);
        match session {
            Session::Policy(policy) => known.learn(&maps, policy, names, answers, false),
            Session::Pod(client) => {
                // The kernel can use the old set for a short time after the proxy got the new one.
                let subject = &client.resolver.subject;
                let policy = subject.pod.policy()?;
                let kernel = read(&self.node.store)
                    .policy_by_id(client.policy)
                    .filter(|p| p.id != policy.id);
                kernel.map_or(Ok(()), |p| learn(&p))?;
                learn(&policy)?;
                if has_data {
                    let rules = self.rules(&policy, names)?;
                    let destination = names.first().cloned().unwrap_or_default();
                    let about = Description {
                        destination,
                        protocol: "dns",
                        ..Default::default()
                    };
                    let source = read(&self.node.store).source(&rules);
                    subject.join(&self.node, source, &about, rules.sources())?;
                }
                Ok(())
            }
        }
    }

    fn socket(&self, session: &Session) -> io::Result<(socket2::Socket, SocketAddr)> {
        Ok(match session {
            Session::Policy(_) => {
                let to = self.node.resolver;
                (Netns::current()?.socket(to, false)?, to)
            }
            Session::Pod(client) => {
                let Outbound {
                    subject, remote, ..
                } = &client.resolver;
                let socket = subject.pod.netns()?.socket(remote.address, false)?;
                (socket, remote.address)
            }
        })
    }

    async fn governed(&self, session: &Session) {
        let Session::Pod(client) = session else {
            // The names in policies are not data of a pod.
            return std::future::pending().await;
        };
        let wait = read(&self.node.store).governed(client.resolver.remote.address, UDP);
        wait.await;
    }

    async fn exchange(&self, session: &Session, query: &[u8]) -> io::Result<Vec<u8>> {
        let Session::Pod(client) = session else {
            let mut stream = Netns::current()?.connect(self.node.resolver).await?;
            return dns::exchange(&mut stream, query).await;
        };
        let resolver = &client.resolver;
        let about = Arc::new(resolver.remote.describe("dns"));
        let mut gate = resolver.gate(Traffic::Other, &about);
        // The TLS modes of the rules do not apply to DNS.
        let dial = Dial {
            opaque: true,
            security: Security::Client,
            ..Default::default()
        };
        let mut stream = resolver.open(&dial, &mut gate).await?;
        gate.chunk()?;
        let reply = dns::exchange(&mut stream, query).await?;
        // The next query can then use the same tunnel.
        stream.shutdown().await?;
        Intake::new(&self.node, &resolver.subject, &resolver.remote, &about).chunk()?;
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lattice::proto::{self, TlsMode};

    #[test]
    fn fold_keeps_the_strict_part_of_each_rule() {
        let rule = |secrecy, max_secrecy, flags, index| {
            let guard = Guard {
                max_secrecy,
                ..Guard::UNGUARDED
            };
            let source = Label {
                secrecy,
                ..Label::BOTTOM
            };
            RawRule {
                source: source.into(),
                guards: [guard.into(); 4],
                flags,
                index,
            }
        };
        let open = RULE_REDIRECT | RULE_FAIL_OPEN;
        for (a, b, want) in [
            (open, 0, open),
            (open, open, open),
            (open, RULE_REDIRECT, RULE_REDIRECT),
            (0, 0, 0),
        ] {
            assert_eq!(
                fold(rule(1, 255, a, 3), rule(2, 64, b, 4)),
                rule(2, 64, want, 3)
            );
            assert_eq!(
                fold(rule(1, 255, b, 3), rule(2, 64, a, 4)),
                rule(2, 64, want, 3)
            );
        }
    }

    #[test]
    fn address_keeps_a_rule_as_long_as_one_name_has_it() {
        let mut entry = Entry::default();
        assert!(entry.add(1, 20));
        assert!(!entry.add(1, 10));
        assert!(!entry.expire(19));
        assert!(entry.expire(20));

        let mut table = Table::default();
        let ip = IpAddr::from([10, 0, 0, 1]);
        assert!(table.add_name("a.test", ip, 1, 1));
        assert!(table.add_name("a.test", ip, 2, 1));
        assert!(!table.add_name("b.test", ip, 1, 1), "the table is full");
    }

    #[test]
    fn value_of_an_earlier_process_has_all_its_rules() {
        let guard = |max_secrecy| {
            let guard = Guard {
                max_secrecy,
                ..Guard::UNGUARDED
            };
            Some(guard.into())
        };
        let rule = |index, max_secrecy, tls: TlsMode| proto::Rule {
            index,
            opaque_enforce: guard(max_secrecy),
            tls: vec![tls.into()],
            ..Default::default()
        };
        let fqdn = |rule| proto::FqdnRule {
            pattern: format!("{rule}.test"),
            port: 443,
            protocol: 6,
            rule,
            ..Default::default()
        };
        let policy = Policy::new(&proto::PolicySet {
            rules: vec![
                rule(1, 128, TlsMode::Intercept),
                rule(2, 64, TlsMode::Originate),
                rule(3, 32, TlsMode::Intercept),
            ],
            fqdns: vec![fqdn(1), fqdn(2), fqdn(3)],
            ..Default::default()
        })
        .unwrap();
        let raw = |index| to_kernel(&policy.rule(index).unwrap().unwrap());
        let key = RuleKey::new(0, 443, 6, IpAddr::from([10, 0, 0, 1]));
        for (value, want) in [
            (raw(1), vec![1, 1]),
            (fold(raw(1), raw(2)), vec![1, 1, 2]),
            (fold(raw(2), raw(1)), vec![1, 2, 2]),
        ] {
            let entry = Entry {
                inherited: Some(FqdnValue {
                    rule: value,
                    expires_ns: 1,
                }),
                ..Default::default()
            };
            let rules = entry.rules(&policy, &key).unwrap();
            assert_eq!(Vec::from_iter(rules.iter().map(|r| r.index)), want);
        }
    }
}
