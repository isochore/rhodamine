//! Compiled policy sets, and the decision for one message or one chunk.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::sync::Arc;

use lattice::proto::{self, sink_guard::Action};
use lattice::{Guard, JsonFields, Label, OutOfRange, Scan, guard_applies};

/// A guard with its L7 condition.
#[derive(Clone, Debug, PartialEq)]
pub struct Sink {
    pub guard: proto::SinkGuard,
    pub bounds: Guard,
    pub json_fields: Arc<JsonFields>,
}

/// The effect of a policy set on one destination.
#[derive(Clone, Debug, PartialEq)]
pub struct Rule {
    /// The dictionary of the bits in `source` and in the guards.
    pub epoch: u32,
    pub source: Label,
    pub enforce: Guard,
    pub audit: Guard,
    pub opaque_enforce: Guard,
    pub opaque_audit: Guard,
    pub flags: u32,
    pub index: u32,
    pub protocol: proto::Protocol,
    pub tls: Vec<proto::TlsMode>,
    pub sinks: Vec<Arc<Sink>>,
    pub sources: Vec<String>,
}

/// A policy set. The default has no rules, for a pod that no policy selects.
#[derive(Debug, Default)]
pub struct Policy {
    pub id: u32,
    /// The dictionary of the bits in the rules.
    pub epoch: u32,
    pub granularity: proto::Granularity,
    pub strict: bool,
    /// The DNS rules of each name, and of each suffix, which starts with a dot.
    pub fqdns: HashMap<String, Vec<proto::FqdnRule>>,
    /// The rules in `fqdns`, for each port and protocol.
    ports: HashMap<(u32, u32), HashSet<u32>>,
    external: u32,
    rules: Vec<Arc<Rule>>,
    /// The result of [`Rules::json_fields`] for all rules.
    pub json_fields: Vec<Arc<JsonFields>>,
    pub has_credentials: bool,
}

impl Policy {
    /// Reads a policy set, and rejects one that is not valid.
    pub fn new(set: &proto::PolicySet) -> Result<Self, OutOfRange> {
        let mut fqdns = HashMap::<_, Vec<_>>::new();
        let mut ports = HashMap::<_, HashSet<_>>::new();
        for f in &set.fqdns {
            let name = f.pattern.strip_prefix('*').unwrap_or(&f.pattern);
            fqdns.entry(name.into()).or_default().push(f.clone());
            ports
                .entry((f.port, f.protocol))
                .or_default()
                .insert(f.rule);
        }
        let rules: Vec<_> = set
            .rules
            .iter()
            .map(|r| Rule::new(r, set.dictionary_epoch).map(Arc::new))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            json_fields: json_fields(&rules),
            has_credentials: rules
                .iter()
                .any(|r| r.sinks.iter().any(|s| s.has_credential())),
            id: set.kernel_id,
            epoch: set.dictionary_epoch,
            granularity: set.granularity(),
            strict: set.strict_heap_isolation,
            fqdns,
            ports,
            external: set.external_rule,
            rules,
        })
    }

    /// Returns the rule with a 1-based index. Index 0 means that no rule matched.
    pub fn rule(&self, index: u32) -> io::Result<Option<Arc<Rule>>> {
        match (index as usize).checked_sub(1).map(|i| self.rules.get(i)) {
            None => Ok(None),
            Some(Some(rule)) => Ok(Some(rule.clone())),
            Some(None) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("rule {index} is not in policy set {}", self.id),
            )),
        }
    }

    /// Returns the rules with these indexes.
    pub fn rules(&self, indexes: impl IntoIterator<Item = u32>) -> io::Result<Rules> {
        let mut rules = Rules::default();
        for index in indexes {
            rules.add(self.rule(index)?);
        }
        Ok(rules)
    }

    /// Reports whether a rule comes from a DNS pattern.
    pub fn is_fqdn(&self, index: u32) -> bool {
        self.ports.values().any(|rules| rules.contains(&index))
    }

    /// The exact names in DNS patterns.
    pub fn exact_names(&self) -> impl Iterator<Item = &String> {
        self.fqdns.keys().filter(|name| !name.starts_with('.'))
    }

    /// The rules of all DNS patterns for a port and a protocol.
    pub fn fqdn_rules(&self, port: u16, protocol: u8) -> impl Iterator<Item = u32> {
        let rules = self.ports.get(&(port.into(), protocol.into()));
        rules.into_iter().flatten().copied()
    }

    /// Returns the DNS rules for a name. For each port and protocol, only the most specific pattern
    /// applies, because its rule has the effect of the wider patterns.
    pub fn matching(&self, name: &str) -> impl Iterator<Item = &proto::FqdnRule> {
        let suffixes = name.match_indices('.').filter(|(at, _)| *at > 0);
        let mut known = HashSet::new();
        std::iter::once(name)
            .chain(suffixes.map(|(at, _)| &name[at..]))
            .filter_map(|pattern| self.fqdns.get(pattern))
            .flatten()
            .filter(move |f| known.insert((f.port, f.protocol)))
    }

    /// Reports whether a guard has this exact name.
    pub fn is_guarded(&self, name: &str) -> bool {
        self.fqdns
            .get(name)
            .is_some_and(|f| f.iter().any(|f| f.guarded))
    }

    /// Returns the rules for a DNS query. `external` is true for a name outside the cluster.
    pub fn query(&self, name: &str, external: bool) -> io::Result<Rules> {
        self.rules(
            self.matching(name)
                .map(|f| f.rule)
                .chain(external.then_some(self.external)),
        )
    }
}

impl Rule {
    fn new(r: &proto::Rule, epoch: u32) -> Result<Self, OutOfRange> {
        Ok(Self {
            epoch,
            source: Label::try_from(r.source.as_ref())?.with_epoch(epoch),
            enforce: r.enforce.as_ref().try_into()?,
            audit: r.audit.as_ref().try_into()?,
            opaque_enforce: r.opaque_enforce.as_ref().try_into()?,
            opaque_audit: r.opaque_audit.as_ref().try_into()?,
            flags: u32::from(r.redirect) | u32::from(r.fail_open) << 1,
            index: r.index,
            protocol: r.protocol(),
            tls: r.tls().collect(),
            sinks: r
                .sink_guards
                .iter()
                .map(|s| Sink::new(s).map(Arc::new))
                .collect::<Result<_, _>>()?,
            sources: r.sources.clone(),
        })
    }
}

impl Sink {
    fn new(s: &proto::SinkGuard) -> Result<Self, OutOfRange> {
        Ok(Self {
            bounds: s.bounds.as_ref().try_into()?,
            json_fields: Arc::new(JsonFields::new(&s.json_fields)),
            guard: s.clone(),
        })
    }

    fn has_credential(&self) -> bool {
        !self.guard.credential_names.is_empty()
    }

    fn has_name(&self, host: &str) -> bool {
        self.guard.credential_names.iter().any(|name| name == host)
    }

    /// The guard for traffic that cannot get its credential.
    fn closed(&self) -> Self {
        let guard = proto::SinkGuard {
            action: Action::Deny.into(),
            ..self.guard.clone()
        };
        Self {
            guard,
            bounds: Guard {
                closed: true,
                ..self.bounds
            },
            json_fields: self.json_fields.clone(),
        }
    }

    fn applies(&self, traffic: &Traffic) -> bool {
        match traffic {
            Traffic::Opaque | Traffic::WebSocket { .. } => true,
            Traffic::Query | Traffic::Other => {
                self.guard.http_methods.is_empty()
                    && self.guard.mcp_tools.is_empty()
                    && self.json_fields.is_empty()
            }
            Traffic::Http {
                methods,
                tools,
                json,
                ..
            } => {
                guard_applies(&self.guard, methods, tools.as_deref())
                    && (self.json_fields.is_empty() || json.matches(&self.json_fields))
            }
        }
    }

    /// The binding, if a violation goes to a declassifier.
    fn binding(&self) -> Option<&str> {
        (self.guard.action() == Action::RedirectToDeclassifier).then_some(&self.guard.binding)
    }
}

/// What the proxy knows about the traffic, for the L7 conditions.
#[derive(Clone, Debug)]
pub enum Traffic {
    /// The proxy cannot parse it. Each condition matches.
    Opaque,
    Http {
        /// The host that gets a credential. It is `None` if a guard with a credential cannot accept
        /// the request.
        host: Option<Arc<str>>,
        /// The result of [`lattice::request_methods`].
        methods: Vec<String>,
        /// The MCP tools that the request calls. `None` if the proxy cannot know them.
        tools: Option<Vec<String>>,
        json: Json,
    },
    /// A WebSocket whose first request has the credential for this host. Each condition matches.
    WebSocket { host: Arc<str> },
    /// A DNS query. It has no credential, and it does not go to the destination of the guard.
    Query,
    /// The proxy parsed it, and it is not a request, for example a response.
    Other,
}

impl Traffic {
    fn host(&self) -> Option<&str> {
        match self {
            Self::Http { host, .. } => host.as_deref(),
            Self::WebSocket { host } => Some(host),
            _ => None,
        }
    }
}

/// What the proxy knows about the body of a request, for `jsonFields`.
#[derive(Clone, Debug)]
pub enum Json {
    /// The request has no body.
    Empty,
    /// The comparison with some `jsonFields`. All others match.
    Scans(Vec<(Arc<JsonFields>, Scan)>),
}

impl Json {
    /// Starts the comparison with some `jsonFields`.
    pub fn new(fields: &[Arc<JsonFields>]) -> Self {
        Self::Scans(
            fields
                .iter()
                .map(|f| (f.clone(), Scan::default()))
                .collect(),
        )
    }

    /// Reads a part of the body, or its end. Returns true if more `jsonFields` match.
    pub fn read(&mut self, part: Option<&[u8]>) -> bool {
        let Self::Scans(scans) = self else {
            return false;
        };
        let mut has_changed = false;
        for (fields, scan) in scans.iter_mut().filter(|(_, scan)| !scan.is_match()) {
            match part {
                Some(part) => scan.push(fields, part),
                None => scan.finish(),
            }
            has_changed |= scan.is_match();
        }
        has_changed
    }

    fn matches(&self, fields: &Arc<JsonFields>) -> bool {
        match self {
            Self::Empty => false,
            Self::Scans(scans) => {
                let mut scans = scans.iter();
                scans
                    .find(|(f, _)| f == fields)
                    .is_none_or(|(_, scan)| scan.is_match())
            }
        }
    }
}

/// The different `jsonFields` of the guards in some rules.
fn json_fields<'a>(rules: impl IntoIterator<Item = &'a Arc<Rule>>) -> Vec<Arc<JsonFields>> {
    let mut all = Vec::new();
    for sink in rules.into_iter().flat_map(|r| &r.sinks) {
        if !sink.json_fields.is_empty() && !all.contains(&sink.json_fields) {
            all.push(sink.json_fields.clone());
        }
    }
    all
}

/// The rules for one destination, by index. Two policy sets can have different rules with one index.
#[derive(Clone, Debug, Default)]
pub struct Rules(BTreeMap<u32, Vec<Arc<Rule>>>);

impl Rules {
    /// Adds a rule once.
    pub fn add(&mut self, rule: impl IntoIterator<Item = Arc<Rule>>) {
        for rule in rule {
            let same = self.0.entry(rule.index).or_default();
            if !same.contains(&rule) {
                same.push(rule);
            }
        }
    }

    /// Adds all rules of `other`.
    pub fn extend(&mut self, other: &Self) {
        self.add(other.iter().cloned());
    }

    /// All rules.
    pub fn iter(&self) -> impl Iterator<Item = &Arc<Rule>> {
        self.0.values().flatten()
    }

    /// The names of the sources.
    pub fn sources(&self) -> Vec<String> {
        self.iter()
            .flat_map(|r| r.sources.iter().cloned())
            .collect()
    }

    /// Reports whether a guard has a condition on an MCP tool.
    pub fn has_tools(&self) -> bool {
        self.iter()
            .any(|r| r.sinks.iter().any(|s| !s.guard.mcp_tools.is_empty()))
    }

    /// The different `jsonFields` of the guards.
    pub fn json_fields(&self) -> Vec<Arc<JsonFields>> {
        json_fields(self.iter())
    }

    pub fn protocol(&self) -> proto::Protocol {
        self.iter()
            .map(|r| r.protocol)
            .max()
            .unwrap_or(proto::Protocol::Auto)
    }

    pub fn has_tls(&self, mode: proto::TlsMode) -> bool {
        self.iter().any(|r| r.tls.contains(&mode))
    }

    fn sinks(&self) -> impl Iterator<Item = &Arc<Sink>> {
        self.iter().flat_map(|r| &r.sinks)
    }

    /// The guards that have a credential for `host`.
    pub fn named(&self, host: &str) -> impl Iterator<Item = &Arc<Sink>> {
        self.sinks().filter(move |s| s.has_name(host))
    }

    /// Reports whether a guard without a TLS mode has a credential for `host`. The compiler makes such
    /// a rule only for the addresses of a Service, and only a governed pod gets the credential then.
    pub fn permits_plain(&self, host: &str) -> bool {
        let mut plain = self.iter().filter(|r| r.tls.is_empty());
        plain.any(|r| r.sinks.iter().any(|s| s.has_name(host)))
    }

    /// Reports whether a guard with a credential does not accept `traffic`. Some names can share an
    /// address, so a different guard can have the host. But a guard that only reports does not make an
    /// enforced guard accept more.
    fn refuses(&self, sink: &Sink, traffic: &Traffic) -> bool {
        let accepts = |host| self.named(host).any(|s| sink.guard.audit || !s.guard.audit);
        sink.has_credential()
            && !matches!(traffic, Traffic::Query)
            && !traffic.host().is_some_and(accepts)
    }

    /// Selects the guards that apply to `traffic`.
    pub fn checks(&self, traffic: &Traffic) -> Checks {
        let mut checks = Checks {
            enforce: Guard::UNGUARDED,
            audit: Guard::UNGUARDED,
            sinks: Vec::new(),
        };
        for rule in self.iter() {
            let (enforce, audit) = match traffic {
                Traffic::Opaque => (rule.opaque_enforce, rule.opaque_audit),
                _ => (rule.enforce, rule.audit),
            };
            checks.enforce = checks.enforce.meet(enforce);
            checks.audit = checks.audit.meet(audit);
            for sink in rule.sinks.iter().filter(|s| s.applies(traffic)) {
                let sink = if self.refuses(sink, traffic) {
                    Arc::new(sink.closed())
                } else {
                    sink.clone()
                };
                let folded = if sink.guard.audit {
                    &mut checks.audit
                } else {
                    &mut checks.enforce
                };
                *folded = folded.meet(sink.bounds);
                checks.sinks.push(sink);
            }
        }
        checks
    }
}

/// The guards that apply to one message.
#[derive(Clone, Debug)]
pub struct Checks {
    enforce: Guard,
    audit: Guard,
    sinks: Vec<Arc<Sink>>,
}

/// The guards that a label does not satisfy.
#[derive(Debug)]
pub struct Violation {
    pub blocked: bool,
    pub sinks: Vec<Arc<Sink>>,
}

impl Violation {
    /// The binding of the declassifier, if each enforced guard permits one.
    pub fn binding(&self) -> Option<&str> {
        let mut bindings = self
            .sinks
            .iter()
            .filter(|s| !s.guard.audit)
            .map(|s| s.binding());
        let first = bindings.next()??;
        bindings.all(|b| b.is_some()).then_some(first)
    }

    /// Reports whether a guard does not accept the traffic with any label.
    pub fn is_closed(&self) -> bool {
        self.sinks.iter().any(|s| s.bounds.closed)
    }

    pub fn names(&self) -> Vec<String> {
        self.sinks.iter().map(|s| s.guard.name.clone()).collect()
    }
}

impl Checks {
    /// Compares `label` with each guard.
    pub fn violation(&self, label: Label) -> Option<Violation> {
        let blocked = !label.satisfies(self.enforce);
        if !blocked && label.satisfies(self.audit) {
            return None;
        }
        let sinks = self
            .sinks
            .iter()
            .filter(|s| !label.satisfies(s.bounds))
            .cloned()
            .collect();
        Some(Violation { blocked, sinks })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bounds(max_secrecy: u32, min_integrity: u32) -> proto::Guard {
        proto::Guard {
            max_secrecy,
            min_integrity,
            allowed_compartments: u64::MAX,
            closed: false,
        }
    }

    fn sink(name: &str, methods: &[&str], tools: &[&str]) -> proto::SinkGuard {
        proto::SinkGuard {
            name: name.into(),
            bounds: Some(bounds(255, 128)),
            http_methods: methods.iter().map(|m| m.to_string()).collect(),
            mcp_tools: tools.iter().map(|t| t.to_string()).collect(),
            ..Default::default()
        }
    }

    fn policy(sinks: Vec<proto::SinkGuard>) -> Policy {
        let rule = proto::Rule {
            index: 1,
            opaque_enforce: Some(bounds(255, 128)),
            sink_guards: sinks,
            ..Default::default()
        };
        Policy::new(&proto::PolicySet {
            kernel_id: 7,
            rules: vec![rule],
            ..Default::default()
        })
        .unwrap()
    }

    #[test]
    fn conditions_select_guards() {
        let rules = policy(vec![
            sink("m", &["POST"], &[]),
            sink("t", &["POST"], &["pay_*"]),
        ])
        .rules([1])
        .unwrap();
        let low = Label {
            integrity: 0,
            ..Label::BOTTOM
        };
        let (pay, read) = (vec!["pay_out".to_owned()], vec!["read".to_owned()]);
        let http = |methods: &[&str], tools| Traffic::Http {
            host: None,
            methods: methods.iter().map(|m| (*m).to_owned()).collect(),
            tools,
            json: Json::Empty,
        };
        for (traffic, want) in [
            (Traffic::Opaque, vec!["m", "t"]),
            (Traffic::Other, vec![]),
            (http(&["GET"], None), vec![]),
            (http(&["GET", "post"], Some(vec![])), vec!["m"]),
            (http(&["POST"], Some(read)), vec!["m"]),
            (http(&["POST"], Some(pay)), vec!["m", "t"]),
            (http(&["POST"], None), vec!["m", "t"]),
        ] {
            let checks = rules.checks(&traffic);
            assert!(checks.violation(Label::BOTTOM).is_none());
            let got = checks.violation(low);
            assert_eq!(
                got.as_ref().map_or(vec![], |v| v.names()),
                want,
                "{traffic:?}"
            );
            assert_eq!(
                got.is_some_and(|v| v.blocked),
                !want.is_empty(),
                "{traffic:?}"
            );
        }
    }

    #[test]
    fn credential_needs_its_host() {
        let guard = |name: &str, audit| proto::SinkGuard {
            audit,
            bounds: Some(bounds(255, 0)),
            action: Action::RedirectToDeclassifier.into(),
            credential_names: vec![format!("{name}.test")],
            ..sink(name, &[], &[])
        };
        let http = |host: &str| Traffic::Http {
            host: Some(host.into()),
            methods: vec!["GET".into()],
            tools: None,
            json: Json::Empty,
        };
        let socket = |host: &str| Traffic::WebSocket { host: host.into() };
        let guards = vec![guard("a", false), guard("b", false), guard("c", true)];
        let rules = policy(guards).rules([1]).unwrap();
        for (traffic, want) in [
            (http("a.test"), vec![]),
            (socket("b.test"), vec![]),
            (Traffic::Query, vec![]),
            // The guard that only reports does not open the address for its host.
            (http("c.test"), vec!["a", "b"]),
            (http("d.test"), vec!["a", "b", "c"]),
            (Traffic::Other, vec!["a", "b", "c"]),
            (Traffic::Opaque, vec!["a", "b", "c"]),
        ] {
            let violation = rules.checks(&traffic).violation(Label::BOTTOM);
            let got = violation.as_ref().map_or(vec![], |v| v.names());
            assert_eq!(got, want, "{traffic:?}");
            assert!(violation.is_none_or(|v| v.blocked && v.binding().is_none()));
        }
        let rules = policy(vec![guard("c", true)]).rules([1]).unwrap();
        let violation = rules.checks(&http("d.test")).violation(Label::BOTTOM);
        assert!(!violation.unwrap().blocked);
    }

    #[test]
    fn json_fields_select_guards() {
        let guard = |name: &str| proto::SinkGuard {
            json_fields: vec![proto::JsonField {
                name: name.into(),
                values: vec![],
            }],
            ..sink(name, &["POST"], &[])
        };
        let rules = policy(vec![guard("a"), guard("b")]).rules([1]).unwrap();
        let low = Label {
            integrity: 0,
            ..Label::BOTTOM
        };
        let names = |method: &str, json: &Json| {
            let traffic = Traffic::Http {
                host: None,
                methods: vec![method.into()],
                tools: None,
                json: json.clone(),
            };
            let violation = rules.checks(&traffic).violation(low);
            violation.map_or(vec![], |v| v.names())
        };
        let fields = rules.json_fields();
        let mut json = Json::new(&fields);
        for (part, has_changed, want) in [
            (&br#"{"c":1,"#[..], false, vec![]),
            (br#""b":"#, true, vec!["b"]),
            (b"2,", false, vec!["b"]),
        ] {
            assert_eq!(json.read(Some(part)), has_changed);
            assert_eq!(names("POST", &json), want);
        }
        assert!(json.read(None), "the document is not complete");
        assert_eq!(names("POST", &json), ["a", "b"]);
        assert!(names("GET", &json).is_empty());
        assert!(names("POST", &Json::Empty).is_empty());
        assert_eq!(names("POST", &Json::new(&fields[..1])), ["b"]);
    }

    #[test]
    fn audit_guard_reports_and_does_not_block() {
        let rules = policy(vec![proto::SinkGuard {
            audit: true,
            ..sink("a", &[], &[])
        }])
        .rules([1])
        .unwrap();
        let v = rules
            .checks(&Traffic::Other)
            .violation(Label {
                integrity: 0,
                ..Label::BOTTOM
            })
            .unwrap();
        assert!(!v.blocked);
        assert_eq!(v.names(), ["a"]);
    }

    #[test]
    fn declassifier_needs_the_consent_of_each_guard() {
        let redirect = proto::SinkGuard {
            action: Action::RedirectToDeclassifier.into(),
            binding: "ns/b".into(),
            ..sink("r", &[], &[])
        };
        let low = Label {
            integrity: 0,
            ..Label::BOTTOM
        };
        let violation = |sinks| {
            policy(sinks)
                .rules([1])
                .unwrap()
                .checks(&Traffic::Other)
                .violation(low)
                .unwrap()
        };
        assert_eq!(violation(vec![redirect.clone()]).binding(), Some("ns/b"));
        assert_eq!(
            violation(vec![redirect, sink("deny", &[], &[])]).binding(),
            None
        );
    }

    #[test]
    fn most_specific_pattern_applies() {
        let fqdn = |pattern: &str, port, rule| proto::FqdnRule {
            pattern: pattern.into(),
            port,
            protocol: 6,
            rule,
            ..Default::default()
        };
        let policy = Policy::new(&proto::PolicySet {
            fqdns: vec![
                fqdn("*.com", 443, 1),
                fqdn("*.example.com", 443, 2),
                fqdn("api.example.com", 443, 3),
                fqdn("*.com", 80, 4),
            ],
            ..Default::default()
        })
        .unwrap();
        for (name, want) in [
            ("api.example.com", vec![3, 4]),
            ("a.api.example.com", vec![2, 4]),
            ("www.example.com", vec![2, 4]),
            ("example.com", vec![1, 4]),
            ("badexample.com", vec![1, 4]),
            ("example.org", vec![]),
            ("com", vec![]),
            ("", vec![]),
        ] {
            assert_eq!(
                policy.matching(name).map(|f| f.rule).collect::<Vec<_>>(),
                want,
                "{name}"
            );
        }
    }

    #[test]
    fn unknown_rule_is_an_error() {
        let p = policy(vec![]);
        assert!(p.rule(0).unwrap().is_none());
        assert!(p.rule(1).unwrap().is_some());
        assert!(p.rule(2).is_err());
    }
}
