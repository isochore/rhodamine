//! Compiled policy sets, and the decision for one message or one chunk.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::sync::Arc;

use http::{HeaderMap, Method};
use lattice::proto::{self, sink_guard::Action};
use lattice::{Guard, Label, OutOfRange, guard_applies};

/// A guard with its L7 condition.
#[derive(Clone, Debug, PartialEq)]
pub struct Sink {
    pub guard: proto::SinkGuard,
    pub bounds: Guard,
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
        Ok(Self {
            id: set.kernel_id,
            epoch: set.dictionary_epoch,
            granularity: set.granularity(),
            strict: set.strict_heap_isolation,
            fqdns,
            ports,
            external: set.external_rule,
            rules: set
                .rules
                .iter()
                .map(|r| Rule::new(r, set.dictionary_epoch).map(Arc::new))
                .collect::<Result<_, _>>()?,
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
            guard: s.clone(),
        })
    }

    fn applies(&self, traffic: &Traffic) -> bool {
        match traffic {
            Traffic::Opaque => true,
            Traffic::Other => self.guard.http_methods.is_empty() && self.guard.mcp_tools.is_empty(),
            Traffic::Http { methods, tools } => methods
                .iter()
                .any(|m| guard_applies(&self.guard, m, tools.as_deref())),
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
        /// The method, and each method in an override header.
        methods: Vec<String>,
        /// The MCP tools that the request calls. `None` if the proxy cannot know them.
        tools: Option<Vec<String>>,
    },
    /// The proxy parsed it, and it is not a request: a response or a DNS query.
    Other,
}

impl Traffic {
    /// Describes an HTTP request. Frameworks can take the method from a header, so a guard on a
    /// method reads these headers too.
    pub fn http(method: &Method, headers: &HeaderMap, tools: Option<Vec<String>>) -> Self {
        let overrides = [
            "x-http-method-override",
            "x-http-method",
            "x-method-override",
        ]
        .into_iter()
        .flat_map(|name| headers.get_all(name))
        .filter_map(|v| v.to_str().ok())
        .map(|v| v.trim().to_owned());
        Self::Http {
            methods: std::iter::once(method.to_string())
                .chain(overrides)
                .collect(),
            tools,
        }
    }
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

    pub fn protocol(&self) -> proto::Protocol {
        self.iter()
            .map(|r| r.protocol)
            .max()
            .unwrap_or(proto::Protocol::Auto)
    }

    pub fn has_tls(&self, mode: proto::TlsMode) -> bool {
        self.iter().any(|r| r.tls.contains(&mode))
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
                let folded = if sink.guard.audit {
                    &mut checks.audit
                } else {
                    &mut checks.enforce
                };
                *folded = folded.meet(sink.bounds);
                checks.sinks.push(sink.clone());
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
        let mut overridden = HeaderMap::new();
        overridden.insert("x-http-method-override", "post".parse().unwrap());
        let (none, pay, read) = (
            HeaderMap::new(),
            vec!["pay_out".to_owned()],
            vec!["read".to_owned()],
        );
        let http = Traffic::http;
        for (traffic, want) in [
            (Traffic::Opaque, vec!["m", "t"]),
            (Traffic::Other, vec![]),
            (http(&Method::GET, &none, None), vec![]),
            (http(&Method::GET, &overridden, Some(vec![])), vec!["m"]),
            (http(&Method::POST, &none, Some(read)), vec!["m"]),
            (http(&Method::POST, &none, Some(pay)), vec!["m", "t"]),
            (http(&Method::POST, &none, None), vec!["m", "t"]),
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
