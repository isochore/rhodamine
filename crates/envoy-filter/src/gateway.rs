//! Decision logic of the filter. It has no dependency on Envoy.

use std::{collections::BTreeMap, fmt, rc::Rc};

use lattice::{
    Guard, JsonFields, Label, ReplayId, Verifier, VerifyError,
    proto::{
        ConfigDelta, DeclassifierBinding, PolicySet, SinkGuard, resource::Kind,
        sink_guard::Action::RedirectToDeclassifier,
    },
};
use prost::{DecodeError, Message};
use serde::Deserialize;

/// Plugin configuration, in JSON.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Envoy cluster of the bundle endpoint of the enforcer.
    pub cluster: String,
    /// Source of the traffic.
    #[serde(default)]
    pub mode: Mode,
    /// Names of the sink guards, `<namespace>/<policy>/<guard>`. If a request has an
    /// envelope, the target of one guard must have the address of the gateway. Otherwise
    /// a server could use the envelopes that it receives at the gateway.
    #[serde(default)]
    pub sinks: Vec<String>,
    /// Label for the modes `optional` and `ingress`.
    #[serde(default)]
    pub external_label: Tiers,
}

/// Source of the traffic of a listener.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Traffic from governed pods. A request without an envelope is denied,
    /// because a pod can send its own TLS, to which no proxy adds an envelope.
    #[default]
    Internal,
    /// Traffic from governed and other pods. A request without an envelope gets
    /// the external label.
    Optional,
    /// Traffic from outside the cluster. Each request gets the external label,
    /// and the filter ignores envelopes.
    Ingress,
}

/// Tiers of the external label. The default is public and untrusted.
#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tiers {
    /// Secrecy tier.
    #[serde(default)]
    pub secrecy_tier: u8,
    /// Integrity tier.
    #[serde(default)]
    pub integrity_tier: u8,
}

/// The parts of a request that an envelope is bound to.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// `:method`
    pub method: &'a [u8],
    /// `:authority`
    pub authority: &'a [u8],
    /// `:path`
    pub path: &'a [u8],
    /// Value of `x-rhodamine-flow-bin`.
    pub envelope: Option<&'a [u8]>,
}

/// The reason why a request has no label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubjectError {
    /// The request has no envelope, and the mode is `internal`.
    Missing,
    /// The envelope is not valid.
    Rejected(VerifyError),
    /// No guard of the plugin has the destination of the envelope in its target.
    Destination,
}

impl SubjectError {
    /// Returns the name of the reason for metrics.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Rejected(e) => e.as_str(),
            Self::Destination => "destination",
        }
    }
}

impl fmt::Display for SubjectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("the request has no envelope"),
            Self::Rejected(e) => e.fmt(f),
            Self::Destination => f.write_str(
                "envelope rejected: destination. The envelope is for a different server, or \
                 the route names no guard with the Service of this gateway in its target",
            ),
        }
    }
}

impl From<VerifyError> for SubjectError {
    fn from(e: VerifyError) -> Self {
        Self::Rejected(e)
    }
}

/// A response that the filter sends in place of the request.
#[derive(Debug, PartialEq, Eq)]
pub struct Denial {
    /// HTTP status.
    pub status: u32,
    /// Text for the body and the log.
    pub reason: String,
    /// Value of `x-rhodamine-declassifier-uri`.
    pub declassifier: Option<String>,
}

impl Denial {
    fn forbidden(reason: String) -> Self {
        Self {
            status: 403,
            reason,
            declassifier: None,
        }
    }
}

/// The part of a request that [`Gateway::check`] examines.
#[derive(Clone, Copy, Debug)]
pub enum Part<'a> {
    /// The headers. All guards without `mcpTools` and `jsonFields` apply.
    Headers,
    /// The body, or `None` if the filter did not read it. All other guards apply.
    Body(Option<&'a [u8]>),
}

/// The result of the guards for one part of a request.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Absent if the request can continue.
    pub denial: Option<Denial>,
    /// Names of the violated guards in audit mode.
    pub audit: Vec<String>,
}

/// A guard and the policy set with its addresses.
pub(crate) struct NamedGuard {
    guard: SinkGuard,
    bounds: Guard,
    json_fields: JsonFields,
    set: Rc<PolicySet>,
}

impl NamedGuard {
    fn needs_body(&self) -> bool {
        !self.guard.mcp_tools.is_empty() || !self.json_fields.is_empty()
    }

    /// Reports whether the guard applies to a TCP connection to a destination in an
    /// envelope. The rule for the port and the rule for all ports apply together, the
    /// same as in the kernel.
    fn contains(&self, destination: &[u8]) -> bool {
        const TCP: u32 = 6;
        let Ok([address @ .., high, low]) = <&[u8; 18]>::try_from(destination) else {
            return false;
        };
        let address = u128::from_be_bytes(*address);
        let port = u16::from_be_bytes([*high, *low]).into();
        [(port, TCP), (0, 0)]
            .into_iter()
            .flat_map(|(port, protocol)| guards_of(&self.set, address, port, protocol))
            .any(|guard| guard.name == self.guard.name)
    }
}

/// Returns the guards of the longest prefix that contains the address. A policy set can
/// have 65,536 prefixes, and it is sorted.
fn guards_of(set: &PolicySet, address: u128, port: u32, protocol: u32) -> &[SinkGuard] {
    (0..=128)
        .rev()
        .find_map(|length| {
            let network = address & u128::MAX.checked_shl(128 - length).unwrap_or(0);
            let network = network.to_be_bytes();
            let key = (port, protocol, &network[..], length);
            set.prefixes
                .binary_search_by(|p| (p.port, p.protocol, &*p.address, p.length).cmp(&key))
                .ok()
        })
        .and_then(|i| {
            set.rules
                .get((set.prefixes[i].rule as usize).wrapping_sub(1))
        })
        .map_or(&[], |rule| &rule.sink_guards)
}

/// The configuration of one bundle.
#[derive(Default)]
pub struct Gateway {
    verifier: Verifier,
    pub(crate) guards: BTreeMap<String, NamedGuard>,
    bindings: BTreeMap<String, DeclassifierBinding>,
}

impl Gateway {
    /// Reads a bundle. The second result lists the resources that are not valid.
    /// They have no effect, so a request that needs one of them is denied.
    pub fn new(bundle: &[u8]) -> Result<(Self, Vec<String>), DecodeError> {
        let mut gateway = Self::default();
        let mut problems = Vec::new();
        for resource in ConfigDelta::decode(bundle)?.upserts {
            let result = match resource.kind {
                Some(Kind::Dictionary(d)) => gateway.verifier.set_dictionary(&d),
                Some(Kind::PublicKey(k)) => gateway.verifier.set_key(&k),
                Some(Kind::Binding(b)) => {
                    let name = format!("{}/{}", b.namespace, b.name);
                    gateway.bindings.insert(name, b);
                    Ok(())
                }
                Some(Kind::PolicySet(set)) => {
                    let set = Rc::new(set);
                    for guard in set.rules.iter().flat_map(|r| &r.sink_guards) {
                        gateway.add_guard(&set, guard, &mut problems);
                    }
                    Ok(())
                }
                _ => Ok(()),
            };
            if let Err(e) = result {
                problems.push(format!("{}: {e}", resource.name));
            }
        }
        Ok((gateway, problems))
    }

    fn add_guard(&mut self, set: &Rc<PolicySet>, guard: &SinkGuard, problems: &mut Vec<String>) {
        match Guard::try_from(guard.bounds.as_ref()) {
            Err(e) => problems.push(format!("{}: {e}", guard.name)),
            Ok(mut bounds) => {
                // Only the wire proxy of the source can set the credential.
                bounds.closed |= !guard.credential_names.is_empty();
                let named = NamedGuard {
                    guard: guard.clone(),
                    bounds,
                    json_fields: JsonFields::new(&guard.json_fields),
                    set: set.clone(),
                };
                self.guards.insert(guard.name.clone(), named);
            }
        }
    }

    /// Returns the label of a request. `record` gets the ID of a live
    /// envelope and must reject the second use.
    pub fn subject(
        &self,
        config: &Config,
        request: Request<'_>,
        now_ms: i64,
        record: impl FnOnce(ReplayId) -> Result<(), VerifyError>,
    ) -> Result<Label, SubjectError> {
        let value = match (config.mode, request.envelope) {
            (Mode::Internal, None) => return Err(SubjectError::Missing),
            (Mode::Internal | Mode::Optional, Some(value)) => value,
            (Mode::Optional, None) | (Mode::Ingress, _) => {
                return Ok(Label {
                    secrecy: config.external_label.secrecy_tier,
                    integrity: config.external_label.integrity_tier,
                    ..Label::BOTTOM
                });
            }
        };
        let envelope = lattice::decode_header(value)?;
        let text = |b| str::from_utf8(b).map_err(|_| VerifyError::Binding);
        let binding = lattice::http_binding(
            text(request.method)?,
            text(request.authority)?,
            text(request.path)?,
        );
        let label = self.verifier.verify(&envelope, &binding, now_ms, record)?;
        // `check` denies each request if a guard does not exist.
        let is_target = |name: &String| {
            let guard = self.guards.get(name);
            guard.is_none_or(|guard| guard.contains(&envelope.destination))
        };
        if !config.sinks.iter().any(is_target) {
            return Err(SubjectError::Destination);
        }
        Ok(label)
    }

    /// Reports whether the guards of the plugin need the body of a request.
    #[must_use]
    pub fn needs_body(&self, config: &Config) -> bool {
        config
            .sinks
            .iter()
            .filter_map(|name| self.guards.get(name))
            .any(NamedGuard::needs_body)
    }

    /// Applies the guards of the plugin that need this part of the request. `headers` has
    /// all headers of the request, also `:method`.
    #[must_use]
    pub fn check(
        &self,
        config: &Config,
        label: Label,
        headers: &[(String, Vec<u8>)],
        part: Part<'_>,
    ) -> Outcome {
        let headers = || headers.iter().map(|(n, v)| (n.as_str(), v.as_slice()));
        let method = headers().find(|(name, _)| *name == ":method");
        let methods = lattice::request_methods(method.map_or(&[], |(_, value)| value), headers());
        let (needs_body, body) = match part {
            Part::Headers => (false, None),
            Part::Body(body) => (true, body),
        };
        let tools = body.and_then(|body| lattice::mcp_tools(headers(), body));
        let mut outcome = Outcome::default();
        for name in &config.sinks {
            let Some(named) = self.guards.get(name) else {
                let reason = format!("sink guard {name:?} does not exist");
                outcome.denial = Some(Denial::forbidden(reason));
                return outcome;
            };
            let guard = &named.guard;
            let fields = &named.json_fields;
            if named.needs_body() != needs_body
                || label.satisfies(named.bounds)
                || !lattice::guard_applies(guard, &methods, tools.as_deref())
                || !fields.is_empty() && !fields.matches(headers(), body)
            {
                continue;
            }
            if guard.audit {
                outcome.audit.push(name.clone());
                continue;
            }
            // A guard that denies has priority over one that permits declassification.
            match self.bindings.get(&guard.binding) {
                _ if named.bounds.closed => {
                    let reason = format!(
                        "sink guard {name} has a credential, and a gateway cannot apply such a guard"
                    );
                    outcome.denial = Some(Denial::forbidden(reason));
                }
                Some(binding) if guard.action() == RedirectToDeclassifier => {
                    outcome.denial.get_or_insert_with(|| Denial {
                        status: 428,
                        reason: format!("sink guard {name} needs declassification"),
                        declassifier: Some(lattice::declassifier_uri(binding)),
                    });
                }
                _ => {
                    let reason = format!("the label violates sink guard {name}");
                    outcome.denial = Some(Denial::forbidden(reason));
                }
            }
        }
        outcome
    }
}
