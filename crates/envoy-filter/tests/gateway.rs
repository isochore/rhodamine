//! Decisions of the filter without Envoy. `test/envoy` runs the filter in Envoy.

use std::{collections::BTreeSet, net::SocketAddr};

use ed25519_dalek::SigningKey;
use envoy_filter::{
    gateway::{Config, Gateway, Part, Request, SubjectError},
    nonces,
};
use lattice::{Label, VerifyError, proto};
use prost::Message;
use proto::{resource::Kind, sink_guard::Action};

const NOW: i64 = 1_800_000_000_000;
const GATEWAY: &str = "10.96.0.10:8080";
const TAINTED: Label = Label {
    secrecy: 192,
    integrity: 0,
    ..Label::BOTTOM
};

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn guard(name: &str) -> proto::SinkGuard {
    proto::SinkGuard {
        name: name.into(),
        bounds: Some(proto::Guard {
            max_secrecy: 64,
            min_integrity: 128,
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn redirect(name: &str, binding: &str) -> proto::SinkGuard {
    proto::SinkGuard {
        action: Action::RedirectToDeclassifier.into(),
        binding: binding.into(),
        ..guard(name)
    }
}

fn destination(to: &str) -> Vec<u8> {
    let to: SocketAddr = to.parse().unwrap();
    let address = match to {
        SocketAddr::V4(to) => to.ip().to_ipv6_mapped(),
        SocketAddr::V6(to) => *to.ip(),
    };
    [&address.octets()[..], &to.port().to_be_bytes()].concat()
}

/// A prefix for one port, or for all ports with 0. `length` is for the 128-bit form.
fn prefix(address: &str, length: u32, port: u32, rule: u32) -> proto::Prefix {
    proto::Prefix {
        address: destination(&format!("{address}:0"))[..16].into(),
        length,
        port,
        protocol: if port == 0 { 0 } else { 6 },
        rule,
    }
}

fn gateway() -> Gateway {
    let resource = |kind| proto::Resource {
        name: "r".into(),
        kind: Some(kind),
    };
    let mut bad = guard("bad");
    bad.bounds.as_mut().unwrap().max_secrecy = 256;
    let guards = vec![
        guard("all"),
        proto::SinkGuard {
            audit: true,
            ..guard("audit")
        },
        proto::SinkGuard {
            http_methods: vec!["POST".into()],
            ..guard("changes")
        },
        proto::SinkGuard {
            mcp_tools: vec!["payout".into()],
            ..guard("payout")
        },
        proto::SinkGuard {
            audit: true,
            mcp_tools: vec!["payout".into()],
            ..guard("audit-tool")
        },
        proto::SinkGuard {
            json_fields: vec![proto::JsonField {
                name: "mcp_servers".into(),
                values: vec![],
            }],
            ..guard("field")
        },
        redirect("async", "prod/async"),
        redirect("deleted", "prod/deleted"),
        bad,
        proto::SinkGuard {
            credential_names: vec!["ledger.prod".into()],
            ..redirect("credential", "prod/async")
        },
        proto::SinkGuard {
            audit: true,
            credential_names: vec!["ledger.prod".into()],
            ..guard("audit-credential")
        },
    ];
    let bundle = proto::ConfigDelta {
        synced: true,
        removed: vec![],
        upserts: vec![
            resource(Kind::PublicKey(proto::PublicKey {
                node: "node-a".into(),
                epoch: 1,
                key: key().verifying_key().to_bytes().into(),
                not_before_unix_ms: NOW - 60_000,
                not_after_unix_ms: NOW + 60_000,
                ..Default::default()
            })),
            resource(Kind::Binding(proto::DeclassifierBinding {
                namespace: "prod".into(),
                name: "async".into(),
                ..Default::default()
            })),
            resource(Kind::PolicySet(proto::PolicySet {
                rules: vec![proto::Rule {
                    sink_guards: guards,
                    ..Default::default()
                }],
                prefixes: vec![prefix("10.96.0.10", 128, 8080, 1)],
                ..Default::default()
            })),
            resource(Kind::PolicySet(proto::PolicySet {
                rules: [vec![], vec![guard("except")], vec![guard("port")]]
                    .map(|sink_guards| proto::Rule {
                        sink_guards,
                        ..Default::default()
                    })
                    .into(),
                // `except` has 10.0.0.0/8 without 10.96.0.0/12, and `port` has 0.0.0.0/0.
                prefixes: vec![
                    prefix("0.0.0.0", 96, 0, 1),
                    prefix("10.0.0.0", 104, 0, 2),
                    prefix("10.96.0.0", 108, 0, 1),
                    prefix("0.0.0.0", 96, 443, 3),
                ],
                ..Default::default()
            })),
            resource(Kind::PolicySet(proto::PolicySet {
                rules: vec![proto::Rule {
                    sink_guards: vec![guard("name")],
                    ..Default::default()
                }],
                ..Default::default()
            })),
        ],
    };
    let (gateway, problems) = Gateway::new(&bundle.encode_to_vec()).unwrap();
    assert_eq!(problems, ["bad: label field is out of range"]);
    gateway
}

fn config(mode: &str, sinks: &[&str]) -> Config {
    serde_json::from_value(serde_json::json!({
        "cluster": "enforcer", "mode": mode, "sinks": sinks, "external_label": {"integrity_tier": 100},
    }))
    .unwrap()
}

fn envelope(authority: &str, to: &str) -> String {
    let mut envelope = proto::FlowEnvelope {
        key_epoch: 1,
        label: TAINTED.to_bytes().into(),
        issued_at_unix_ms: NOW,
        nonce: vec![1; 16],
        binding_sha256: lattice::http_binding("GET", authority, "/a").into(),
        destination: destination(to),
        attesting_node_id: "node-a".into(),
        ..Default::default()
    };
    lattice::sign(&key(), &mut envelope).unwrap();
    lattice::encode_header(&envelope)
}

fn subject(mode: &str, path: &str, envelope: Option<&str>) -> Result<Label, SubjectError> {
    let request = Request {
        method: b"GET",
        authority: b"ledger",
        path: path.as_bytes(),
        envelope: envelope.map(str::as_bytes),
    };
    gateway().subject(&config(mode, &["audit"]), request, NOW, |_| Ok(()))
}

#[test]
fn the_mode_selects_the_label() {
    let external = Label {
        integrity: 100,
        ..Label::BOTTOM
    };
    let good = envelope("ledger", GATEWAY);
    let binding = Err(SubjectError::Rejected(VerifyError::Binding));
    for (mode, path, envelope, want) in [
        ("internal", "/a", None, Err(SubjectError::Missing)),
        ("internal", "/a", Some(&*good), Ok(TAINTED)),
        ("internal", "/b", Some(&*good), binding),
        ("optional", "/a", None, Ok(external)),
        ("optional", "/a", Some(&*good), Ok(TAINTED)),
        ("optional", "/b", Some(&*good), binding),
        ("ingress", "/a", None, Ok(external)),
        ("ingress", "/a", Some(&*good), Ok(external)),
        ("ingress", "/a", Some("bad"), Ok(external)),
    ] {
        assert_eq!(subject(mode, path, envelope), want, "{mode} {path}");
    }
}

/// A server can use the envelope of each request that it receives. The proxy signs the
/// authority that the application selects, so only the destination shows the server.
#[test]
fn an_envelope_for_a_different_server_is_rejected() {
    for (authority, to, sinks, want) in [
        ("ledger", GATEWAY, &["all"][..], true),
        ("other", "10.96.0.11:8080", &["all"], false),
        ("ledger", "10.96.0.11:8080", &["all"], false),
        ("ledger", "10.96.0.10:8081", &["all"], false),
        ("ledger", GATEWAY, &[], false),
        ("ledger", GATEWAY, &["name"], false),
        ("ledger", GATEWAY, &["name", "all"], true),
        // `check` denies this request.
        ("ledger", GATEWAY, &["none"], true),
        ("ledger", "10.1.2.3:8080", &["except"], true),
        ("ledger", GATEWAY, &["except"], false),
        ("ledger", "10.96.0.10:443", &["port"], true),
        ("ledger", GATEWAY, &["port"], false),
        ("ledger", "[fd00::1]:443", &["port"], false),
    ] {
        let envelope = envelope(authority, to);
        let request = Request {
            method: b"GET",
            authority: authority.as_bytes(),
            path: b"/a",
            envelope: Some(envelope.as_bytes()),
        };
        for mode in ["internal", "optional"] {
            let got = gateway().subject(&config(mode, sinks), request, NOW, |_| Ok(()));
            let want = want.then_some(TAINTED).ok_or(SubjectError::Destination);
            assert_eq!(got, want, "{mode} {authority} {to} {sinks:?}");
        }
    }
}

#[test]
fn configuration_is_strict() {
    let parse = |json| serde_json::from_str::<Config>(json);
    assert!(parse(r#"{"cluster":"e"}"#).is_ok());
    for bad in [
        "{}",
        r#"{"cluster":"e","sink":["a"]}"#,
        r#"{"cluster":"e","mode":"Ingress"}"#,
        r#"{"cluster":"e","external_label":{"secrecy_tier":256}}"#,
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn guards_decide() {
    let gateway = gateway();
    let call = Part::Body(Some(
        br#"{"method":"tools/call","params":{"name":"payout"}}"#,
    ));
    let list = Part::Body(Some(br#"{"method":"tools/list"}"#));
    for (sinks, label, method, part, want) in [
        (&["all"][..], Label::BOTTOM, "GET", Part::Headers, 200),
        (&["all"], TAINTED, "GET", Part::Headers, 403),
        (&["changes"], TAINTED, "GET", Part::Headers, 200),
        (&["changes"], TAINTED, "POST", Part::Headers, 403),
        (&["audit"], TAINTED, "GET", Part::Headers, 200),
        (&["audit", "all"], TAINTED, "GET", Part::Headers, 403),
        (&["none"], Label::BOTTOM, "GET", Part::Headers, 403),
        (&["bad"], Label::BOTTOM, "GET", Part::Headers, 403),
        (
            &["async", "credential"],
            Label::BOTTOM,
            "GET",
            Part::Headers,
            403,
        ),
        (&["async"], TAINTED, "GET", Part::Headers, 428),
        (&["async", "all"], TAINTED, "GET", Part::Headers, 403),
        (&["all", "async"], TAINTED, "GET", Part::Headers, 403),
        (&["deleted"], TAINTED, "GET", Part::Headers, 403),
        (&["payout"], TAINTED, "POST", Part::Headers, 200),
        (&["payout", "changes"], TAINTED, "POST", Part::Headers, 403),
        (&["payout", "async"], TAINTED, "POST", Part::Headers, 428),
        (&["payout"], TAINTED, "POST", call, 403),
        (&["payout"], TAINTED, "POST", list, 200),
        (&["payout"], TAINTED, "POST", Part::Body(None), 403),
        (&["payout"], Label::BOTTOM, "POST", Part::Body(None), 200),
    ] {
        let headers = [(":method".to_owned(), method.into())];
        let outcome = gateway.check(&config("internal", sinks), label, &headers, part);
        assert_eq!(
            outcome.denial.as_ref().map_or(200, |d| d.status),
            want,
            "{sinks:?} {method} {part:?}: {outcome:?}"
        );
        assert_eq!(
            outcome.denial.is_some_and(|d| d.declassifier.is_some()),
            want == 428
        );
        assert_eq!(!outcome.audit.is_empty(), sinks.contains(&"audit"));
    }
    // The filter examines the two parts one after the other, and counts each violation once.
    let sinks = config("internal", &["audit", "audit-tool", "audit-credential"]);
    let audit = |part| {
        let headers = [(":method".to_owned(), "POST".into())];
        gateway.check(&sinks, TAINTED, &headers, part).audit
    };
    assert_eq!(audit(Part::Headers), ["audit", "audit-credential"]);
    assert_eq!(audit(call), ["audit-tool"]);
    assert!(gateway.needs_body(&config("internal", &["all", "payout"])));
    assert!(!gateway.needs_body(&config("internal", &["all"])));
}

#[test]
fn the_headers_of_a_body_select_the_guards() {
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"+AHQ-ools/call","params":{"name":"payout"}}"#;
    for (name, value, want) in [
        ("content-type", "application/json", None),
        ("content-type", "application/json; charset=utf-7", Some(403)),
        ("content-encoding", "gzip", Some(403)),
    ] {
        let headers =
            [(":method", "POST"), (name, value)].map(|(n, v)| (n.to_owned(), v.to_owned().into()));
        let config = config("internal", &["payout"]);
        let outcome = gateway().check(&config, TAINTED, &headers, Part::Body(Some(body)));
        assert_eq!(outcome.denial.map(|d| d.status), want, "{name}: {value}");
    }
}

#[test]
fn a_field_of_the_body_selects_the_guards() {
    let gateway = gateway();
    let config = config("internal", &["field"]);
    assert!(gateway.needs_body(&config));
    for (kind, part, want) in [
        ("application/json", Part::Headers, None),
        ("application/json", Part::Body(None), Some(403)),
        ("application/json", Part::Body(Some(br#"{"a":1}"#)), None),
        (
            "application/json",
            Part::Body(Some(br#"{"mcpServers":1}"#)),
            Some(403),
        ),
        ("text/plain", Part::Body(Some(br#"{"a":1}"#)), Some(403)),
    ] {
        let headers = [(":method", "POST"), ("content-type", kind)];
        let headers = headers.map(|(n, v)| (n.to_owned(), v.to_owned().into()));
        let outcome = gateway.check(&config, TAINTED, &headers, part);
        assert_eq!(outcome.denial.map(|d| d.status), want, "{kind}: {part:?}");
    }
}

#[test]
fn a_shard_rejects_a_replay_for_a_full_window() {
    let window = 2 * lattice::CLOCK_SKEW_MS;
    // The start of the window can be anywhere between two uses.
    for offset in (0..=window).step_by(500) {
        let first = NOW + offset;
        let value = nonces::insert(&[], &[1; 16], first).unwrap();
        let value = nonces::insert(&value, &[2; 16], first + window / 2).unwrap();
        for later in [0, 1, window / 2, window] {
            let again = nonces::insert(&value, &[1; 16], first + later);
            assert_eq!(again, Err(VerifyError::Replay), "{offset} {later}");
        }
        let later = nonces::insert(&value, &[3; 16], first + 3 * window).unwrap();
        assert_eq!(later.len(), 12 + 16, "old IDs stay");
    }
}

#[test]
fn a_shard_rejects_a_replay_after_a_small_step_of_the_clock() {
    let window = 2 * lattice::CLOCK_SKEW_MS + 1;
    let start = NOW - NOW % window;
    // The ID is from the end of one window, and the shard has the next window.
    let value = nonces::insert(&[], &[1; 16], start - 1).unwrap();
    let value = nonces::insert(&value, &[2; 16], start + 1).unwrap();
    let value = nonces::insert(&value, &[3; 16], start - 2000).unwrap();
    let again = nonces::insert(&value, &[1; 16], start + 4000);
    assert_eq!(again, Err(VerifyError::Replay));
}

#[test]
fn ids_use_all_shards() {
    let keys: BTreeSet<_> = (0..=u16::MAX)
        .map(|i| nonces::shard_key(&(u128::from(i) << 112).to_be_bytes()))
        .collect();
    assert_eq!(keys.len(), 1024);
}

#[test]
fn a_full_shard_rejects_new_ids() {
    let mut value = Vec::new();
    let id = |i: u32| u128::from(i).to_be_bytes();
    for i in 0..512 {
        value = nonces::insert(&value, &id(i), NOW).unwrap();
    }
    assert_eq!(
        nonces::insert(&value, &id(512), NOW),
        Err(VerifyError::ReplayCacheFull)
    );
    assert!(nonces::insert(&value, &id(4096), NOW + 30_000).is_ok());
}

#[test]
fn a_shard_rotates_after_the_clock_moves_back() {
    let mut value = nonces::insert(&[], &[0xff; 16], NOW).unwrap();
    let back = NOW - 3_600_000;
    assert_eq!(
        nonces::insert(&value, &[0xff; 16], back),
        Err(VerifyError::Replay)
    );
    for i in 0..10_000u128 {
        value = nonces::insert(&value, &i.to_be_bytes(), back + i as i64 * 100).unwrap();
    }
    assert!(value.len() < 300 * 16);
}
