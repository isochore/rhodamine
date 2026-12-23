//! Decisions of the filter without Envoy. `test/envoy` runs the filter in Envoy.

use ed25519_dalek::SigningKey;
use envoy_filter::{
    gateway::{Config, Gateway, Request, SubjectError},
    nonces,
};
use lattice::{Label, VerifyError, proto};
use prost::Message;
use proto::{resource::Kind, sink_guard::Action};

const NOW: i64 = 1_800_000_000_000;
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
            allowed_compartments: 0,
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

fn gateway() -> Gateway {
    let resource = |kind| proto::Resource {
        name: "r".into(),
        kind: Some(kind),
    };
    let mut bad = guard("bad");
    bad.bounds.as_mut().unwrap().max_secrecy = 256;
    let mut open = guard("two-versions");
    open.bounds = None;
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
        redirect("async", "prod/async"),
        redirect("deleted", "prod/deleted"),
        open,
        guard("two-versions"),
        bad,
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

fn envelope() -> String {
    let mut envelope = proto::FlowEnvelope {
        key_epoch: 1,
        label: TAINTED.to_bytes().into(),
        issued_at_unix_ms: NOW,
        nonce: vec![1; 16],
        binding_sha256: lattice::http_binding("GET", "ledger", "/a").into(),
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
    gateway().subject(&config(mode, &[]), request, NOW, |_| Ok(()))
}

#[test]
fn the_mode_selects_the_label() {
    let external = Label {
        integrity: 100,
        ..Label::BOTTOM
    };
    let good = envelope();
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
    let tool = ["payout".to_owned()];
    for (sinks, label, method, tools, want) in [
        (&["all"][..], Label::BOTTOM, "GET", Some(&[][..]), 200),
        (&["all"], TAINTED, "GET", Some(&[]), 403),
        (&["changes"], TAINTED, "GET", Some(&[]), 200),
        (&["changes"], TAINTED, "POST", Some(&[]), 403),
        (&["audit"], TAINTED, "GET", Some(&[]), 200),
        (&["audit", "all"], TAINTED, "GET", Some(&[]), 403),
        (&["none"], Label::BOTTOM, "GET", Some(&[]), 403),
        (&["bad"], Label::BOTTOM, "GET", Some(&[]), 403),
        (&["two-versions"], TAINTED, "GET", Some(&[]), 403),
        (&["async"], TAINTED, "GET", Some(&[]), 428),
        (&["async", "all"], TAINTED, "GET", Some(&[]), 403),
        (&["all", "async"], TAINTED, "GET", Some(&[]), 403),
        (&["deleted"], TAINTED, "GET", Some(&[]), 403),
        (&["payout"], TAINTED, "POST", Some(&[]), 200),
        (&["payout"], TAINTED, "POST", Some(&tool), 403),
        (&["payout"], TAINTED, "POST", None, 403),
        (&["payout"], Label::BOTTOM, "POST", None, 200),
    ] {
        let outcome = gateway.check(&config("internal", sinks), label, method.as_bytes(), tools);
        assert_eq!(
            outcome.denial.as_ref().map_or(200, |d| d.status),
            want,
            "{sinks:?} {method} {tools:?}: {outcome:?}"
        );
        assert_eq!(
            outcome.denial.is_some_and(|d| d.declassifier.is_some()),
            want == 428
        );
        assert_eq!(!outcome.audit.is_empty(), sinks.contains(&"audit"));
    }
    assert!(gateway.needs_body(&config("internal", &["all", "payout"])));
    assert!(!gateway.needs_body(&config("internal", &["all"])));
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
fn a_full_shard_rejects_new_ids() {
    let mut value = Vec::new();
    let id = |i: u32| u128::from(i).to_be_bytes();
    for i in 0..4096 {
        value = nonces::insert(&value, &id(i), NOW).unwrap();
    }
    assert_eq!(
        nonces::insert(&value, &id(4096), NOW),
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
