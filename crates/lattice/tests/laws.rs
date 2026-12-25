//! Property tests of the label algebra and of hostile input.

use curve25519_dalek::{EdwardsPoint, Scalar, constants::EIGHT_TORSION};
use lattice::{
    Guard, JsonFields, Label, NonceCache, Scan, Transform, Verifier, VerifyError, declassify, proto,
};
use proptest::prelude::*;
use sha2::{Digest, Sha512};

prop_compose! {
    fn label()(secrecy: u8, integrity: u8, flags: u16, lineage: u32, compartments: u64) -> Label {
        Label { secrecy, integrity, flags, lineage, compartments }
    }
}

prop_compose! {
    fn guard()(
        max_secrecy: u8,
        min_integrity: u8,
        allowed_compartments: u64,
        closed: bool,
    ) -> Guard {
        Guard { max_secrecy, min_integrity, allowed_compartments, closed }
    }
}

prop_compose! {
    fn transform()(min_secrecy: u8, max_integrity: u8, removable: u64) -> Transform {
        Transform { min_secrecy, max_integrity, removable }
    }
}

prop_compose! {
    /// A point with a known scalar, plus a point of small order.
    fn point()(
        scalar in prop_oneof![1 => Just([0; 32]), 7 => any::<[u8; 32]>()],
        small in prop::sample::select(&EIGHT_TORSION[..]),
    ) -> (Scalar, [u8; 32]) {
        let scalar = Scalar::from_bytes_mod_order(scalar);
        (scalar, (EdwardsPoint::mul_base(&scalar) + small).compress().to_bytes())
    }
}

fn below(a: Label, b: Label) -> bool {
    a.satisfies(Guard {
        max_secrecy: b.secrecy,
        min_integrity: b.integrity,
        allowed_compartments: b.compartments,
        closed: false,
    })
}

/// A join clears most flags, so the laws hold for a label that was joined.
fn joined(l: Label) -> Label {
    Label {
        flags: l.flags & Label::CLAMPED,
        ..l
    }
}

fn translator() -> Verifier {
    let mut verifier = Verifier::default();
    verifier
        .set_dictionary(&proto::Dictionary {
            epoch: 2,
            bits: [("a".into(), 5)].into(),
            previous_epoch: 1,
            previous_bits: [("a".into(), 3)].into(),
        })
        .unwrap();
    verifier
}

#[test]
fn nonce_cache_rotates_after_the_clock_moves_back() {
    let start = 1_800_000_000_000;
    let mut cache = NonceCache::new(100);
    cache.insert([0xff; 16], start).unwrap();
    let now = start - 3_600_000;
    assert_eq!(cache.insert([0xff; 16], now), Err(VerifyError::Replay));
    for i in 0..1000u128 {
        assert_eq!(cache.insert(i.to_be_bytes(), now + i as i64 * 1000), Ok(()));
    }
}

proptest! {
    #[test]
    fn a_label_passes_only_with_a_known_epoch(l in label(), epoch in 0..4u32) {
        let l = l.with_epoch(epoch);
        let got = translator().translate(l);
        match epoch {
            2 => prop_assert_eq!(got, Ok(l)),
            1 => {
                let moved = l.compartments & !(1 << 3) | (l.compartments >> 3 & 1) << 5;
                prop_assert_eq!(got, Ok(Label { compartments: moved, ..l }.with_epoch(2)));
            }
            _ => prop_assert_eq!(got, Err(VerifyError::DictionaryEpoch)),
        }
    }

    #[test]
    fn join_is_a_least_upper_bound(a in label(), b in label(), c in label()) {
        prop_assert_eq!(a.join(b), b.join(a));
        prop_assert_eq!(a.join(b).join(c), a.join(b.join(c)));
        prop_assert_eq!(a.join(a), joined(a));
        prop_assert_eq!(a.join(Label::BOTTOM), joined(a));
        prop_assert!(below(a, a.join(b)) && below(b, a.join(b)));
        prop_assert_eq!(below(a.join(b), c), below(a, c) && below(b, c));
    }

    #[test]
    fn guards_are_monotonic(a in label(), b in label(), g in guard(), h in guard()) {
        prop_assert_eq!(a.join(b).satisfies(g), a.satisfies(g) && b.satisfies(g));
        prop_assert_eq!(a.satisfies(g.meet(h)), a.satisfies(g) && a.satisfies(h));
        prop_assert!(a.satisfies(Guard::UNGUARDED));
    }

    #[test]
    fn declassification_stays_in_its_limits(a in label(), permitted in transform(), requested in transform()) {
        let got = declassify(a, permitted.meet(requested));
        prop_assert!(below(got, a));
        prop_assert!(got.secrecy >= a.secrecy.min(permitted.min_secrecy));
        prop_assert!(got.integrity <= a.integrity.max(permitted.max_integrity));
        prop_assert_eq!(a.compartments & !got.compartments & !permitted.removable, 0);
        prop_assert_eq!(declassify(a, permitted.meet(Transform::ANY)), declassify(a, permitted));
    }

    #[test]
    fn encodings_keep_the_value(mut a in label(), g in guard()) {
        a.flags &= !1;
        prop_assert_eq!(Label::from_bytes(a.to_bytes()), a);
        prop_assert_eq!(Label::try_from(Some(&proto::Label::from(a))), Ok(a));
        prop_assert_eq!(Guard::try_from(Some(&proto::Guard::from(g))), Ok(g));
    }

    #[test]
    fn hostile_input_does_not_panic(header: Vec<u8>, body: Vec<u8>, binding: [u8; 32], now: i32) {
        let _ = lattice::mcp_tools([("content-type", &header[..])], &body);
        if let Ok(envelope) = lattice::decode_header(&header) {
            let got = Verifier::default().verify(&envelope, &binding, now.into(), |_| Ok(()));
            prop_assert!(got.is_err());
        }
    }

    #[test]
    fn json_is_as_strict_as_in_serde(
        mut body in prop::sample::select(vec![
            r#"{"a":[null,true,{"b\u00e9\ud83d\ude00":-1.5e+3}],"":"x\n"} "#,
            r#"[{"é":[false,0,[],"😀€"]},{}]"#,
        ]).prop_map(|text| text.as_bytes().to_vec()),
        changes in prop::collection::vec(
            (any::<prop::sample::Index>(), prop::option::of(prop::sample::select(
                &b"\"\\{}[]:, \n\x000129-+.eEtfnul/d8\xc3\xa9\xed\xa0\xf0\x9f"[..],
            ))),
            0..4,
        ),
        split: prop::sample::Index,
    ) {
        for (at, byte) in changes {
            let at = at.index(body.len());
            body.splice(at..=at, byte);
        }
        let (fields, mut scan) = (JsonFields::default(), Scan::default());
        let (first, second) = body.split_at(split.index(body.len()));
        scan.push(&fields, first);
        scan.push(&fields, second);
        scan.finish();
        let is_valid = serde_json::from_slice::<serde_json::Value>(&body).is_ok();
        prop_assert_eq!(scan.is_match(), !is_valid);
    }

    #[test]
    fn verification_is_as_strict_as_in_dalek(
        (secret, key) in point(),
        (nonce, commitment) in point(),
        message: Vec<u8>,
        change in prop::option::of((0..96usize, any::<u8>())),
    ) {
        let hash = Sha512::new().chain_update(commitment).chain_update(key).chain_update(&message);
        let scalar = nonce + Scalar::from_hash(hash) * secret;
        let mut bytes = [key, commitment, scalar.to_bytes()].concat();
        if let Some((at, value)) = change {
            bytes[at] = value;
        }
        let (key, signature) = bytes.split_first_chunk().unwrap();
        let want = ed25519_dalek::VerifyingKey::from_bytes(key).is_ok_and(|key| {
            let signature = signature.try_into().unwrap();
            key.verify_strict(&message, &signature).is_ok()
        });
        let got = lattice::VerifyingKey::from_bytes(key)
            .is_some_and(|key| key.verify(&message, signature));
        prop_assert_eq!(got, want);
    }

    #[test]
    fn a_nonce_is_rejected_for_a_full_window(steps in prop::collection::vec((0u8..20, 0i64..4000), 1..200)) {
        let (mut cache, mut now) = (NonceCache::new(usize::MAX), 1_800_000_000_000);
        let mut seen = std::collections::BTreeMap::new();
        for (id, advance) in steps {
            now += advance;
            let got = cache.insert([id; 16], now);
            if seen.get(&id).is_some_and(|first| now - first <= 2 * lattice::CLOCK_SKEW_MS) {
                prop_assert_eq!(got, Err(VerifyError::Replay));
            } else if got.is_ok() {
                seen.insert(id, now);
            }
        }
    }
}

#[test]
fn the_debug_text_of_a_credential_has_no_value() {
    let credential = proto::Credential {
        value: "Bearer s3cret".into(),
        ..Default::default()
    };
    let kind = Some(proto::resource::Kind::Credential(credential));
    let text = format!(
        "{:?}",
        proto::Resource {
            kind,
            ..Default::default()
        }
    );
    assert!(
        text.contains("Credential") && !text.contains("s3cret"),
        "{text}"
    );
}
