//! Runs the shared vectors in `test/vectors`.

use std::{collections::BTreeMap, fs};

use ed25519_dalek::SigningKey;
use lattice::{Guard, Label, NonceCache, Transform, Verifier, proto};
use serde::{Deserialize, de::DeserializeOwned};

fn read<T: DeserializeOwned>(name: &str) -> T {
    let path = format!("{}/../../test/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn unhex<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s).unwrap().try_into().unwrap()
}

#[derive(Deserialize)]
#[serde(remote = "Label")]
struct LabelDef {
    secrecy: u8,
    integrity: u8,
    flags: u16,
    lineage: u32,
    compartments: u64,
}

#[derive(Deserialize)]
struct L(#[serde(with = "LabelDef")] Label);

#[derive(Deserialize)]
#[serde(remote = "Guard")]
struct GuardDef {
    max_secrecy: u8,
    min_integrity: u8,
    allowed_compartments: u64,
    #[serde(default)]
    closed: bool,
}

#[derive(Deserialize)]
struct G(#[serde(with = "GuardDef")] Guard);

#[derive(Deserialize)]
#[serde(remote = "Transform")]
struct TransformDef {
    min_secrecy: u8,
    max_integrity: u8,
    removable: u64,
}

#[derive(Deserialize)]
struct T(#[serde(with = "TransformDef")] Transform);

#[derive(Deserialize)]
struct Binary<V> {
    a: V,
    b: V,
    want: V,
}

#[test]
fn labels() {
    #[derive(Deserialize)]
    struct Satisfies {
        label: L,
        guard: G,
        want: bool,
    }
    #[derive(Deserialize)]
    struct Bytes {
        label: L,
        want: String,
    }
    #[derive(Deserialize)]
    struct Declassify {
        label: L,
        permitted: T,
        requested: T,
        want: L,
    }
    #[derive(Deserialize)]
    struct Vectors {
        join: Vec<Binary<L>>,
        satisfies: Vec<Satisfies>,
        meet: Vec<Binary<G>>,
        bytes: Vec<Bytes>,
        declassify: Vec<Declassify>,
    }
    let v: Vectors = read("label.json");
    for c in v.join {
        assert_eq!(c.a.0.join(c.b.0), c.want.0);
    }
    for c in v.satisfies {
        assert_eq!(c.label.0.satisfies(c.guard.0), c.want, "{:?}", c.label.0);
    }
    for c in v.meet {
        assert_eq!(c.a.0.meet(c.b.0), c.want.0);
    }
    for c in v.bytes {
        assert_eq!(hex::encode(c.label.0.to_bytes()), c.want);
    }
    for c in v.declassify {
        let transform = c.permitted.0.meet(c.requested.0);
        assert_eq!(lattice::declassify(c.label.0, transform), c.want.0);
    }
}

#[test]
fn signatures() {
    #[derive(Deserialize)]
    struct Case {
        name: String,
        public_key: String,
        message: String,
        signature: String,
        valid: bool,
    }
    for c in read::<Vec<Case>>("ed25519.json") {
        let got = lattice::VerifyingKey::from_bytes(&unhex(&c.public_key)).is_some_and(|key| {
            let signature = hex::decode(&c.signature).unwrap();
            let message = hex::decode(&c.message).unwrap();
            key.verify(&message, &signature)
        });
        assert_eq!(got, c.valid, "{}", c.name);
    }
}

#[derive(Deserialize)]
struct Key {
    node: String,
    usage: String,
    epoch: u32,
    seed: String,
    public_key: String,
    not_before_ms: i64,
    not_after_ms: i64,
}

#[derive(Deserialize)]
struct Dictionary {
    epoch: u32,
    bits: BTreeMap<String, u32>,
    previous_epoch: u32,
    previous_bits: BTreeMap<String, u32>,
}

#[derive(Deserialize)]
struct Step {
    header: String,
    binding: String,
    now_ms: i64,
    label: Option<L>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    max_nonces: usize,
    steps: Vec<Step>,
}

#[derive(Deserialize)]
struct Envelopes {
    keys: Vec<Key>,
    dictionary: Dictionary,
    bindings: BTreeMap<String, BTreeMap<String, String>>,
    verify: Vec<Case>,
}

#[test]
fn bindings() {
    let v: Envelopes = read("envelope.json");
    let (http, response) = (&v.bindings["http"], &v.bindings["response"]);
    assert_eq!(
        hex::encode(lattice::http_binding(
            &http["method"],
            &http["authority"],
            &http["path"]
        )),
        http["want"]
    );
    assert_eq!(
        hex::encode(lattice::response_binding(&unhex(&response["nonce"]))),
        response["want"]
    );
    let messages = v.bindings.iter().filter(|(n, _)| n.starts_with("message"));
    for (name, message) in messages {
        let payload_digest = unhex(&message["payload_digest"]);
        let got =
            lattice::message_binding(&message["topic"], &message["event_id"], &payload_digest);
        assert_eq!(hex::encode(got), message["want"], "{name}");
    }
}

#[test]
fn signing_is_the_same_as_in_go() {
    let v: Envelopes = read("envelope.json");
    let header = &v.verify[0].steps[0].header;
    let mut envelope = lattice::decode_header(header.as_bytes()).unwrap();
    envelope.signature.clear();
    envelope.version = 0;
    lattice::sign(
        &SigningKey::from_bytes(&unhex(&v.keys[0].seed)),
        &mut envelope,
    )
    .unwrap();
    assert_eq!(&lattice::encode_header(&envelope), header);
}

#[test]
fn envelopes() {
    let v: Envelopes = read("envelope.json");
    let mut verifier = Verifier::default();
    for k in &v.keys {
        verifier
            .set_key(&proto::PublicKey {
                node: k.node.clone(),
                usage: proto::Usage::from_str_name(&format!("USAGE_{}", k.usage)).unwrap() as i32,
                epoch: k.epoch,
                key: hex::decode(&k.public_key).unwrap(),
                not_before_unix_ms: k.not_before_ms,
                not_after_unix_ms: k.not_after_ms,
                proof: vec![],
            })
            .unwrap();
    }
    verifier
        .set_dictionary(&proto::Dictionary {
            epoch: v.dictionary.epoch,
            bits: v.dictionary.bits,
            previous_epoch: v.dictionary.previous_epoch,
            previous_bits: v.dictionary.previous_bits,
        })
        .unwrap();
    for case in v.verify {
        let mut nonces = NonceCache::new(case.max_nonces);
        for (i, step) in case.steps.into_iter().enumerate() {
            let got = lattice::decode_header(step.header.as_bytes()).and_then(|e| {
                verifier.verify(&e, &unhex(&step.binding), step.now_ms, |id| {
                    nonces.insert(id, step.now_ms)
                })
            });
            let want = match step.error {
                Some(reason) => Err(reason),
                None => Ok(step.label.unwrap().0),
            };
            assert_eq!(
                got.map_err(|e| e.as_str().to_owned()),
                want,
                "{} step {i}",
                case.name
            );
        }
    }
}

#[test]
fn sinks() {
    #[derive(Deserialize)]
    struct Tools {
        name: String,
        #[serde(default)]
        headers: Vec<(String, String)>,
        body: String,
        want: Option<Vec<String>>,
    }
    #[derive(Deserialize)]
    struct Methods {
        name: String,
        method: String,
        headers: BTreeMap<String, String>,
        want: Vec<String>,
    }
    #[derive(Deserialize)]
    struct Applies {
        name: String,
        http_methods: Vec<String>,
        mcp_tools: Vec<String>,
        methods: Vec<String>,
        tools: Option<Vec<String>>,
        want: bool,
    }
    #[derive(Deserialize)]
    struct Field {
        name: String,
        #[serde(default)]
        values: Vec<String>,
    }
    #[derive(Deserialize)]
    struct Fields {
        name: String,
        fields: Vec<Field>,
        #[serde(default = "json")]
        headers: Vec<(String, String)>,
        #[serde(default)]
        body: String,
        #[serde(default)]
        body_hex: String,
        want: bool,
    }
    fn json() -> Vec<(String, String)> {
        vec![("content-type".into(), "application/json".into())]
    }
    #[derive(Deserialize)]
    struct Uri {
        namespace: String,
        name: String,
        endpoint: String,
        want: String,
    }
    #[derive(Deserialize)]
    struct Name {
        name: String,
        want: bool,
    }
    #[derive(Deserialize)]
    struct Vectors {
        mcp_tools: Vec<Tools>,
        request_methods: Vec<Methods>,
        is_reserved: Vec<Name>,
        is_identity: Vec<Name>,
        guard_applies: Vec<Applies>,
        json_fields: Vec<Fields>,
        declassifier_uri: Vec<Uri>,
    }
    let v: Vectors = read("sink.json");
    for c in v.mcp_tools {
        let headers = c.headers.iter().map(|(n, v)| (n.as_str(), v.as_bytes()));
        assert_eq!(
            lattice::mcp_tools(headers, c.body.as_bytes()),
            c.want,
            "mcp_tools {}",
            c.name
        );
    }
    for c in v.request_methods {
        let headers = c.headers.iter().map(|(n, v)| (n.as_str(), v.as_bytes()));
        let mut got = lattice::request_methods(c.method.as_bytes(), headers);
        got.sort();
        assert_eq!(got, c.want, "request_methods {}", c.name);
    }
    for c in v.is_reserved {
        assert_eq!(lattice::is_reserved(&c.name), c.want, "{}", c.name);
    }
    for c in v.is_identity {
        assert_eq!(lattice::is_identity(&c.name), c.want, "{}", c.name);
    }
    for c in v.guard_applies {
        let guard = proto::SinkGuard {
            http_methods: c.http_methods,
            mcp_tools: c.mcp_tools,
            ..Default::default()
        };
        assert_eq!(
            lattice::guard_applies(&guard, &c.methods, c.tools.as_deref()),
            c.want,
            "guard_applies {}",
            c.name
        );
    }
    for c in v.json_fields {
        let headers = c.headers.iter().map(|(n, v)| (n.as_str(), v.as_bytes()));
        let field = |f: Field| proto::JsonField {
            name: f.name,
            values: f.values,
        };
        let fields: Vec<_> = c.fields.into_iter().map(field).collect();
        let fields = lattice::JsonFields::new(&fields);
        let body = [c.body.into_bytes(), hex::decode(c.body_hex).unwrap()].concat();
        let got = fields.matches(headers.clone(), Some(&body));
        assert_eq!(got, c.want, "json_fields {}", c.name);
        assert!(fields.matches(headers.clone(), None));
        if lattice::is_json(headers) && !body.is_empty() {
            let mut scan = lattice::Scan::default();
            body.iter().for_each(|b| scan.push(&fields, &[*b]));
            scan.finish();
            assert_eq!(scan.is_match(), c.want, "parts of json_fields {}", c.name);
        }
    }
    for c in v.declassifier_uri {
        let binding = proto::DeclassifierBinding {
            namespace: c.namespace,
            name: c.name,
            endpoint: c.endpoint,
            ..Default::default()
        };
        assert_eq!(lattice::declassifier_uri(&binding), c.want);
    }
}
