//! Signed receipts of declassification: an in-toto Statement v1 in a DSSE envelope.

use anyhow::Result;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, Signer};
use lattice::Label;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
const PREDICATE_TYPE: &str = "https://rhodamine.isochore.github.io/attestation/declassification/v1";

/// One operation of a declassifier.
pub struct Declassification<'a> {
    /// The time of the operation.
    pub time: OffsetDateTime,
    /// The workload that sent the input.
    pub source_workload_id: &'a str,
    /// The `DeclassifierBinding`, as `<namespace>/<name>`.
    pub binding: &'a str,
    /// The digests of the images that the declassifier runs.
    pub image_digests: &'a [String],
    /// The SHA-256 digest of the request body.
    pub input_sha256: [u8; 32],
    /// The SHA-256 digest of the transformed body.
    pub output_sha256: [u8; 32],
    /// The label of the request.
    pub input_label: Label,
    /// The label after the clamp.
    pub output_label: Label,
}

/// Makes a DSSE envelope in JSON. The key is the storage key of the node for the epoch.
pub fn sign(
    key: &impl Signer<Signature>,
    node: &str,
    epoch: u32,
    operation: &Declassification,
) -> Result<Vec<u8>> {
    let statement = json!({
        "_type": STATEMENT_TYPE,
        "subject": [{
            "name": "output",
            "digest": { "sha256": hex(&operation.output_sha256) },
        }],
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "time": operation.time.format(&Rfc3339)?,
            "node": node,
            // The signature does not cover the key ID.
            "keyEpoch": epoch,
            "sourceWorkloadId": operation.source_workload_id,
            "binding": operation.binding,
            "imageDigests": operation.image_digests,
            "input": { "digest": { "sha256": hex(&operation.input_sha256) } },
            "inputLabel": label(&operation.input_label),
            "outputLabel": label(&operation.output_label),
        },
    })
    .to_string();
    let signature = key.try_sign(&pre_authentication(PAYLOAD_TYPE, statement.as_bytes()))?;
    let envelope = json!({
        "payloadType": PAYLOAD_TYPE,
        "payload": STANDARD.encode(statement),
        "signatures": [{
            "keyid": format!("{node}/stored/{epoch}"),
            "sig": STANDARD.encode(signature.to_bytes()),
        }],
    });
    Ok(envelope.to_string().into_bytes())
}

/// Gives the JSON form of the protobuf message `Label`, where a 64-bit integer is a string.
fn label(label: &Label) -> Value {
    json!({
        "secrecy": label.secrecy,
        "integrity": label.integrity,
        "flags": label.flags,
        "lineage": label.lineage,
        "compartments": label.compartments.to_string(),
    })
}

/// The DSSE pre-authentication encoding.
fn pre_authentication(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let head = format!(
        "DSSEv1 {} {payload_type} {} ",
        payload_type.len(),
        payload.len()
    );
    [head.as_bytes(), payload].concat()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{SigningKey, Verifier};
    use sha2::{Digest, Sha256};

    use super::*;

    const VECTOR: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test/vectors/receipt.json"
    );
    const INPUT: &[u8] = br#"{"claim":4821,"note":"call +81 3 0000 0000"}"#;
    const OUTPUT: &[u8] = br#"{"claim":4821}"#;
    const NODE: &str = "node-a";
    const EPOCH: u32 = 7;

    fn receipt(key: &SigningKey, time: OffsetDateTime) -> String {
        let operation = Declassification {
            time,
            source_workload_id: "spiffe://cluster.local/ns/claims-prod/sa/claims-triage-agent",
            binding: "claims-prod/settlement-webhook-validator",
            image_digests: &[format!("sha256:{}", "8e".repeat(32))],
            input_sha256: Sha256::digest(INPUT).into(),
            output_sha256: Sha256::digest(OUTPUT).into(),
            input_label: Label {
                secrecy: 192,
                integrity: 0,
                flags: 0,
                lineage: 0x8000_0001,
                compartments: 1 << 63 | 1,
            },
            output_label: Label {
                secrecy: 64,
                integrity: 128,
                flags: 2,
                lineage: 0x8000_0001,
                compartments: 1 << 63,
            },
        };
        String::from_utf8(sign(key, NODE, EPOCH, &operation).unwrap()).unwrap()
    }

    #[test]
    fn dsse_encoding() {
        // The example of the DSSE specification.
        let encoded = pre_authentication("http://example.com/HelloWorld", b"hello world");
        let expected = b"DSSEv1 29 http://example.com/HelloWorld 11 hello world";
        assert_eq!(encoded, expected);
    }

    /// Set `UPDATE_VECTORS=1` to write the file.
    #[test]
    fn matches_the_vector() {
        let key = SigningKey::from_bytes(&[0x42; 32]); // a key for tests only
        let time = OffsetDateTime::from_unix_timestamp(1_767_323_045).unwrap();
        let receipt = receipt(&key, time);

        let envelope: Value = serde_json::from_str(&receipt).unwrap();
        let decode = |value: &Value| STANDARD.decode(value.as_str().unwrap()).unwrap();
        let payload = decode(&envelope["payload"]);
        let signature = decode(&envelope["signatures"][0]["sig"]);
        let signature = ed25519_dalek::Signature::from_slice(&signature).unwrap();
        let signed = pre_authentication(PAYLOAD_TYPE, &payload);
        key.verifying_key().verify(&signed, &signature).unwrap();
        assert_eq!(envelope["signatures"][0]["keyid"], "node-a/stored/7");

        let vector = json!({
            "node": NODE,
            "epoch": EPOCH,
            "publicKey": STANDARD.encode(key.verifying_key().as_bytes()),
            "time": time.format(&Rfc3339).unwrap(),
            "input": STANDARD.encode(INPUT),
            "output": STANDARD.encode(OUTPUT),
            "receipt": receipt,
        });
        let vector = format!("{vector:#}\n");
        if std::env::var_os("UPDATE_VECTORS").is_some() {
            std::fs::write(VECTOR, &vector).unwrap();
        }
        assert_eq!(std::fs::read_to_string(VECTOR).unwrap(), vector);
    }
}
