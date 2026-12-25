use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use ed25519_dalek::{Signature, Signer};
use prost::Message;
use sha2::{Digest, Sha256};

use crate::{
    VerifyError,
    proto::{FlowEnvelope, Usage},
};

/// The HTTP header that carries an envelope.
pub const FLOW_HEADER: &str = "x-rhodamine-flow-bin";

const VERSION: u32 = 1;
const SIGNATURE_DOMAIN: &[u8] = b"rhodamine/flow/v1\0";
const MAX_HEADER_BYTES: usize = 8 << 10;
/// The size of an IPv6 address and a port.
const DESTINATION_BYTES: usize = 18;

fn digest(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

/// Binds an envelope to one HTTP request.
#[must_use]
pub fn http_binding(method: &str, authority: &str, path: &str) -> [u8; 32] {
    digest(&[
        b"http\n",
        method.as_bytes(),
        b"\n",
        authority.as_bytes(),
        b"\n",
        path.as_bytes(),
    ])
}

/// Binds an envelope to the response of the request with this nonce.
#[must_use]
pub fn response_binding(nonce: &[u8; 16]) -> [u8; 32] {
    digest(&[b"response\n", nonce])
}

/// Binds an envelope to one stored message. The lengths make the input unique,
/// because each field can contain all characters.
#[must_use]
pub fn message_binding(topic: &str, event_id: &str, payload_digest: &[u8; 32]) -> [u8; 32] {
    digest(&[
        b"message\n",
        &(topic.len() as u32).to_be_bytes(),
        topic.as_bytes(),
        &(event_id.len() as u32).to_be_bytes(),
        event_id.as_bytes(),
        payload_digest,
    ])
}

/// Sets the version and the signature of the envelope.
pub fn sign(key: &impl Signer<Signature>, envelope: &mut FlowEnvelope) -> Result<(), VerifyError> {
    seal(envelope, |message| {
        let signature = key.try_sign(message).map_err(|_| VerifyError::Signature)?;
        Ok(signature.to_bytes().to_vec())
    })
}

/// Sets the version of the envelope, and the result of `authenticate` for its signed bytes in the
/// place of the signature.
pub fn seal(
    envelope: &mut FlowEnvelope,
    authenticate: impl FnOnce(&[u8]) -> Result<Vec<u8>, VerifyError>,
) -> Result<(), VerifyError> {
    envelope.version = VERSION;
    envelope.signature = authenticate(&signed_bytes(envelope)?)?;
    Ok(())
}

pub(crate) fn signed_bytes(e: &FlowEnvelope) -> Result<Vec<u8>, VerifyError> {
    let usage = Usage::try_from(e.usage).map_err(|_| VerifyError::Malformed)?;
    let workload_len = u16::try_from(e.source_workload_id.len());
    let node_len = u16::try_from(e.attesting_node_id.len());
    let (Ok(workload_len), Ok(node_len)) = (workload_len, node_len) else {
        return Err(VerifyError::Malformed);
    };
    // Only these characters are safe in headers and logs.
    let graphic = |id: &str| id.bytes().all(|b| b.is_ascii_graphic());
    if e.version != VERSION
        || !graphic(&e.source_workload_id)
        || !graphic(&e.attesting_node_id)
        || e.label.len() != 16
        || e.nonce.len() != 16
        || e.binding_sha256.len() != 32
        || !matches!(
            (usage, e.destination.len()),
            (_, 0) | (Usage::Live, DESTINATION_BYTES)
        )
    {
        return Err(VerifyError::Malformed);
    }
    Ok([
        SIGNATURE_DOMAIN,
        &[usage as u8],
        &e.key_epoch.to_be_bytes(),
        &e.label,
        &e.issued_at_unix_ms.to_be_bytes(),
        &e.nonce,
        &e.binding_sha256,
        &workload_len.to_be_bytes(),
        e.source_workload_id.as_bytes(),
        &node_len.to_be_bytes(),
        e.attesting_node_id.as_bytes(),
        &(e.destination.len() as u16).to_be_bytes(),
        &e.destination,
    ]
    .concat())
}

/// Returns the value of [`FLOW_HEADER`] for the envelope.
#[must_use]
pub fn encode_header(envelope: &FlowEnvelope) -> String {
    STANDARD_NO_PAD.encode(envelope.encode_to_vec())
}

/// Reads a value of [`FLOW_HEADER`], with or without base64 padding.
pub fn decode_header(value: &[u8]) -> Result<FlowEnvelope, VerifyError> {
    if value.len() > MAX_HEADER_BYTES {
        return Err(VerifyError::Malformed);
    }
    let end = value.iter().rposition(|&b| b != b'=').map_or(0, |i| i + 1);
    let bytes = STANDARD_NO_PAD
        .decode(&value[..end])
        .map_err(|_| VerifyError::Malformed)?;
    FlowEnvelope::decode(&*bytes).map_err(|_| VerifyError::Malformed)
}
