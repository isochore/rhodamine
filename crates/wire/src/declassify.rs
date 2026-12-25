//! Declassification: the request to a declassifier, and the label of its output.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderValue};
use http::{Method, Request, Uri, request};
use lattice::proto::{
    DeclassifierBinding, Dictionary, Event, Receipt, Usage, event::Kind, node_report::Report,
};
use lattice::{
    FLOW_HEADER, Label, Transform, declassify, decode_header, http_binding, response_binding,
};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::maps::TCP;
use crate::node::{Description, Node};
use crate::outbound::Outbound;
use crate::pod::{Pod, Subject};
use crate::receipt::{self, Declassification};
use crate::relay::Remote;
use crate::sync::read;
use crate::web::{self, Dial, Security, Target, Upstream};

/// The header in which a declassifier asks for a smaller change, for example
/// `secrecy=64, integrity=128, compartments=CustomerPII Finance`.
pub const REQUEST_HEADER: &str = "x-rhodamine-declassify";
const TIMEOUT: Duration = Duration::from_secs(30);

/// The request that a declassifier changed.
pub struct Output {
    pub body: Bytes,
    pub label: Label,
    /// `content-type` and `content-encoding` of the body.
    content: [Option<HeaderValue>; 2],
}

const CONTENT: [header::HeaderName; 2] = [header::CONTENT_TYPE, header::CONTENT_ENCODING];
/// The method, the authority, and the path of the original request.
const FORWARDED: [&str; 3] = ["x-forwarded-method", "x-forwarded-host", "x-forwarded-uri"];

impl Output {
    /// Describes the new body in the headers of the request, removes the headers that the declassifier
    /// did not see, and sorts the others, because it can ignore the order that the application selected.
    pub fn apply(&self, headers: &mut HeaderMap) {
        for name in FORWARDED {
            headers.remove(name);
        }
        for (name, value) in CONTENT.into_iter().zip(&self.content) {
            headers.remove(&name);
            if let Some(value) = value {
                headers.insert(name, value.clone());
            }
        }
        let old = std::mem::take(headers);
        let mut names = Vec::from_iter(old.keys());
        names.sort_unstable_by_key(|name| name.as_str());
        for name in names {
            for value in old.get_all(name) {
                headers.append(name, value.clone());
            }
        }
    }
}

/// Sends a request to a declassifier. The declassifier sees the full request, because its method,
/// target, and headers go to the sink without a change. Returns `None` if it refuses the request.
pub async fn transform(
    node: &Arc<Node>,
    subject: &Subject,
    binding: &DeclassifierBinding,
    head: &request::Parts,
    target: &Target,
    body: Bytes,
    label: Label,
) -> io::Result<Option<Output>> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "the endpoint of the binding is not valid",
        )
    };
    let endpoint: Uri = binding.endpoint.parse().map_err(|_| invalid())?;
    let authority = endpoint.authority().ok_or_else(invalid)?;
    let path = endpoint.path_and_query().map_or("/", |p| p.as_str());
    let address = read(&node.store).service(authority.host(), authority.port_u16().unwrap_or(80));
    let address = address.ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "the declassifier is not governed")
    })?;

    let bound = http_binding(Method::POST.as_str(), authority.as_str(), path);
    let envelope = node.envelope(&subject.pod, Usage::Live, label, bound, Some(address))?;
    let nonce = <[u8; 16]>::try_from(&*envelope.nonce).map_err(|_| invalid())?;
    let mut request = Request::post(path)
        .body(web::full(body.clone()))
        .map_err(|_| invalid())?;
    let headers = request.headers_mut();
    headers.clone_from(&head.headers);
    let text = |value: &str| HeaderValue::from_str(value).map_err(|_| invalid());
    let original = [target.method.as_str(), &target.authority, &target.path];
    for (name, value) in FORWARDED.into_iter().zip(original) {
        headers.insert(name, text(value)?);
    }
    headers.insert(header::HOST, text(authority.as_str())?);
    web::set_length(headers, body.len());

    let remote = Remote::new(node, address, TCP, None)?;
    let declassifier = Arc::new(Outbound::new(node.clone(), subject.clone(), remote));
    let upstream = Upstream::new(node.clone(), subject.pod.clone(), move |dial, start| {
        let declassifier = declassifier.clone();
        Box::pin(async move { declassifier.dial(dial, start).await })
    });
    // The data has a label that the sink does not accept, so only the declassifier can get it.
    let expected = node.workload_id(&binding.namespace, &binding.service_account);
    let dial = Dial {
        security: Security::Tunnel(expected.clone()),
        ..Default::default()
    };
    let exchange = async {
        let connection = upstream.prepare(&dial, &mut |_| Ok(label)).await?;
        let (response, channel) = upstream
            .send(&dial, connection, request, Some(envelope), &mut |_| {
                Ok(label)
            })
            .await?;
        let (mut head, body) = response.into_parts();
        if !head.status.is_success() {
            return Ok(None);
        }
        let [flow] = web::take_reserved(&mut head.headers, [FLOW_HEADER]);
        let body = web::collect(node, &subject.pod, body)
            .await
            .map_err(io::Error::other)?;
        Ok::<_, io::Error>(
            flow.zip(body.ok())
                .map(|(flow, body)| (head, flow, body, channel)),
        )
    };
    let Some((head, flow, body, channel)) = tokio::time::timeout(TIMEOUT, exchange).await?? else {
        return Ok(None);
    };

    let reply = decode_header(flow.as_bytes()).and_then(|reply| {
        let binding = response_binding(&nonce);
        let returned = node.verify(&reply, Usage::Response, &binding, channel.as_deref())?;
        Ok((reply, returned))
    });
    let (reply, returned) = match reply {
        Ok(verified) => verified,
        Err(error) => {
            let about = Description {
                destination: authority.to_string(),
                protocol: "http",
                ..Default::default()
            };
            node.rejected(&subject.pod, &about, error.as_str());
            return Ok(None);
        }
    };
    // The node of the declassifier sets the flag only for a pod that it attested.
    if returned.flags & Label::DECLASSIFIED == 0 || reply.source_workload_id != expected {
        return Ok(None);
    }
    let store = read(&node.store);
    // The bits of the binding and of the label must be from one dictionary.
    let Some(binding) = store.binding(&format!("{}/{}", binding.namespace, binding.name)) else {
        return Ok(None);
    };
    let transform = Transform::try_from(&*binding).map_err(io::Error::other)?;
    let lowest = declassify(store.carry(label), transform).with_epoch(store.dictionary.epoch);
    let joined = store.join(returned, lowest);
    Ok(Some(Output {
        body,
        label: Label {
            flags: joined.flags | Label::DECLASSIFIED,
            ..joined
        },
        content: CONTENT.map(|name| head.headers.get(name).cloned()),
    }))
}

/// One request that an attested declassifier answered.
pub struct Operation<'a> {
    pub source_workload_id: &'a str,
    pub input_sha256: [u8; 32],
    pub input_label: Label,
    /// The value of [`REQUEST_HEADER`].
    pub wanted: Option<HeaderValue>,
    pub output: &'a [u8],
}

impl Operation<'_> {
    /// Returns the label of the output after the receipt is in the queue. Without a receipt, a valid
    /// binding, or an attested pod, the output keeps the label of the pod. This also applies while
    /// there is no agent, because the pod can get a different image.
    pub fn attest(&self, node: &Node, pod: &Pod, about: &Description) -> io::Result<Option<Label>> {
        let conf = pod.conf();
        if !conf.attested {
            return Ok(None);
        }
        let (binding, wanted, input_label, epoch) = {
            let store = read(&node.store);
            if !store.current {
                return Ok(None);
            }
            let wanted = match &self.wanted {
                None => Some(Transform::ANY),
                Some(value) => value
                    .to_str()
                    .ok()
                    .and_then(|v| parse(v, &store.dictionary)),
            };
            (
                store.binding(&conf.binding),
                wanted,
                store.carry(self.input_label),
                store.dictionary.epoch,
            )
        };
        let Some(wanted) = wanted else {
            tracing::warn!(
                pod = pod.name,
                "the header {REQUEST_HEADER} of the declassifier is not valid"
            );
            return Ok(None);
        };
        let Some(binding) = binding else {
            return Ok(None);
        };
        let transform = Transform::try_from(&*binding)
            .map_err(io::Error::other)?
            .meet(wanted);
        let output_label = declassify(input_label, transform).with_epoch(epoch);
        let key = node.keys.current(Usage::Stored);
        let operation = Declassification {
            time: OffsetDateTime::now_utc(),
            source_workload_id: self.source_workload_id,
            binding: &conf.binding,
            image_digests: &conf.image_digests,
            input_sha256: self.input_sha256,
            output_sha256: Sha256::digest(self.output).into(),
            input_label,
            output_label,
        };
        let receipt = receipt::sign(&key.signing, &node.name, key.public.epoch, &operation)
            .map_err(io::Error::other)?;
        if !node.report(pod, Report::Receipt(Receipt { dsse_json: receipt })) {
            return Ok(None);
        }
        node.metrics.count(|m| &m.declassified);
        let event = Event {
            rules: vec![conf.binding.clone()],
            ..Default::default()
        };
        node.event(pod, Kind::Declassified, output_label, about, event);
        Ok(Some(output_label))
    }
}

/// Reads [`REQUEST_HEADER`].
fn parse(value: &str, dictionary: &Dictionary) -> Option<Transform> {
    let mut transform = Transform::ANY;
    for part in value.split(',') {
        let (name, value) = part.split_once('=')?;
        match name.trim() {
            "secrecy" => transform.min_secrecy = value.trim().parse().ok()?,
            "integrity" => transform.max_integrity = value.trim().parse().ok()?,
            "compartments" => {
                transform.removable = value.split_whitespace().try_fold(0, |all, name| {
                    let bit = *dictionary.bits.get(name)?;
                    Some(all | 1_u64.checked_shl(bit)?)
                })?;
            }
            _ => return None,
        }
    }
    Some(transform)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_header() {
        let dictionary = Dictionary {
            bits: [("PII".into(), 1), ("Finance".into(), 3)].into(),
            ..Default::default()
        };
        let transform = |min_secrecy, max_integrity, removable| {
            Some(Transform {
                min_secrecy,
                max_integrity,
                removable,
            })
        };
        for (value, want) in [
            ("secrecy=64", transform(64, 255, u64::MAX)),
            (
                "secrecy=64, integrity=128, compartments=PII Finance",
                transform(64, 128, 0b1010),
            ),
            ("compartments=", transform(0, 255, 0)),
            ("compartments=Unknown", None),
            ("secrecy=256", None),
            ("secrecy", None),
            ("other=1", None),
            ("", None),
        ] {
            assert_eq!(parse(value, &dictionary), want, "{value}");
        }
    }
}
