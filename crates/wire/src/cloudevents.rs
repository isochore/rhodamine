//! Moves flow envelopes in and out of the `rhodamineflow` attribute of CloudEvents over HTTP.
//!
//! The topic of an event is its `source`, because the source and the ID together are unique. The
//! payload digest does not change when a broker converts an event to a different mode.

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http::HeaderMap;
use http::header::CONTENT_TYPE;
use percent_encoding::percent_decode_str;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};

use crate::jsonrpc::{MAX_ITEMS, TooMany, elements, insert, members, quote, remove, span, splice};
use crate::kafka::MessageHooks;
use crate::web;

const ATTRIBUTE: &str = "rhodamineflow";
/// The attribute of an event in the binary mode.
pub const HEADER: &str = "ce-rhodamineflow";
/// The start of the media type of each event that is not in the binary mode.
const FORMAT: &[u8] = b"application/cloudevents";
const FORMATS: [&str; 2] = [
    "application/cloudevents+json",
    "application/cloudevents-batch+json",
];

enum Mode {
    Binary,
    Json,
}

struct Event {
    source: String,
    id: String,
    digest: [u8; 32],
}

/// Stamps each event of a message. It replaces an attribute in the body that the application set, and
/// the caller removes [`HEADER`] before. Gives nothing if the body does not change. The caller sets
/// the length of a new body.
pub fn attach(
    headers: &mut HeaderMap,
    body: &[u8],
    hooks: &impl MessageHooks,
) -> Result<Option<Vec<u8>>> {
    let stamp = |event: &Event| -> Result<String> {
        Ok(STANDARD.encode(hooks.stamp(&event.source, &event.id, event.digest)?))
    };
    match mode(headers)? {
        None => Ok(None),
        // An answer to `HEAD` has the headers of a body.
        Some(Mode::Json) if body.is_empty() => Ok(None),
        Some(Mode::Binary) => {
            let envelope = stamp(&binary(headers, body)?)?;
            headers.insert(HEADER, envelope.try_into()?);
            Ok(None)
        }
        Some(Mode::Json) => {
            let text = events(body)?;
            let mut edits = Vec::new();
            for object in elements(text)? {
                let object = object?;
                let value = quote(&stamp(&structured(object)?)?);
                let [attribute] = members(object, [ATTRIBUTE])?;
                edits.push(match attribute {
                    Some(attribute) => (span(text, attribute.value), value),
                    None => insert(text, object, &format!("{}:{value}", quote(ATTRIBUTE))),
                });
            }
            Ok(Some(splice(text, edits).into_bytes()))
        }
    }
}

/// Observes each event of a message and removes its envelope. Gives nothing if the body does not
/// change. The caller sets the length of a new body.
pub fn detach(
    headers: &mut HeaderMap,
    body: &[u8],
    hooks: &impl MessageHooks,
) -> Result<Option<Vec<u8>>> {
    let observe = |event: &Event, envelope: Option<&str>| {
        let envelope = envelope.map(from_base64).transpose()?;
        hooks
            .observe(&event.source, &event.id, event.digest, envelope.as_deref())?
            .accepted()
    };
    match mode(headers)? {
        None => Ok(None),
        // An answer to `HEAD` has the headers of a body.
        Some(Mode::Json) if body.is_empty() => Ok(None),
        Some(Mode::Binary) => {
            let envelope = header(headers, HEADER)?;
            observe(&binary(headers, body)?, envelope)?;
            headers.remove(HEADER);
            Ok(None)
        }
        Some(Mode::Json) => {
            let text = events(body)?;
            let mut edits = Vec::new();
            for object in elements(text)? {
                let object = object?;
                let [attribute] = members(object, [ATTRIBUTE])?;
                let envelope = attribute.map(|a| a.string()).transpose()?;
                observe(&structured(object)?, envelope.as_deref())?;
                edits.extend(attribute.map(|a| remove(text, object, &a)));
            }
            Ok(Some(splice(text, edits).into_bytes()))
        }
    }
}

/// The text of a body in the mode `Json`. The number of events has a limit before the first signature.
fn events(body: &[u8]) -> Result<&str> {
    let text = std::str::from_utf8(body)?;
    let count = elements(text)?.take(MAX_ITEMS + 1).count();
    ensure!(count <= MAX_ITEMS, TooMany);
    Ok(text)
}

/// Decodes base64. The error does not quote the input, because the caller can log it.
pub(crate) fn from_base64(text: &str) -> Result<Vec<u8>> {
    let decoded = STANDARD.decode(text);
    decoded.map_err(|_| anyhow!("the base64 text is not valid"))
}

/// Reports whether a receiver could read the message as an event. [`attach`] and [`detach`] refuse
/// each event whose label they cannot write or read.
pub fn is_event(headers: &HeaderMap) -> bool {
    !matches!(mode(headers), Ok(None))
}

/// Selects the mode of an event. Receivers do not agree whether the headers or the content type
/// selects it, and some compare only a part of these values. Each other combination is an error.
fn mode(headers: &HeaderMap) -> Result<Option<Mode>> {
    let is_binary = headers
        .keys()
        .any(|name| lattice::has_prefix(name.as_str(), "ce-"));
    let mut types = headers.get_all(CONTENT_TYPE).iter();
    if !types.any(|value| has_format(value.as_bytes())) {
        return Ok(is_binary.then_some(Mode::Binary));
    }
    ensure!(!is_binary, "an event has two modes");
    // The receiver could read text in which the attribute has a different value.
    ensure!(
        lattice::is_utf8(web::pairs(headers)),
        "the event can have an encoding other than UTF-8"
    );
    let media_type = web::media_type(headers).unwrap_or_default();
    ensure!(FORMATS.contains(&&*media_type), "the format is not JSON");
    Ok(Some(Mode::Json))
}

/// Reports whether a content type has the media type of an event.
fn has_format(content_type: &[u8]) -> bool {
    let mut parts = content_type.windows(FORMAT.len());
    parts.any(|part| part.eq_ignore_ascii_case(FORMAT))
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>> {
    let mut values = headers.get_all(name).iter();
    let value = values.next().map(|value| value.to_str()).transpose()?;
    ensure!(values.next().is_none(), "the header {name} is ambiguous");
    Ok(value)
}

fn media_type(content_type: &str) -> String {
    let essence = content_type.split(';').next().unwrap_or_default();
    essence.trim().to_ascii_lowercase()
}

fn is_json(content_type: &str) -> bool {
    let media_type = media_type(content_type);
    media_type.ends_with("/json") || media_type.ends_with("+json")
}

fn binary(headers: &HeaderMap, body: &[u8]) -> Result<Event> {
    let attribute = |name| -> Result<String> {
        let value = header(headers, name)?.with_context(|| format!("no header {name}"))?;
        Ok(percent_decode_str(value).decode_utf8()?.into_owned())
    };
    let content_type = header(headers, CONTENT_TYPE.as_str())?.unwrap_or_default();
    Ok(Event {
        source: attribute("ce-source")?,
        id: attribute("ce-id")?,
        digest: digest(body, is_json(content_type)),
    })
}

fn structured(object: &str) -> Result<Event> {
    let names = ["source", "id", "datacontenttype", "data", "data_base64"];
    let [source, id, content_type, data, base64] = members(object, names)?;
    let json = match content_type.map(|c| c.string()).transpose()? {
        // In the binary mode, this is the content type of the message.
        Some(content_type) if has_format(content_type.as_bytes()) => {
            bail!("the data of an event is an event")
        }
        Some(content_type) => is_json(&content_type),
        None => true,
    };
    let digest = match (data, base64) {
        (Some(_), Some(_)) => bail!("an event has data and data_base64"),
        (None, None) => digest(b"", json),
        (None, Some(base64)) => digest(&from_base64(&base64.string()?)?, json),
        (Some(data), None) if !json && data.value.starts_with('"') => {
            digest(data.string()?.as_bytes(), json)
        }
        (Some(data), None) => digest(data.value.as_bytes(), true),
    };
    Ok(Event {
        source: source.context("an event has no source")?.string()?,
        id: id.context("an event has no id")?.string()?,
        digest,
    })
}

fn digest(data: &[u8], json: bool) -> [u8; 32] {
    match json.then(|| serde_json::from_slice::<&RawValue>(data)) {
        Some(Ok(value)) => Sha256::digest(normalize(value.get())).into(),
        _ => Sha256::digest(data).into(),
    }
}

/// Removes the whitespace between tokens and gives each string one form of escapes, because JSON
/// encoders in brokers change both.
fn normalize(json: &str) -> String {
    let mut output = String::with_capacity(json.len());
    let mut rest = json;
    while let Some(start) = rest.find('"') {
        output.extend(rest[..start].split_ascii_whitespace());
        let bytes = rest.as_bytes();
        let mut end = start + 1;
        while bytes[end] != b'"' {
            end += if bytes[end] == b'\\' { 2 } else { 1 };
        }
        let token = &rest[start..=end];
        match serde_json::from_str::<String>(token) {
            Ok(text) => output.push_str(&quote(&text)),
            Err(_) => output.push_str(token),
        }
        rest = &rest[end + 1..];
    }
    output.extend(rest.split_ascii_whitespace());
    output
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::kafka::tests::Recorder;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let pair = |(name, value): &(&'static str, &str)| {
            let value = http::HeaderValue::from_bytes(value.as_bytes()).unwrap();
            (http::HeaderName::from_static(name), value)
        };
        pairs.iter().map(pair).collect()
    }

    const BINARY: [(&str, &str); 4] = [
        ("ce-specversion", "1.0"),
        ("ce-source", "/orders/%C3%A9"),
        ("ce-id", "A-1"),
        ("content-type", "application/json"),
    ];

    #[test]
    fn round_trip_in_each_mode() {
        let json = "application/cloudevents+json; charset=utf-8";
        let batch = "application/cloudevents-batch+json";
        for (headers, body, events) in [
            (headers(&BINARY), r#"{"a":1}"#, 1),
            (
                headers(&[("content-type", json)]),
                r#"{"specversion":"1.0","id":"1","source":"/s","data":{ "a" : 1.0 }}"#,
                1,
            ),
            (
                headers(&[("content-type", batch)]),
                r#"[{"id":"1","source":"/s"}, {"id":"2","source":"/s","data_base64":"AAE="}]"#,
                2,
            ),
        ] {
            let hooks = Recorder::default();
            let mut sent = headers.clone();
            let stamped = attach(&mut sent, body.as_bytes(), &hooks).unwrap();
            let stamped = stamped.unwrap_or(body.into());
            let received = detach(&mut sent, &stamped, &hooks).unwrap();
            assert_eq!(received.as_deref().unwrap_or(&stamped), body.as_bytes());
            assert!(sent.get(HEADER).is_none());
            let (stamped, observed) = (
                hooks.stamped.lock().unwrap(),
                hooks.observed.lock().unwrap(),
            );
            assert_eq!(*stamped, *observed);
            assert_eq!(stamped.len(), events);
        }
    }

    #[test]
    fn replaces_a_forged_attribute() {
        let hooks = Recorder::default();
        let mut headers = headers(&[("content-type", "application/cloudevents+json")]);
        let body = r#"{"id":"1","rhodamineflow":"Zm9yZ2Vk","source":"/s"}"#;
        let stamped = attach(&mut headers, body.as_bytes(), &hooks);
        let value = STANDARD.encode("envelope 0");
        let expected = format!(r#"{{"id":"1","rhodamineflow":"{value}","source":"/s"}}"#);
        assert_eq!(stamped.unwrap().unwrap(), expected.as_bytes());
    }

    #[test]
    fn digest_is_the_same_after_a_mode_change() {
        let digest_of = |headers: &[(&'static str, &str)], body: &'static str| {
            let hooks = Recorder::default();
            attach(&mut self::headers(headers), body.as_bytes(), &hooks).unwrap();
            hooks.stamped.into_inner().unwrap().remove(0)
        };
        let json = [("content-type", "application/cloudevents+json")];
        let expected = digest_of(&BINARY, r#"{ "html": "<b>\n", "n": 1.0 }"#);
        for structured in [
            r#"{"id":"A-1","source":"/orders/é","data":{"html":"\u003cb\u003e\n","n":1.0}}"#,
            r#"{"id":"A-1","source":"/orders/\u00e9","datacontenttype":"application/json","data_base64":"eyAiaHRtbCI6ICI8Yj5cbiIsICJuIjogMS4wIH0="}"#,
        ] {
            assert_eq!(digest_of(&json, structured), expected);
        }
        let mut text = BINARY;
        text[3].1 = "text/plain";
        assert_eq!(
            digest_of(&text, "a \"b\""),
            digest_of(
                &json,
                r#"{"id":"A-1","source":"/orders/é","datacontenttype":"text/plain","data":"a \"b\""}"#
            )
        );
        let other = r#"{"id":"A-1","source":"/orders/é","data":{"html":"<b>\n","n":2.0}}"#;
        assert_ne!(digest_of(&json, other), expected);
    }

    #[test]
    fn rejects_ambiguous_events() {
        let hooks = Recorder::default();
        let json = [("content-type", "application/cloudevents+json")];
        for body in [
            r#"{"id":"1","id":"2","source":"/s"}"#,
            r#"{"id":"1","source":"/s","data":1,"data_base64":"AA=="}"#,
            r#"{"id":"1","source":"/s","rhodamineflow":"a","rhodamineFlow":"b"}"#,
            r#"{"id":"1"}"#,
            r#"[{"id":"1","source":"/s"},{}]"#,
            r#"[{"id":"1","source":"/s"},"secret"]"#,
            r#""secret""#,
            r#"{"id":"1","source":"/s","datacontenttype":"Application/CloudEvents+json","data_base64":"e30="}"#,
        ] {
            assert!(attach(&mut headers(&json), body.as_bytes(), &hooks).is_err());
        }
        let mut two = headers(&BINARY);
        two.append("ce-id", "A-2".parse().unwrap());
        assert!(attach(&mut two, b"", &hooks).is_err());
    }

    #[test]
    fn rejects_events_that_receivers_read_differently() {
        let event = r#"{"id":"1","source":"/s","data":"secret"}"#;
        // With UTF-7, `+ACI-` is a quotation mark, so this event has a second attribute.
        let utf7 = r#"{"id":"1","source":"/s","a":"+ACI-,+ACI-rhodamineflow+ACI-:+ACI-"}"#;
        for (content_type, body) in [
            ("application/cloudevents+json; charset=utf-7", utf7),
            ("application/cloudevents+json, application/json", event),
            ("application/json, application/cloudevents+json", event),
            ("application/cloudevents+json; a=\u{e9}", event),
            ("application/cloudevents+json+other", event),
            ("application/cloudevents", event),
            ("application/cloudevents+protobuf", "\n\u{1}1secret"),
            ("application/cloudevents-batch+avro", "secret"),
        ] {
            let mut headers = headers(&[("content-type", content_type)]);
            reject(&mut headers, body);
        }
        for name in ["ce-id", "ce-specversion", "ce_id"] {
            reject(&mut headers(&[(name, "1.0")]), "secret");
        }
        for kind in FORMATS {
            let mut both = BINARY;
            both[3].1 = kind;
            for body in [event, r#"["secret"]"#] {
                reject(&mut headers(&both), body);
            }
        }
        let mut two = headers(&[("content-type", "text/plain")]);
        two.append(CONTENT_TYPE, FORMATS[0].parse().unwrap());
        reject(&mut two, event);
    }

    fn reject(headers: &mut HeaderMap, body: &str) {
        let hooks = Recorder::default();
        assert!(is_event(headers), "{headers:?}");
        let results = [attach, detach].map(|change| change(headers, body.as_bytes(), &hooks));
        assert!(results.iter().all(Result::is_err), "{headers:?} {body}");
        assert!(hooks.observed.lock().unwrap().is_empty(), "{headers:?}");
    }

    #[test]
    fn number_of_events_has_a_limit() {
        let json = [("content-type", "application/cloudevents-batch+json")];
        for (count, fits) in [(MAX_ITEMS, true), (MAX_ITEMS + 1, false)] {
            let event = r#"{"id":"1","source":"/s"}"#;
            let body = format!("[{}]", vec![event; count].join(","));
            let hooks = Recorder::default();
            for result in [
                attach(&mut headers(&json), body.as_bytes(), &hooks),
                detach(&mut headers(&json), body.as_bytes(), &hooks),
            ] {
                assert_eq!(result.is_err_and(|e| e.is::<TooMany>()), !fits);
            }
            let checked = [&hooks.stamped, &hooks.observed].map(|m| m.lock().unwrap().len());
            assert_eq!(checked, [if fits { count } else { 0 }; 2]);
        }
    }

    #[test]
    fn rejects_an_envelope_that_is_not_valid() {
        let hooks = Recorder::default();
        let bad = STANDARD.encode("bad");
        let mut binary = headers(&BINARY);
        binary.insert(HEADER, bad.parse().unwrap());
        assert!(detach(&mut binary, b"", &hooks).is_err());
        let mut json = headers(&[("content-type", "application/cloudevents+json")]);
        let body = format!(r#"{{"id":"1","source":"/s","rhodamineflow":"{bad}"}}"#);
        assert!(detach(&mut json, body.as_bytes(), &hooks).is_err());
    }

    #[test]
    fn other_messages_do_not_change() {
        let hooks = Recorder::default();
        let mut headers = headers(&[("content-type", "application/json")]);
        let body = br#"{"id":1,"id":2}"#;
        assert_eq!(attach(&mut headers, body, &hooks).unwrap(), None);
        assert_eq!(detach(&mut headers, body, &hooks).unwrap(), None);
        assert!(hooks.observed.lock().unwrap().is_empty());
    }

    proptest! {
        #[test]
        fn hostile_events_do_not_panic(
            body in "[\\[\\]{}\":, a\\\\0-9]{0,60}",
            data in r#"([{}\[\]:, 1]|"([a<é]|\\n|\\"|\\\\|\\u003c)*")*"#,
        ) {
            let json = [("content-type", "application/cloudevents-batch+json")];
            let event = format!(r#"[{{"id":"1","source":"/s","data":{data}}}]"#);
            for body in [body, event] {
                let hooks = Recorder::default();
                let mut headers = headers(&json);
                if let Ok(Some(stamped)) = attach(&mut headers, body.as_bytes(), &hooks) {
                    prop_assert!(serde_json::from_slice::<&RawValue>(&stamped).is_ok());
                    let received = detach(&mut headers, &stamped, &hooks).unwrap();
                    prop_assert_eq!(received.unwrap(), body.as_bytes());
                    let (stamped, observed) = (hooks.stamped.lock().unwrap(), hooks.observed.lock().unwrap());
                    prop_assert_eq!(&*stamped, &*observed);
                }
            }
            if serde_json::from_str::<serde_json::Value>(&data).is_ok() {
                let once = normalize(&data);
                prop_assert_eq!(normalize(&once), once.clone());
                let (a, b): (serde_json::Value, serde_json::Value) =
                    (serde_json::from_str(&data).unwrap(), serde_json::from_str(&once).unwrap());
                prop_assert_eq!(a, b);
            }
        }
    }
}
