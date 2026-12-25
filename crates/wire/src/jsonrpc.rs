//! Moves flow envelopes in and out of MCP and A2A messages. `lattice::mcp_tools` finds the tools
//! for guards.
//!
//! All edits are splices of the original text, so that the other content stays byte-exact.

use std::fmt;
use std::ops::Range;

use anyhow::{Context, Result, anyhow, ensure};
use serde::Deserialize;
use serde_json::value::RawValue;

use crate::web;

const KEY: &str = "io.github.isochore.rhodamine/flow";
const MAX_EVENT: usize = 16 << 20;
/// The most envelopes in one message. Each one needs a signature.
pub const MAX_ITEMS: usize = 4096;
const RESULTS: [&str; 4] = ["task", "message", "statusUpdate", "artifactUpdate"];

/// A message has more than [`MAX_ITEMS`] envelopes.
#[derive(Debug)]
pub struct TooMany;

impl fmt::Display for TooMany {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the message has more than {MAX_ITEMS} items with an envelope"
        )
    }
}

impl std::error::Error for TooMany {}

/// Adds an envelope to each MCP or A2A call and result in a body, and removes all others. Gives
/// nothing if the body has no such message, and then it does not make the envelope.
pub fn attach(body: &[u8], envelope: impl FnOnce() -> Result<String>) -> Result<Option<Vec<u8>>> {
    let (body, _) = detach(body)?;
    let text = std::str::from_utf8(&body)?;
    let (mut envelope, mut entry) = (Some(envelope), String::new());
    let mut edits = Vec::new();
    for message in objects(text)? {
        let Some((container, field)) = place(message?)? else {
            continue;
        };
        ensure!(edits.len() < MAX_ITEMS, TooMany);
        if let Some(envelope) = envelope.take() {
            entry = format!("{}:{}", quote(KEY), quote(&envelope()?));
        }
        let [meta] = members(container, [field])?;
        edits.push(match meta {
            None => insert(text, container, &format!("{}:{{{entry}}}", quote(field))),
            Some(meta) if meta.value == "null" => (span(text, meta.value), format!("{{{entry}}}")),
            Some(meta) => {
                ensure!(is_object(meta.value), "{field} is not an object");
                insert(text, meta.value, &entry)
            }
        });
    }
    Ok((!edits.is_empty()).then(|| splice(text, edits).into_bytes()))
}

/// Removes all envelopes from a body and gives them to the caller.
pub fn detach(body: &[u8]) -> Result<(Vec<u8>, Vec<String>)> {
    let text = std::str::from_utf8(body)?;
    let mut edits = Vec::new();
    let mut envelopes = Vec::new();
    for message in objects(text)? {
        let [params, result] = members(message?, ["params", "result"])?;
        let mut containers = vec![params, result];
        if let Some(result) = result.filter(|result| is_object(result.value)) {
            containers.extend(members(result.value, RESULTS)?);
        }
        for container in containers.into_iter().flatten() {
            if !is_object(container.value) {
                continue;
            }
            let mut emptied = false;
            for meta in members(container.value, ["_meta", "metadata"])? {
                let Some(meta) = meta.filter(|meta| is_object(meta.value)) else {
                    continue;
                };
                let [Some(entry)] = members(meta.value, [KEY])? else {
                    continue;
                };
                ensure!(envelopes.len() < MAX_ITEMS, TooMany);
                envelopes.push(entry.string()?);
                let mut edit = remove(text, meta.value, &entry);
                let content = meta.value[1..meta.value.len() - 1].trim();
                // Two removals in one object could take the same comma.
                if content.len() == edit.0.len() && !emptied {
                    emptied = true;
                    edit = remove(text, container.value, &meta);
                }
                edits.push(edit);
            }
        }
    }
    Ok((splice(text, edits).into_bytes(), envelopes))
}

/// Removes envelopes from a stream of server-sent events.
#[derive(Default)]
pub struct Events {
    buffer: Vec<u8>,
    line: usize,
    scanned: usize,
}

impl Events {
    /// The most memory for an event, as a multiple of its size: the buffer (2), the event without its
    /// envelopes (1), and the output while it grows (3).
    pub const COPIES: usize = 6;

    /// The number of bytes that wait for the end of their event.
    pub fn pending(&self) -> usize {
        self.buffer.len()
    }

    /// The size of the buffer.
    pub fn capacity(&self) -> usize {
        self.buffer.capacity()
    }

    /// Adds a chunk. Gives the bytes of the complete events and the envelopes in them. The caller
    /// joins the envelopes before it sends the bytes.
    pub fn push(&mut self, chunk: &[u8]) -> Result<(Vec<u8>, Vec<String>)> {
        self.buffer.extend_from_slice(chunk);
        let (mut output, mut envelopes) = (Vec::new(), Vec::new());
        let mut start = 0;
        self.scanned = loop {
            let mut unread = self.buffer[self.scanned..].iter();
            let Some(offset) = unread.position(is_line_end) else {
                break self.buffer.len();
            };
            let end = self.scanned + offset;
            let mut next = end + 1;
            if self.buffer[end] == b'\r' {
                match self.buffer.get(next) {
                    Some(b'\n') => next += 1,
                    Some(_) => {}
                    None => break end,
                }
            }
            let blank = end == self.line;
            (self.line, self.scanned) = (next, next);
            if blank {
                let raw = &self.buffer[start..next];
                web::parse(raw, || event(raw, &mut output, &mut envelopes))?;
                start = next;
            }
        };
        self.buffer.drain(..start);
        if start > 0 {
            self.buffer.shrink_to(2 * self.buffer.len());
        }
        self.line -= start;
        self.scanned -= start;
        ensure!(self.buffer.len() <= MAX_EVENT, "an event is too large");
        Ok((output, envelopes))
    }

    /// Gives the remaining bytes when the stream ends.
    pub fn finish(self) -> Result<(Vec<u8>, Vec<String>)> {
        let (mut output, mut envelopes) = (Vec::new(), Vec::new());
        web::parse(&self.buffer, || {
            event(&self.buffer, &mut output, &mut envelopes)
        })?;
        Ok((output, envelopes))
    }
}

fn is_line_end(byte: &u8) -> bool {
    matches!(byte, b'\r' | b'\n')
}

fn event(raw: &[u8], output: &mut Vec<u8>, envelopes: &mut Vec<String>) -> Result<()> {
    let text = std::str::from_utf8(raw)?;
    let lines = text
        .split(['\r', '\n'])
        .filter(|line| !line.is_empty())
        .map(|line| {
            let value = line.trim_start_matches('\u{feff}').strip_prefix("data:");
            value.map_or(Err(line), |v| Ok(v.strip_prefix(' ').unwrap_or(v)))
        });
    let mut data = String::with_capacity(raw.len());
    for value in lines.clone().flatten() {
        data.extend([value, "\n"]);
    }
    data.pop();
    // Data that is not JSON, such as `[DONE]`, has no envelope.
    if parse::<&RawValue>(&data).is_ok() {
        let (clean, found) = detach(data.as_bytes())?;
        drop(data);
        if !found.is_empty() {
            envelopes.extend(found);
            for field in lines.filter_map(std::result::Result::err) {
                output.extend_from_slice(field.as_bytes());
                output.push(b'\n');
            }
            for line in clean.split(|byte| *byte == b'\n') {
                output.extend_from_slice(b"data: ");
                output.extend_from_slice(line);
                output.push(b'\n');
            }
            output.push(b'\n');
            return Ok(());
        }
    }
    output.extend_from_slice(raw);
    Ok(())
}

fn is_a2a(method: &str) -> bool {
    // Version 0.3 and version 1.0 of the A2A specification.
    matches!(
        method,
        "message/send" | "message/stream" | "SendMessage" | "SendStreamingMessage"
    )
}

/// Finds the object and the member name for the envelope of a message.
fn place(message: &str) -> Result<Option<(&str, &'static str)>> {
    let [method, params, result, version] =
        members(message, ["method", "params", "result", "jsonrpc"])?;
    if let Some(method) = method {
        let field = match method.string().unwrap_or_default().as_str() {
            "tools/call" | "prompts/get" | "resources/read" => "_meta",
            method if is_a2a(method) => "metadata",
            _ => return Ok(None),
        };
        let params = params.context("a call has no params")?.value;
        ensure!(is_object(params), "params is not an object");
        return Ok(Some((params, field)));
    }
    let Some(result) = result.filter(|r| version.is_some() && is_object(r.value)) else {
        return Ok(None);
    };
    let wrapped = members(result.value, RESULTS)?.into_iter().flatten();
    if let Some(inner) = wrapped.into_iter().find(|inner| is_object(inner.value)) {
        return Ok(Some((inner.value, "metadata")));
    }
    let [kind] = members(result.value, ["kind"])?;
    let kinds = [
        r#""task""#,
        r#""message""#,
        r#""status-update""#,
        r#""artifact-update""#,
    ];
    let a2a = kind.is_some_and(|kind| kinds.contains(&kind.value));
    let field = if a2a { "metadata" } else { "_meta" };
    Ok(Some((result.value, field)))
}

/// One member of a JSON object. Both parts are slices of the original text.
#[derive(Clone, Copy)]
pub(crate) struct Member<'a> {
    key: &'a str,
    pub(crate) value: &'a str,
}

impl Member<'_> {
    /// Decodes the value as a string.
    pub(crate) fn string(&self) -> Result<String> {
        parse(self.value)
    }
}

/// Finds members of a JSON object, as [`lattice::members`].
pub(crate) fn members<'a, const N: usize>(
    object: &'a str,
    names: [&str; N],
) -> Result<[Option<Member<'a>>; N]> {
    let found = lattice::members(object, names).map_err(invalid)?;
    Ok(found.map(|member| member.map(|(key, value)| Member { key, value })))
}

/// Parses JSON. The error has a class and a position only, because the caller can log it, and
/// the errors of `serde_json` can quote the input.
pub(crate) fn parse<'a, T: Deserialize<'a>>(json: &'a str) -> Result<T> {
    serde_json::from_str(json).map_err(invalid)
}

fn invalid(error: serde_json::Error) -> anyhow::Error {
    let (class, line, column) = (error.classify(), error.line(), error.column());
    anyhow!("the JSON is not valid: {class:?} error at line {line} column {column}")
}

/// Gives the objects of a body, as [`elements`].
fn objects(text: &str) -> Result<impl Iterator<Item = Result<&str>>> {
    Ok(elements(text)?.filter(|element| element.as_ref().map_or(true, |e| is_object(e))))
}

/// Gives the body itself, or the elements of a batch. A list of them can have many times the size of
/// the body, so this is an iterator.
pub(crate) fn elements(text: &str) -> Result<impl Iterator<Item = Result<&str>>> {
    let body = parse::<&RawValue>(text)?.get();
    let batch = body.strip_prefix('[').and_then(|b| b.strip_suffix(']'));
    let mut rest = batch.unwrap_or(body);
    Ok(std::iter::from_fn(move || {
        let mut values = serde_json::Deserializer::from_str(rest).into_iter::<&RawValue>();
        let value = values.next()?;
        rest = rest[values.byte_offset()..].trim_start();
        rest = rest.strip_prefix(',').unwrap_or(rest);
        Some(value.map(RawValue::get).map_err(invalid))
    }))
}

pub(crate) fn is_object(value: &str) -> bool {
    value.starts_with('{')
}

/// A replacement of a part of a text.
pub(crate) type Edit = (Range<usize>, String);

/// Applies edits that do not overlap.
pub(crate) fn splice(text: &str, mut edits: Vec<Edit>) -> String {
    edits.sort_by_key(|(range, _)| range.start);
    let added: usize = edits.iter().map(|(_, new)| new.len()).sum();
    let mut output = String::with_capacity(text.len() + added);
    let mut copied = 0;
    for (range, new) in edits {
        output.push_str(&text[copied..range.start]);
        output.push_str(&new);
        copied = range.end;
    }
    output.push_str(&text[copied..]);
    output
}

/// Finds the position of a slice in the text that contains it.
pub(crate) fn span(text: &str, part: &str) -> Range<usize> {
    let start = part.as_ptr().addr() - text.as_ptr().addr();
    start..start + part.len()
}

/// Makes an edit that adds a member at the start of an object.
pub(crate) fn insert(text: &str, object: &str, member: &str) -> Edit {
    let start = span(text, object).start + 1;
    let empty = object[1..].trim_start().starts_with('}');
    let comma = if empty { "" } else { "," };
    (start..start, format!("{member}{comma}"))
}

/// Makes an edit that removes a member of an object and one comma.
pub(crate) fn remove(text: &str, object: &str, member: &Member) -> Edit {
    let object = span(text, object);
    let mut start = span(text, member.key).start;
    let mut end = span(text, member.value).end;
    let after = text[end..object.end].trim_start();
    if let Some(rest) = after.strip_prefix(',') {
        end = object.end - rest.len();
    } else if let Some(before) = text[object.start..start].trim_end().strip_suffix(',') {
        start = object.start + before.len();
    }
    (start..end, String::new())
}

/// Encodes a JSON string.
pub(crate) fn quote(text: &str) -> String {
    serde_json::Value::from(text).to_string()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn attach(body: &[u8], envelope: &str) -> Result<Option<Vec<u8>>> {
        super::attach(body, || Ok(envelope.into()))
    }

    #[test]
    fn rejects_ambiguous_members() {
        for body in [
            r#"{"method":"tools/call","method":"tools/call","params":{}}"#,
            r#"{"method":"tools/call","Method":"tools/list","params":{}}"#,
            r#"{"method":"tools/call","params":{},"param\u017f":{}}"#,
            r#"{"method":"tools/list","meth_od":"tools/call","params":{}}"#,
            r#"{"method":"tools/call","params":{"_meta":{},"_M\u0065ta":{}}}"#,
            r#"{"method":"tools/call","params":{"_meta":7}}"#,
            r#"{"method":"tools/call","params":[]}"#,
            r#"{"method":"tools/call"}"#,
            r#"{"method":"tools/list"}{}"#,
            "",
        ] {
            assert!(attach(body.as_bytes(), "ZW52").is_err(), "{body}");
        }
        assert!(attach(b"{\"method\":\"\xff\"}", "ZW52").is_err());
    }

    #[test]
    fn does_not_attach_to_other_messages() {
        for body in [
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":1}}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":7}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[1]}"#,
            r#"{"Method":"GET","Result":{"a":1}}"#,
            r#"{"method":{"name":"tools/call"}}"#,
            r#"{"items":[{"name":1,"name":2}]}"#,
            "[7]",
            "7",
        ] {
            assert_eq!(attach(body.as_bytes(), "ZW52").unwrap(), None, "{body}");
        }
    }

    #[test]
    fn errors_do_not_quote_the_input() {
        for body in [
            r#"{"method":"tools/call","params":{"_meta":{},"secret":1,"_META":"secret"}}"#,
            r#"{"method":"tools/call","params":"secret"}"#,
            r#"{"method":"tools/call","params":{"_meta":"secret"}}"#,
            r#"{"secret":secret}"#,
        ] {
            let error = attach(body.as_bytes(), "ZW52").unwrap_err();
            assert!(
                !format!("{error:#} {error:?}").contains("secret"),
                "{error:#}"
            );
        }
    }

    #[test]
    fn attaches_and_detaches() {
        let meta = r#""_meta":{"io.github.isochore.rhodamine/flow":"ZW52"}"#;
        let metadata = r#""metadata":{"io.github.isochore.rhodamine/flow":"ZW52"}"#;
        for (before, after) in [
            (
                r#"{ "id":1.0, "method":"tools/call", "params":{ "name":"a", "arguments":{"n":1e400,"n":2} } }"#,
                format!(r#"{{ "id":1.0, "method":"tools/call", "params":{{{meta}, "name":"a", "arguments":{{"n":1e400,"n":2}} }} }}"#),
            ),
            (
                r#"{"method":"tools/call","params":{"name":"a","_meta":{"progressToken":7}}}"#,
                r#"{"method":"tools/call","params":{"name":"a","_meta":{"io.github.isochore.rhodamine/flow":"ZW52","progressToken":7}}}"#.to_owned(),
            ),
            (
                r#"{"meth_od":"tools/call","par-ams":{"meta":7}}"#,
                format!(r#"{{"meth_od":"tools/call","par-ams":{{{meta},"meta":7}}}}"#),
            ),
            (
                r#"[{"method":"message/send","params":{}},{"method":"tools/list","params":{}},{"method":"SendMessage","params":{"message":{}}}]"#,
                format!(r#"[{{"method":"message/send","params":{{{metadata}}}}},{{"method":"tools/list","params":{{}}}},{{"method":"SendMessage","params":{{{metadata},"message":{{}}}}}}]"#),
            ),
            (
                r#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#,
                format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{{meta},"content":[]}}}}"#),
            ),
            (
                r#"{"jsonrpc":"2.0","id":1,"result":{"kind":"task","id":"t"}}"#,
                format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{{metadata},"kind":"task","id":"t"}}}}"#),
            ),
            (
                r#"{"jsonrpc":"2.0","id":1,"result":{"statusUpdate":{"taskId":"t"}}}"#,
                format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{"statusUpdate":{{{metadata},"taskId":"t"}}}}}}"#),
            ),
        ] {
            let attached = attach(before.as_bytes(), "ZW52").unwrap().unwrap();
            assert_eq!(String::from_utf8(attached.clone()).unwrap(), after);
            let (detached, envelopes) = detach(&attached).unwrap();
            assert_eq!(String::from_utf8(detached).unwrap(), before);
            assert_eq!(envelopes.len(), after.matches("ZW52").count());
        }
    }

    #[test]
    fn replaces_a_forged_envelope() {
        let forged = r#"{"method":"tools/call","params":{"name":"a","metadata":{"io.github.isochore.rhodamine/flow":"Zm9y"},"_meta":{"x":1,"io.github.isochore.rhodamine\/flow":"Zm9y"}}}"#;
        let attached = attach(forged.as_bytes(), "ZW52").unwrap().unwrap();
        assert_eq!(
            String::from_utf8(attached).unwrap(),
            r#"{"method":"tools/call","params":{"name":"a","_meta":{"io.github.isochore.rhodamine/flow":"ZW52","x":1}}}"#
        );
        let null = br#"{"method":"message/send","params":{"metadata":null}}"#;
        let attached = attach(null, "ZW52").unwrap().unwrap();
        assert_eq!(detach(&attached).unwrap().1, ["ZW52"]);
    }

    #[test]
    fn removes_envelopes_from_events() {
        let stream = concat!(
            ": hello\n\n",
            "event: endpoint\r\ndata: /messages?session=1\r\n\r\n",
            "id: 7\r\nevent: message\r\ndata: {\"jsonrpc\":\"2.0\",\"result\":\r\n",
            "data: {\"_meta\":{\"io.github.isochore.rhodamine/flow\":\"b25l\"},\"a\":1}}\r\n\r\n",
            "data:{\"method\":\"notifications/progress\",\"params\":",
            "{\"_meta\":{\"io.github.isochore.rhodamine/flow\":\"dHdv\"}}}\n\n",
            "data: [DONE]\n",
        );
        let expected = concat!(
            ": hello\n\n",
            "event: endpoint\r\ndata: /messages?session=1\r\n\r\n",
            "id: 7\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"result\":\n",
            "data: {\"a\":1}}\n\n",
            "data: {\"method\":\"notifications/progress\",\"params\":{}}\n\n",
            "data: [DONE]\n",
        );
        for size in 1..stream.len() {
            let (mut events, mut output, mut envelopes) = (Events::default(), vec![], vec![]);
            for chunk in stream.as_bytes().chunks(size) {
                let (bytes, found) = events.push(chunk).unwrap();
                output.extend(bytes);
                envelopes.extend(found);
            }
            output.extend(events.finish().unwrap().0);
            assert_eq!(String::from_utf8(output).unwrap(), expected, "{size}");
            assert_eq!(envelopes, ["b25l", "dHdv"]);
        }
    }

    #[test]
    fn number_of_envelopes_has_a_limit() {
        let batch = |item: &str, count| format!("[{}]", vec![item; count].join(","));
        let call = r#"{"method":"tools/call","params":{}}"#;
        let attach = |body: String| attach(body.as_bytes(), "ZW52");
        let one = String::from_utf8(attach(call.into()).unwrap().unwrap()).unwrap();
        let all = attach(batch(call, MAX_ITEMS)).unwrap().unwrap();
        assert_eq!(all, batch(&one, MAX_ITEMS).as_bytes());
        assert_eq!(detach(&all).unwrap().1.len(), MAX_ITEMS);

        let error = attach(batch(call, MAX_ITEMS + 1)).unwrap_err();
        assert!(error.is::<TooMany>());
        let error = detach(batch(&one, MAX_ITEMS + 1).as_bytes()).unwrap_err();
        assert!(error.is::<TooMany>());

        let other = batch(r#"{"id":1}"#, MAX_ITEMS + 1);
        assert_eq!(attach(other.clone()).unwrap(), None);
        assert_eq!(detach(other.as_bytes()).unwrap().0, other.as_bytes());
    }

    #[test]
    fn limits() {
        assert!(Events::default().push(&vec![b'a'; MAX_EVENT + 1]).is_err());
        let deep = [vec![b'['; 1 << 20], vec![b']'; 1 << 20]].concat();
        let _ = attach(&deep, "ZW52");
    }

    fn json() -> impl Strategy<Value = String> {
        let part = prop::sample::select(vec![
            "{",
            "}",
            "[",
            "]",
            ",",
            ":",
            " ",
            "\"_meta\"",
            "\"metadata\"",
            "\"params\"",
            "\"result\"",
            "\"method\"",
            "\"tools/call\"",
            "\"name\"",
            "\"task\"",
            "null",
            "1",
            "\"io.github.isochore.rhodamine/flow\"",
            "\"\u{e9}\"",
            "\"jsonrpc\"",
        ]);
        let leaf = prop::sample::select(vec!["null", "1", "\"ZW52\"", "{}", "\"tools/call\""]);
        let tree = leaf
            .prop_map(str::to_owned)
            .prop_recursive(4, 32, 4, |inner| {
                let key = prop::sample::select(vec![
                    "_meta", "metadata", "params", "result", "method", "name", "task", KEY, "x",
                ]);
                let space = prop::sample::select(vec!["", " ", "\n"]);
                let member = (key, space, inner.clone()).prop_map(|(key, space, value)| {
                    format!("{space}\"{key}\"{space}:{space}{value}{space}")
                });
                prop_oneof![
                    prop::collection::vec(member, 0..4)
                        .prop_map(|m| format!("{{{}}}", m.join(","))),
                    prop::collection::vec(inner, 0..3).prop_map(|v| format!("[{}]", v.join(","))),
                ]
            });
        prop_oneof![
            prop::collection::vec(part, 0..24).prop_map(|parts| parts.concat()),
            tree,
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4096))]
        #[test]
        fn edits_keep_json_valid(body in json(), split in any::<prop::sample::Index>()) {
            if let Ok(Some(attached)) = attach(body.as_bytes(), "bmV3") {
                let text = std::str::from_utf8(&attached).unwrap();
                prop_assert!(serde_json::from_str::<&RawValue>(text).is_ok(), "{}", text);
                let (_, envelopes) = detach(&attached).unwrap();
                prop_assert!(envelopes.iter().all(|envelope| envelope == "bmV3"));
            }
            if let Ok((detached, _)) = detach(body.as_bytes()) {
                prop_assert!(serde_json::from_slice::<&RawValue>(&detached).is_ok());
                prop_assert!(detach(&detached).unwrap().1.is_empty());
            }
            let mut events = Events::default();
            let stream = format!("data: {body}\r\n\r\n");
            let (first, second) = stream.as_bytes().split_at(split.index(stream.len()));
            let _ = events.push(first).and_then(|_| events.push(second));
        }

        #[test]
        fn hostile_bytes_do_not_panic(body in prop::collection::vec(any::<u8>(), 0..200)) {
            let _ = attach(&body, "bmV3");
            let mut events = Events::default();
            let _ = events.push(&body);
            let _ = events.finish();
        }
    }
}
