use std::fmt;

use serde::de::{Deserializer, Error, MapAccess, Visitor};
use serde_json::value::RawValue;

use crate::proto::{DeclassifierBinding, SinkGuard};

/// Returns each method that a server can use for a request: the method of the
/// request, and the values of the headers with which some frameworks replace it.
/// The result is empty if a value has a character that no guard can have in a
/// method, because Envoy can change such a character and a framework can remove it.
#[must_use]
pub fn request_methods<'a>(
    method: &'a [u8],
    headers: impl IntoIterator<Item = (&'a str, &'a [u8])>,
) -> Vec<String> {
    const OVERRIDES: [&str; 3] = [
        "x-http-method-override",
        "x-http-method",
        "x-method-override",
    ];
    let overrides = headers.into_iter().filter(|(n, _)| OVERRIDES.contains(n));
    let mut methods = Vec::new();
    for value in std::iter::once(method).chain(overrides.map(|(_, value)| value)) {
        for item in value.split(|b| b", \t".contains(b)) {
            if !item.iter().all(|b| b.is_ascii_alphabetic() || *b == b'-') {
                return Vec::new();
            }
            if !item.is_empty() {
                methods.push(String::from_utf8_lossy(item).into_owned());
            }
        }
    }
    methods
}

/// Reports whether the L7 conditions of a guard match a request. `methods` is the
/// result of [`request_methods`]. `tools` has the names of the MCP tools that the
/// request calls, or `None` if the evaluator cannot know them. A condition matches
/// if its values are not known.
#[must_use]
pub fn guard_applies(guard: &SinkGuard, methods: &[String], tools: Option<&[String]>) -> bool {
    let method_matches = guard.http_methods.is_empty()
        || methods.is_empty()
        || methods.iter().any(|method| {
            let same = |m: &String| m.eq_ignore_ascii_case(method);
            guard.http_methods.iter().any(same)
        });
    let tool_matches = guard.mcp_tools.is_empty()
        || tools.is_none_or(|tools| {
            tools
                .iter()
                .any(|tool| guard.mcp_tools.iter().any(|glob| glob_matches(glob, tool)))
        });
    method_matches && tool_matches
}

/// Matches a pattern in which `*` stands for any text and `?` for one character.
fn glob_matches(pattern: &str, text: &str) -> bool {
    let (mut pattern, mut text) = (pattern.chars(), text.chars());
    // After a wrong match, the last `*` takes one more character.
    let mut retry = None;
    loop {
        let before = text.clone();
        match (pattern.next(), text.next()) {
            (None, None) => return true,
            (Some('*'), _) => {
                text = before;
                retry = Some((pattern.clone(), text.clone()));
            }
            (Some(p), Some(t)) if p == '?' || p == t => {}
            _ => {
                let Some((after_star, taken)) = &mut retry else {
                    return false;
                };
                if taken.next().is_none() {
                    return false;
                }
                pattern = after_star.clone();
                text = taken.clone();
            }
        }
    }
}

/// Reports whether each server decodes the body of a message as UTF-8 without a
/// content coding. Some servers use the `charset` of the content type, and with
/// UTF-7 they read different text in the same bytes. They do not read an unusual
/// or repeated header in the same way, so the result is then false. The names of the
/// headers are in lowercase.
#[must_use]
pub fn is_utf8<'a>(headers: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> bool {
    let (mut types, mut codings) = (0, 0);
    headers.into_iter().all(|(name, value)| match name {
        "content-type" => {
            types += 1;
            types == 1 && has_utf8_charset(value)
        }
        "content-encoding" => {
            codings += 1;
            codings == 1 && value.eq_ignore_ascii_case(b"identity")
        }
        _ => true,
    })
}

fn has_utf8_charset(content_type: &[u8]) -> bool {
    let value = String::from_utf8_lossy(content_type).to_ascii_lowercase();
    let is_usual = |c: char| c.is_ascii_alphanumeric() || " \t\"+-./:;=_".contains(c);
    let is_utf8 = |p: &str| matches!(p.trim(), "charset=utf-8" | "charset=\"utf-8\"");
    value.chars().all(is_usual)
        && match value.matches("charset").count() {
            0 => true,
            1 => value.split(';').any(is_utf8),
            _ => false,
        }
}

/// Returns the names of the tools that an MCP message or batch calls, or `None`
/// if the body is not a JSON-RPC message that all servers read in the same way.
/// `headers` are those of [`is_utf8`].
#[must_use]
pub fn mcp_tools<'a>(
    headers: impl IntoIterator<Item = (&'a str, &'a [u8])>,
    body: &[u8],
) -> Option<Vec<String>> {
    if !is_utf8(headers) {
        return None;
    }
    let messages: Vec<&RawValue> = match body.iter().find(|b| !b.is_ascii_whitespace())? {
        b'[' => serde_json::from_slice(body).ok()?,
        _ => vec![serde_json::from_slice(body).ok()?],
    };
    let mut tools = Vec::new();
    for message in messages {
        let [method, params] = members(message.get(), ["method", "params"]).ok()?;
        let method: Option<String> = serde_json::from_str(method.map_or("null", |m| m.1)).ok()?;
        let params = params.map(|m| m.1).filter(|value| *value != "null");
        if method.as_deref() == Some("tools/call") {
            let [name] = members(params?, ["name"]).ok()?;
            tools.push(serde_json::from_str(name?.1).ok()?);
        } else if let Some(params) = params {
            let [] = members(params, []).ok()?;
        }
    }
    Some(tools)
}

/// The names and the values of some members of a JSON object, as slices of its text.
pub type Members<'a, const N: usize> = [Option<(&'a str, &'a str)>; N];

/// Finds members of a JSON object by name. Some parsers ignore the case of
/// names, and parsers disagree about the second of two equal names. This
/// function thus ignores the case and fails if two names match.
///
/// # Errors
///
/// The text is not one JSON object, or two names match. The error can quote the text.
pub fn members<'a, const N: usize>(
    object: &'a str,
    names: [&str; N],
) -> serde_json::Result<Members<'a, N>> {
    struct Pick<'n, const N: usize>([&'n str; N]);

    impl<'de, const N: usize> Visitor<'de> for Pick<'_, N> {
        type Value = Members<'de, N>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut found = [None; N];
            while let Some((name, value)) = map.next_entry::<&RawValue, &RawValue>()? {
                let text: String = serde_json::from_str(name.get()).map_err(A::Error::custom)?;
                let same = |name: &&str| fold(name).eq(fold(&text));
                let Some(index) = self.0.iter().position(same) else {
                    continue;
                };
                if found[index].replace((name.get(), value.get())).is_some() {
                    return Err(A::Error::custom("a member is ambiguous"));
                }
            }
            Ok(found)
        }
    }

    let mut parser = serde_json::Deserializer::from_str(object);
    let found = parser.deserialize_map(Pick(names))?;
    parser.end()?;
    Ok(found)
}

// The two characters outside ASCII are equal to `s` and `k` in Unicode case folding.
fn fold(name: &str) -> impl Iterator<Item = char> {
    name.chars().map(|c| match c {
        '\u{17f}' => 's',
        '\u{212a}' => 'k',
        c => c.to_ascii_lowercase(),
    })
}

/// Returns the value of `x-laminar-declassifier-uri`: the endpoint of the
/// binding, or the Kubernetes API path of a binding without an endpoint.
#[must_use]
pub fn declassifier_uri(binding: &DeclassifierBinding) -> String {
    if !binding.endpoint.is_empty() {
        return binding.endpoint.clone();
    }
    format!(
        "/apis/laminar.yukiku.me/v1alpha1/namespaces/{}/declassifierbindings/{}",
        binding.namespace, binding.name
    )
}
