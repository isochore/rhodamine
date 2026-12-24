use alloc::{format, string::String, vec, vec::Vec};
use core::fmt;

use serde::de::{Deserializer, Error, MapAccess, Visitor};
use serde_json::value::RawValue;

use crate::proto::{DeclassifierBinding, SinkGuard};

/// Reports whether the L7 conditions of a guard match a request. `tools` has the
/// names of the MCP tools that the request calls. It is `None` if the evaluator
/// cannot know them, and then the condition matches.
#[must_use]
pub fn guard_applies(guard: &SinkGuard, method: &str, tools: Option<&[String]>) -> bool {
    let method_matches = guard.http_methods.is_empty()
        || guard
            .http_methods
            .iter()
            .any(|m| m.eq_ignore_ascii_case(method));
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

/// Returns the names of the tools that an MCP message or batch calls, or `None`
/// if the body is not a JSON-RPC message that all parsers read in the same way.
#[must_use]
pub fn mcp_tools(body: &[u8]) -> Option<Vec<String>> {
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
