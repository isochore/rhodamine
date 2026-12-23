use alloc::{boxed::Box, format, string::String, vec, vec::Vec};
use core::fmt;

use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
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
    let messages: Vec<Members> = match body.iter().find(|b| !b.is_ascii_whitespace())? {
        b'[' => serde_json::from_slice(body).ok()?,
        _ => vec![serde_json::from_slice(body).ok()?],
    };
    let mut tools = Vec::new();
    for message in &messages {
        let method: Option<String> = message.get("METHOD").ok()?;
        let params: Option<Members> = message.get("PARAMS").ok()?;
        if method.as_deref() == Some("tools/call") {
            tools.push(params?.get("NAME").ok()??);
        }
    }
    Some(tools)
}

/// The members of a JSON object. Some servers ignore the case of names, and
/// parsers disagree about the second of two equal names. A lookup thus ignores
/// the case and fails if two names match.
struct Members(Vec<(String, Box<RawValue>)>);

impl Members {
    fn get<T: serde::de::DeserializeOwned>(&self, upper_name: &str) -> Result<Option<T>, ()> {
        let mut found = self.0.iter().filter(|(name, _)| {
            name.chars()
                .flat_map(char::to_uppercase)
                .eq(upper_name.chars())
        });
        match (found.next(), found.next()) {
            (None, _) => Ok(None),
            (Some((_, value)), None) => {
                serde_json::from_str::<Option<T>>(value.get()).map_err(|_| ())
            }
            _ => Err(()),
        }
    }
}

impl<'de> Deserialize<'de> for Members {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Collect;
        impl<'de> Visitor<'de> for Collect {
            type Value = Members;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Members, A::Error> {
                let mut members = Vec::new();
                while let Some(member) = map.next_entry()? {
                    members.push(member);
                }
                Ok(Members(members))
            }
        }
        deserializer.deserialize_map(Collect)
    }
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
