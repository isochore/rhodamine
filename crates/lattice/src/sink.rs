use std::fmt;

use serde::de::{Deserializer, Error, MapAccess, Visitor};
use serde_json::value::RawValue;

use crate::proto::{DeclassifierBinding, SinkGuard};

/// Reports whether some server reads the name of a header as one that starts with
/// `prefix`. A server that makes a variable from the name, as CGI does, reads `_` as
/// `-`. Some servers do this with each character that is not a letter or a digit.
/// The names are in lowercase.
#[must_use]
pub fn has_prefix(name: &str, prefix: &str) -> bool {
    let same = |(n, p): (u8, u8)| n == p || p == b'-' && !n.is_ascii_alphanumeric();
    name.len() >= prefix.len() && name.bytes().zip(prefix.bytes()).all(same)
}

/// Reports whether some server reads the two names of a header, in lowercase, as the
/// same name.
#[must_use]
pub fn same_header(name: &str, other: &str) -> bool {
    name.len() == other.len() && has_prefix(name, other)
}

/// Reports whether only Rhodamine can set the header with this name, in lowercase.
#[must_use]
pub fn is_reserved(name: &str) -> bool {
    has_prefix(name, "x-rhodamine-")
}

/// Reports whether a server could use the header or the query parameter with this name
/// as an identity. The words of the name decide, because no list has the names of all
/// servers. A word can also have more than one part, as in `apikey`.
#[must_use]
pub fn is_identity(name: &str) -> bool {
    const ENDS: [&str; 15] = [
        "auth",
        "authentication",
        "authorization",
        "bearer",
        "cookie",
        "credential",
        "credentials",
        "jwt",
        "passphrase",
        "passwd",
        "password",
        "pwd",
        "secret",
        "sig",
        "signature",
    ];
    const KEYS: [&str; 11] = [
        "access",
        "account",
        "api",
        "app",
        "auth",
        "client",
        "license",
        "private",
        "secret",
        "shared",
        "subscription",
    ];
    // These tokens select a part of a list.
    const LISTS: [&str; 6] = ["continuation", "delta", "next", "page", "skip", "sync"];
    let has_end = |word: &str, ends: &[&str]| ends.iter().any(|end| word.ends_with(end));
    let mut split = String::new();
    for c in name.chars() {
        if c.is_uppercase() && !split.ends_with(char::is_uppercase) {
            split.push('-');
        }
        split.push(c);
    }
    // Some servers ignore the case, so a capital letter can also be in a word.
    [name, &split].into_iter().any(|name| {
        let name: String = name.chars().map(fold_case).collect();
        let mut before = "";
        name.split(|c: char| !c.is_ascii_lowercase())
            .filter(|word| !word.is_empty())
            .any(|word| {
                let owner = std::mem::replace(&mut before, word);
                match (word.strip_suffix("key"), word.strip_suffix("token")) {
                    (Some(""), _) => !matches!(owner, "idempotency" | "websocket"),
                    (Some(rest), _) => has_end(rest, &KEYS),
                    (_, Some("")) => !has_end(owner, &LISTS),
                    (_, Some(rest)) => !has_end(rest, &LISTS),
                    _ => has_end(word, &ENDS),
                }
            })
    })
}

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
    let is_override = |n: &str| OVERRIDES.iter().any(|o| same_header(n, o));
    let overrides = headers.into_iter().filter(|(n, _)| is_override(n));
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

/// Reports whether the L7 conditions of a guard, except `jsonFields`, match a request.
/// `methods` is the result of [`request_methods`]. `tools` has the names of the MCP
/// tools that the request calls, or `None` if the evaluator cannot know them. A
/// condition matches if its values are not known.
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
    headers.into_iter().all(|(name, value)| {
        if same_header(name, "content-type") {
            types += 1;
            types == 1 && has_utf8_charset(value)
        } else if same_header(name, "content-encoding") {
            codings += 1;
            codings == 1 && value.eq_ignore_ascii_case(b"identity")
        } else {
            true
        }
    })
}

/// Reports whether each server reads the body of a message as JSON in UTF-8. A server
/// can find different members in a form with the same bytes. `headers` are those of
/// [`is_utf8`].
#[must_use]
pub fn is_json<'a>(headers: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> bool {
    let mut has_type = false;
    let headers = headers.into_iter().inspect(|(name, value)| {
        let essence = value.split(|b| *b == b';').next().unwrap_or(value);
        has_type |= same_header(name, "content-type")
            && essence
                .trim_ascii()
                .eq_ignore_ascii_case(b"application/json");
    });
    is_utf8(headers) && has_type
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
        if method.as_ref().is_some_and(|method| method.contains('\0')) {
            return None;
        }
        let params = params.map(|m| m.1).filter(|value| *value != "null");
        if method.as_deref() == Some("tools/call") {
            let [name] = members(params?, ["name"]).ok()?;
            let name: String = serde_json::from_str(name?.1).ok()?;
            if name.contains('\0') {
                return None;
            }
            tools.push(name);
        } else if let Some(params) = params {
            let [] = members(params, []).ok()?;
        }
    }
    Some(tools)
}

/// The names and the values of some members of a JSON object, as slices of its text.
pub type Members<'a, const N: usize> = [Option<(&'a str, &'a str)>; N];

/// Finds members of a JSON object by name. Some parsers ignore the case and the
/// separators of names, and parsers disagree about the second of two equal names.
/// This function thus ignores both and fails if two names match. It also fails if a name
/// matches only before a NUL, because a server with strings of C does not read the rest.
/// It does not find `meta` as `_meta`, because one object can have both.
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
                let start = text.split('\0').next().unwrap_or_default();
                let same = |name: &&str| {
                    fold(name).eq(fold(start)) && (!name.starts_with('_') || start.starts_with('_'))
                };
                let Some(index) = self.0.iter().position(same) else {
                    continue;
                };
                let other = found[index].replace((name.get(), value.get()));
                if other.is_some() || start.len() < text.len() {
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

/// Returns one form for all names that some parser reads as the same name.
pub(crate) fn fold(name: &str) -> impl Iterator<Item = char> {
    name.chars().filter_map(fold_letter)
}

/// Returns `None` for a separator. For example, encoding/json/v2 of Go can ignore `_` and
/// `-`, and fastjson2 of Java also spaces.
pub(crate) fn fold_letter(c: char) -> Option<char> {
    (!matches!(c, '_' | '-' | ' ')).then(|| fold_case(c))
}

/// The letters outside ASCII are equal to these letters in Unicode case folding, or in
/// `String.equalsIgnoreCase` of Java.
pub(crate) fn fold_case(c: char) -> char {
    match c {
        '\u{130}' | '\u{131}' => 'i',
        '\u{17f}' => 's',
        '\u{212a}' => 'k',
        c => c.to_ascii_lowercase(),
    }
}

/// Returns the value of `x-rhodamine-declassifier-uri`: the endpoint of the
/// binding, or the Kubernetes API path of a binding without an endpoint.
#[must_use]
pub fn declassifier_uri(binding: &DeclassifierBinding) -> String {
    if !binding.endpoint.is_empty() {
        return binding.endpoint.clone();
    }
    format!(
        "/apis/rhodamine.isochore.github.io/v1alpha1/namespaces/{}/declassifierbindings/{}",
        binding.namespace, binding.name
    )
}
