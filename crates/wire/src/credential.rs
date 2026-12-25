//! Credentials that the proxy sets, and the credentials that an application sends.

use std::sync::Arc;

use http::StatusCode;
use http::header::{HeaderMap, HeaderName, HeaderValue, SEC_WEBSOCKET_PROTOCOL};
use lattice::proto;
use percent_encoding::percent_decode_str;

use crate::policy::Sink;
use crate::web::{self, Problem};

/// A header with a secret value.
#[derive(Debug)]
pub struct Credential {
    header: HeaderName,
    value: HeaderValue,
    names: Vec<String>,
}

impl Credential {
    /// Reads a resource. The error does not have the value.
    pub fn new(from: &proto::Credential) -> Result<Self, &'static str> {
        let header = from.header.parse();
        let value = HeaderValue::from_str(&from.value);
        let (Ok(header), Ok(mut value)) = (header, value) else {
            return Err("the credential is not a valid header");
        };
        // The debug text then hides the value, and HTTP/2 does not keep it in its table.
        value.set_sensitive(true);
        Ok(Self {
            header,
            value,
            names: from.names.clone(),
        })
    }

    /// Removes the header, and each other header that a server could use as an identity.
    pub fn remove(&self, headers: &mut HeaderMap) {
        web::remove_headers(headers, |name| {
            lattice::is_identity(name) || lattice::same_header(name, self.header.as_str())
        });
        // The application can offer a key as the name of a protocol.
        let offers = headers.get_all(SEC_WEBSOCKET_PROTOCOL).iter();
        let offers = offers.map(|value| String::from_utf8_lossy(value.as_bytes()));
        let offers = Vec::from_iter(offers).join(",");
        let kept = offers.split(',').map(str::trim);
        let kept =
            Vec::from_iter(kept.filter(|item| !item.is_empty() && !lattice::is_identity(item)));
        headers.remove(SEC_WEBSOCKET_PROTOCOL);
        if !kept.is_empty()
            && let Ok(value) = kept.join(", ").try_into()
        {
            headers.insert(SEC_WEBSOCKET_PROTOCOL, value);
        }
    }

    /// Replaces each credential in the headers with this one.
    pub fn set(&self, headers: &mut HeaderMap) {
        self.remove(headers);
        headers.insert(self.header.clone(), self.value.clone());
    }
}

/// Selects the credential for a request to `host`. `guards` are the guards for this host, and `find`
/// gives the credential of a guard.
pub fn select<'a>(
    guards: impl Iterator<Item = &'a Arc<Sink>>,
    host: &str,
    find: impl Fn(&str) -> Option<Arc<Credential>>,
) -> Result<Option<Arc<Credential>>, Problem> {
    let mut selected: Option<Arc<Credential>> = None;
    for guard in guards {
        let problem = |detail| Problem {
            guards: vec![guard.guard.name.clone()],
            ..Problem::new(StatusCode::SERVICE_UNAVAILABLE, detail)
        };
        // A new policy set and its credential do not arrive at the same time.
        let found = find(&guard.guard.name)
            .filter(|c| c.names.iter().any(|name| name == host))
            .ok_or_else(|| problem("the credential of a guard is not available"))?;
        if let Some(other) = &selected
            && (&other.header, &other.value) != (&found.header, &found.value)
        {
            return Err(problem("two guards have different credentials"));
        }
        selected = Some(found);
    }
    Ok(selected)
}

/// Reports whether a query has a parameter that a server could use as an identity. Some servers also
/// use `;` between the parameters.
pub fn is_in_query(query: &str) -> bool {
    query.split(['&', ';']).any(|parameter| {
        let name = parameter.split('=').next().unwrap_or_default();
        lattice::is_identity(&percent_decode_str(name).decode_utf8_lossy())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn credential() -> Credential {
        let from = proto::Credential {
            header: "x-model".into(),
            value: "s3cret".into(),
            names: vec!["api.test".into()],
        };
        Credential::new(&from).unwrap()
    }

    #[test]
    fn names_of_parameters() {
        for (query, want) in [
            ("a=key&b=token", false),
            ("a=1&%6bey=2", true),
            ("api_%E2%84%AAey=1", true),
            ("a=1;key=2", true),
            ("key", true),
            ("api+key=1", true),
            ("%ff%00key=1", true),
        ] {
            assert_eq!(is_in_query(query), want, "{query}");
        }
    }

    #[test]
    fn credential_replaces_those_of_the_application() {
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("x-model", "own"),
            ("x_model", "own"),
            ("authorization", "own"),
            ("accept", "a"),
            ("sec-websocket-protocol", "realtime, api-key.own"),
            ("sec-websocket-protocol", "Bearer.own,other"),
        ] {
            headers.append(name, value.parse().unwrap());
        }
        credential().set(&mut headers);
        let mut got = Vec::from_iter(web::pairs(&headers));
        got.sort_unstable();
        let want: [(&str, &[u8]); 3] = [
            ("accept", b"a"),
            ("sec-websocket-protocol", b"realtime, other"),
            ("x-model", b"s3cret"),
        ];
        assert_eq!(got, want);
        assert!(!format!("{headers:?} {:?}", credential()).contains("s3cret"));
    }

    #[test]
    fn error_does_not_have_the_value() {
        let from = proto::Credential {
            header: "x-model".into(),
            value: "s3cret\n".into(),
            ..Default::default()
        };
        assert!(!Credential::new(&from).unwrap_err().contains("s3cret"));
    }
}
