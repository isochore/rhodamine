//! Label algebra, declassification clamp, signed envelope, and L7 conditions of
//! guards. `docs/concepts/lattice.md` gives the theory. The Go package
//! `pkg/lattice` is the same code, and `test/vectors` keeps the two equal.
#![warn(missing_docs)]

mod envelope;
mod json;
mod label;
mod signature;
mod sink;
mod verifier;

pub use envelope::{
    FLOW_HEADER, decode_header, encode_header, http_binding, message_binding, response_binding,
    seal, sign,
};
pub use json::{JsonFields, Scan};
pub use label::{Guard, Label, OutOfRange, Transform, declassify};
pub use signature::VerifyingKey;
pub use sink::{
    Members, declassifier_uri, guard_applies, has_prefix, is_identity, is_json, is_reserved,
    is_utf8, mcp_tools, members, request_methods, same_header,
};
pub use verifier::{CLOCK_SKEW_MS, ConfigError, NonceCache, ReplayId, Verifier, VerifyError};

/// Generated types of `api/proto/v1alpha1`.
#[allow(missing_docs, clippy::all)]
pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/rhodamine.v1alpha1.rs"));

    impl std::fmt::Debug for Credential {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Credential")
                .field("header", &self.header)
                .field("names", &self.names)
                .finish_non_exhaustive()
        }
    }
}
