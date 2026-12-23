//! Proxy-wasm filter that verifies envelopes and applies sink guards in Envoy.
//!
//! The filter reads its bundle from the enforcer at regular intervals. It
//! answers 503 until the first bundle arrives. The variable `ENFORCER_TOKEN` in
//! the environment of the VM has the bearer token for the enforcer. See
//! [`gateway::Config`] for the plugin configuration. All workers of an Envoy
//! process share the replay cache.

#[cfg(target_arch = "wasm32")]
mod filter;
pub mod gateway;
pub mod nonces;
