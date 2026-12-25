//! Node proxy: L7 policy, label transport, DNS, and envelope signing.

pub mod cloudevents;
pub mod dns;
pub mod intercept;
pub mod jsonrpc;
pub mod kafka;
pub mod nats;
pub mod policy;
pub mod receipt;
pub mod sync;

// These modules need the sockets, the namespaces, and the eBPF maps of Linux.
#[cfg(target_os = "linux")]
pub mod config;
#[cfg(target_os = "linux")]
pub mod credential;
#[cfg(target_os = "linux")]
pub mod declassify;
#[cfg(target_os = "linux")]
pub mod inbound;
#[cfg(target_os = "linux")]
pub mod keys;
#[cfg(target_os = "linux")]
pub mod lease;
#[cfg(target_os = "linux")]
pub mod maps;
#[cfg(target_os = "linux")]
pub mod messages;
#[cfg(target_os = "linux")]
pub mod metrics;
#[cfg(target_os = "linux")]
pub mod names;
#[cfg(target_os = "linux")]
pub mod netns;
#[cfg(target_os = "linux")]
pub mod node;
#[cfg(target_os = "linux")]
pub mod outbound;
#[cfg(target_os = "linux")]
pub mod pod;
#[cfg(target_os = "linux")]
pub mod relay;
#[cfg(target_os = "linux")]
pub mod tls;
#[cfg(target_os = "linux")]
pub mod tunnel;
#[cfg(target_os = "linux")]
pub mod web;

/// Generated gRPC client of the agent.
pub mod rpc {
    #![allow(clippy::all, missing_docs)]
    tonic::include_proto!("rhodamine.v1alpha1");
}
