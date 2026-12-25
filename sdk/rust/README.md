# Lease SDK for Rust

In `ContextLeaseScope`, the Rhodamine wire proxy adds the header `x-rhodamine-lease` to each inbound request. This crate sends the same lease with each outbound request that your service makes for that request. It works with `tower` services, such as `axum` and `tonic` servers.

```sh
cargo add rhodamine-sdk --git https://github.com/isochore/rhodamine
```

```rust
use rhodamine_sdk::{LeaseLayer, with_lease};

let app = axum::Router::<()>::new().layer(LeaseLayer);
// In a handler:
let request = with_lease(http::Request::new(()));
```

The [guide to context leases](https://github.com/isochore/rhodamine/blob/main/docs/guides/context-leases.md) has a full server, the rule for new tasks, and the limits.
