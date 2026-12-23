# Lease SDK for Rust

In `ContextLeaseScope`, the wire proxy adds the header `x-laminar-lease` to each inbound request. The application must send the same lease with each outbound request that it makes for that inbound request. This crate does that for `tower` services, such as `axum` and `tonic` servers and `hyper-util` clients.

If an outbound request has no lease, it carries the label of the full pod. That label is the join of the labels of all requests, so a sink can reject the request.

## Example

This server calls a second service for each inbound request.

```rust,no_run
use axum::{Router, body::Body, extract::State, http::{Request, StatusCode}, response::Response, routing::get};
use hyper_util::{client::legacy::{Client, connect::HttpConnector}, rt::TokioExecutor};
use laminar_sdk::{LeaseLayer, with_lease};

type Prices = Client<HttpConnector, Body>;

async fn quote(State(prices): State<Prices>) -> Result<Response, StatusCode> {
    let request = Request::get("http://prices.prod:8080/v1/today")
        .body(Body::empty())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let answer = prices.request(with_lease(request)).await.map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(answer.map(Body::new))
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new()
        .route("/quote", get(quote))
        .layer(LeaseLayer)
        .with_state(Client::builder(TokioExecutor::new()).build_http());
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await?;
    axum::serve(listener, app).await
}
```

## Clients

`with_lease` accepts each `http::Request`. For a `tower` client, such as a `tonic` channel, use it as a layer:

```rust,ignore
let channel = tower::ServiceBuilder::new().map_request(laminar_sdk::with_lease).service(channel);
```

For other clients, such as `reqwest`, send the header `LEASE_HEADER` with the value of `current_lease()`.

## Tasks

The lease is in a task-local value, and `tokio::spawn` does not copy it. Use `scope` for a new task:

```rust,ignore
tokio::spawn(laminar_sdk::scope(laminar_sdk::current_lease(), work()));
```

The proxy accepts a lease until the inbound request ends. Work that continues after the response carries the label of the pod.
