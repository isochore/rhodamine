# Context leases

By default, a pod has one label. After a server reads customer data for one request, each later request of the pod carries that label. `ContextLeaseScope` gives a label to each inbound HTTP request, so a server can process different data for different clients at the same time.

The application must cooperate: it must send the lease of an inbound request with each outbound request that it makes for it. The SDKs for Go, Python, and Rust do this.

## Select the scope

Use `ContextLeaseScope` if all of these statements are true:

* The pod is a server that processes more than one HTTP or gRPC request at the same time.
* The sensitive data arrives in HTTP requests, or in the responses to HTTP requests that carry a lease.
* You can change the application, or it already uses one of the SDKs.

Use `SandboxScope`, the default, for all other pods. It needs no change to the application.

> [!IMPORTANT]
> A server that reads sensitive data on a connection that is not HTTP gets no benefit from leases for that data. PostgreSQL is an example. Rhodamine cannot assign such data to one request, so all leases of the pod get its label. The label stays until the pod is deleted.

## What a lease is

For each inbound HTTP request, the wire proxy starts a lease and adds the header `x-rhodamine-lease` to the request. The value is a random number of 128 bits, in 32 hexadecimal characters. The proxy first removes all `x-rhodamine-*` headers that the client sent, so a client cannot select a lease.

1. The application receives the request with its lease.
2. The application sends an outbound request with the same header. The proxy finds the lease, uses its label for the guards and the envelope, and removes the header.
3. The label of the response joins the label of the lease. The next outbound request with this lease carries the higher label.
4. The lease ends when the response to the inbound request ends.

An outbound request has no valid lease in these conditions:

* The header is absent, or the request has more than one.
* The lease ended.
* The lease belongs to a different pod.

Such a request carries the label of the pod, which is the join of all leases, past and present, and of the direct input. If the application does not send a lease, its request thus gets an equal or higher label, and a guard can deny it.

## The label of a request

A request or a response in a lease carries the join of three labels:

| Part | Source |
| :--- | :--- |
| The label of the lease | The inbound request, and the responses to outbound requests that carried the lease |
| The high-water mark | The labels of all leases that were active at any time during this lease |
| The direct label of the pod | All input that Rhodamine cannot assign to a lease |

The high-water mark is necessary because requests in one process share memory. If request A is active while request B reads customer data, a fault in the application can copy that data into the response of A. Thus A also gets the label of B, and keeps it after B ends. A lease that starts later does not get it.

The high-water mark has a cost: leases separate only requests that do not overlap. If one request with sensitive data is always active, all requests get its label. A request that stays open for a long time, such as an event stream, collects the labels of all requests in that time.

The direct label contains the label of each of these inputs:

* the label of the pod at its start, from [Secrets and volumes](secrets-and-volumes.md)
* the files of annotated Secrets and volumes, from the first open
* DNS answers
* responses to requests without a lease, for example from a background task
* data on connections that are not HTTP
* TLS connections that the proxy does not read

### Isolated memory

If the runtime isolates the memory of each request, for example with one WebAssembly instance for each request, set `strictHeapIsolation: false`. Requests then do not get the high-water mark. The direct label still applies.

Rhodamine cannot check this statement about the runtime. If it is false, one request can send the data of a different request without its label.

## Configure a policy

This policy gives the compartment `CustomerPII` to the responses of the Service `customers`. After a lease receives such a response, the proxy denies its requests to the Service `prices`.

```yaml
apiVersion: rhodamine.isochore.github.io/v1alpha1
kind: FlowLatticePolicy
metadata:
  name: quotes
  namespace: prod
spec:
  granularityMode: ContextLeaseScope
  workloadSelector:
    matchLabels:
      app: quotes
  sources:
    - name: customers
      match:
        kubernetesService:
          name: customers
      applyLabel:
        secrecyTier: 192
        integrityTier: 192
        compartments: [CustomerPII]
  sinkGuards:
    - name: prices
      target:
        kubernetesService:
          name: prices
      bounds:
        maxSecrecyTier: 64
        minIntegrityTier: 0
```

`rhodaminectl policy lint` checks the policy and its dictionary:

```sh
rhodaminectl policy lint -f policy.yaml -f dictionary.yaml
```

If more than one policy selects a pod, the strictest granularity applies, in the order `SandboxScope`, `ContextLeaseScope`, `TaskScope`. The high-water mark applies unless each policy with `ContextLeaseScope` sets `strictHeapIsolation: false`.

In `ContextLeaseScope`, inbound connections from all clients go through the proxy. The application sees the address of its own pod as the client address. In a sandbox, it sees `169.254.77.1` or `fd77:6972::1`. For HTTP, the proxy adds the address of the client to `x-forwarded-for`.

An outbound TCP connection goes through the proxy if its destination has a source, a guard, or the default external label. Without the proxy, these connections fail, with [some exceptions](../concepts/policies.md#failure-mode). UDP to such a destination does not go through the proxy, except DNS. The guards then use the label of the pod, which has the labels of all leases.

## Use an SDK

Each example is a server that calls the Service `prices` for each inbound request. The tests of each SDK run its example.

Install the SDKs from the repository. The project does not publish them to PyPI or crates.io, so do not install a package with the same name from there.

### Go

```sh
go get github.com/isochore/rhodamine/sdk/go
```

```go
// Command quote answers each request with the prices of a second service.
package main

import (
	"io"
	"log"
	"net/http"
	"time"

	"github.com/isochore/rhodamine/sdk/go/lease"
)

func handler(prices string) http.Handler {
	client := &http.Client{Transport: lease.Transport{}, Timeout: 10 * time.Second}
	return lease.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out, err := http.NewRequestWithContext(r.Context(), http.MethodGet, prices, nil)
		if err != nil {
			http.Error(w, "the address of the price service is not valid", http.StatusInternalServerError)
			return
		}
		answer, err := client.Do(out)
		if err != nil {
			http.Error(w, "the price service does not answer", http.StatusBadGateway)
			return
		}
		defer func() { _ = answer.Body.Close() }()
		w.WriteHeader(answer.StatusCode)
		if _, err := io.Copy(w, answer.Body); err != nil {
			log.Print(err)
		}
	}))
}

func main() {
	server := &http.Server{
		Addr:              ":8080",
		Handler:           handler("http://prices:8080/"),
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Fatal(server.ListenAndServe())
}
```

Make each outbound request with the context of the inbound request, or with a context that you made from it. A request with `context.Background()` has no lease.

The package `grpclease` has interceptors for gRPC:

```go
server := grpc.NewServer(
	grpc.ChainUnaryInterceptor(grpclease.UnaryServerInterceptor),
	grpc.ChainStreamInterceptor(grpclease.StreamServerInterceptor),
)
conn, err := grpc.NewClient(address,
	grpc.WithTransportCredentials(insecure.NewCredentials()),
	grpc.WithChainUnaryInterceptor(grpclease.UnaryClientInterceptor),
	grpc.WithChainStreamInterceptor(grpclease.StreamClientInterceptor),
)
```

`lease` and `grpclease` use the same context value. An HTTP handler can thus call a gRPC service, and a gRPC handler can send an HTTP request.

### Python

The package needs Python 3.10 or later. It has no dependencies. The extras `httpx` and `requests` install the related client.

```sh
pip install 'rhodamine-sdk[httpx] @ git+https://github.com/isochore/rhodamine#subdirectory=sdk/python'
```

This example also needs Starlette. `ASGIMiddleware` accepts each ASGI application.

```python
"""Answers each request with the prices of a second service."""

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from rhodamine_sdk import ASGIMiddleware
from rhodamine_sdk.httpx import add_lease_async

PRICES = "http://prices:8080/"
client = httpx.AsyncClient(event_hooks={"request": [add_lease_async]})


async def quote(request: Request) -> Response:
    answer = await client.get(PRICES)
    return Response(answer.content, answer.status_code)


app = ASGIMiddleware(Starlette(routes=[Route("/", quote)]))
```

| Interface | Function |
| :--- | :--- |
| `rhodamine_sdk.ASGIMiddleware` | Keeps the lease of each request of an ASGI application |
| `rhodamine_sdk.WSGIMiddleware` | Keeps the lease of each request of a WSGI application |
| `rhodamine_sdk.httpx.add_lease_async` | Request hook for `httpx.AsyncClient` |
| `rhodamine_sdk.httpx.add_lease` | Request hook for `httpx.Client` |
| `rhodamine_sdk.requests.LeaseAdapter` | Adapter for `requests.Session`. Mount it for `http://`, and for `https://` if necessary. |
| `rhodamine_sdk.current_lease()` | The lease for other clients. Send it in the header `rhodamine_sdk.HEADER`. |

The lease is in a `contextvars.ContextVar`. `asyncio.create_task` and `asyncio.to_thread` copy it. `loop.run_in_executor` does not copy it, so give it `contextvars.copy_context().run`. A new `threading.Thread` also does not copy it, except in a free-threaded build of Python.

### Rust

The crate has middleware for `tower` services, such as `axum` and `tonic` servers.

```sh
cargo add rhodamine-sdk --git https://github.com/isochore/rhodamine
```

```rust
//! Answers each request with the prices of a second service.

use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode, Uri};
use axum::response::Response;
use axum::{Router, routing::get};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::TokioExecutor;
use rhodamine_sdk::{LeaseLayer, with_lease};

type Prices = (Client<HttpConnector, Body>, Uri);

async fn quote(State((client, prices)): State<Prices>) -> Result<Response, StatusCode> {
    let mut request = Request::new(Body::empty());
    *request.uri_mut() = prices;
    let answer = client
        .request(with_lease(request))
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(answer.map(Body::new))
}

pub fn app(prices: Uri) -> Router {
    Router::new()
        .route("/", get(quote))
        .layer(LeaseLayer)
        .with_state((Client::builder(TokioExecutor::new()).build_http(), prices))
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = app(Uri::from_static("http://prices:8080/"));
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await?;
    axum::serve(listener, app).await
}
```

`with_lease` accepts each `http::Request`. For other clients, send the header `LEASE_HEADER` with the value of `current_lease()`.

The lease is in a task-local value, and `tokio::spawn` does not copy it. Give the lease to a new task with `scope`:

```rust
tokio::spawn(rhodamine_sdk::scope(rhodamine_sdk::current_lease(), work()));
```

### Other languages

Read the header `x-rhodamine-lease` of the inbound request, and send it with the same value in each outbound request for that inbound request. The gRPC metadata key has the same name.

## Limits

### Memory that stays after a request

A process can keep data after a lease ends, for example in a global cache. A later lease does not get the label of that data. Do not keep sensitive data in process memory between requests. If the application needs this, use `SandboxScope`.

### Attacks on the process

For the same reason, `ContextLeaseScope` does not contain an attacker who controls the process. Such an attacker can keep the data of one request and send it with the lease of a later request. Use `SandboxScope` for a pod that runs code or tools that you do not trust, such as an agent sandbox.

### Work after the response

A lease ends with its response. Work that continues after that has no lease, and carries the label of the pod.

### Background tasks

A background task has no lease. If it reads sensitive data, that label goes into the direct label, and thus into each request.

### TLS of the application

The proxy can use a lease only if it can read the HTTP request. If the application starts TLS, the connection carries the label of the pod. Send plain HTTP to the proxy, and select `Originate` in the policy, or select `Intercept`. See [TLS interception](tls-interception.md). If the application ends TLS for inbound connections, the proxy cannot add a lease to its requests.

## Related documents

* [Labels](../concepts/labels.md)
* [Policies](../concepts/policies.md)
* [Gateways](gateways.md)
