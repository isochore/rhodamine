# Lease SDK for Go

In `ContextLeaseScope`, the Rhodamine wire proxy adds the header `x-rhodamine-lease` to each inbound request. This module sends the same lease with each outbound request that your handler makes for that request. It works with `net/http` and gRPC.

```sh
go get github.com/isochore/rhodamine/sdk/go
```

```go
client := &http.Client{Transport: lease.Transport{}}
handler = lease.Middleware(handler)
```

Make each outbound request with the context of the inbound request.

The [guide to context leases](https://github.com/isochore/rhodamine/blob/main/docs/guides/context-leases.md) has a full server, the gRPC interceptors, and the limits.
