# Lease SDK for Go

In `ContextLeaseScope`, the wire proxy adds the header `x-laminar-lease` to each inbound request. The application must send the same lease with each outbound request that it makes for that inbound request. This module does that for `net/http` and gRPC.

If an outbound request has no lease, it carries the label of the full pod. That label is the join of the labels of all requests, so a sink can reject the request.

```sh
go get github.com/isoyuki/laminar/sdk/go
```

The package `lease` has no dependency. The package `grpclease` needs gRPC.

## Example

This server calls a second service for each inbound request.

```go
package main

import (
	"io"
	"log"
	"net/http"
	"time"

	"github.com/isoyuki/laminar/sdk/go/lease"
)

var client = &http.Client{Transport: lease.Transport{}, Timeout: 10 * time.Second}

func quote(w http.ResponseWriter, r *http.Request) {
	out, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://prices.prod:8080/v1/today", nil)
	if err != nil {
		http.Error(w, "cannot make the request", http.StatusInternalServerError)
		return
	}
	answer, err := client.Do(out)
	if err != nil {
		http.Error(w, "the price service does not answer", http.StatusBadGateway)
		return
	}
	defer answer.Body.Close()
	w.WriteHeader(answer.StatusCode)
	if _, err := io.Copy(w, answer.Body); err != nil {
		log.Print(err)
	}
}

func main() {
	server := &http.Server{
		Addr:              ":8080",
		Handler:           lease.Middleware(http.HandlerFunc(quote)),
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Fatal(server.ListenAndServe())
}
```

Make each outbound request with the context of the inbound request, or with a context that you made from it. A request with `context.Background()` has no lease.

## gRPC

```go
server := grpc.NewServer(
	grpc.ChainUnaryInterceptor(grpclease.UnaryServerInterceptor),
	grpc.ChainStreamInterceptor(grpclease.StreamServerInterceptor),
)
conn, err := grpc.NewClient(target,
	grpc.WithTransportCredentials(credentials),
	grpc.WithChainUnaryInterceptor(grpclease.UnaryClientInterceptor),
	grpc.WithChainStreamInterceptor(grpclease.StreamClientInterceptor),
)
```

HTTP and gRPC use the same context value. An HTTP handler can thus call a gRPC service, and a gRPC handler can send an HTTP request.

## Limits

The proxy accepts a lease until the inbound request ends. Work that continues after the response carries the label of the pod.
