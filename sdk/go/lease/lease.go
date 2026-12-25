// Package lease carries the lease of an inbound HTTP request to the outbound
// requests that the application sends for it.
//
// The wire proxy adds a lease to each inbound request of a pod that uses
// ContextLeaseScope. An outbound request without a lease carries the label of
// the full pod, which is the join of the labels of all requests.
package lease

import (
	"context"
	"net/http"
)

// Header is the HTTP header and the gRPC metadata key of a lease.
const Header = "x-rhodamine-lease"

type contextKey struct{}

// NewContext returns a context that carries a lease. An empty lease removes the
// lease of the parent.
func NewContext(ctx context.Context, lease string) context.Context {
	return context.WithValue(ctx, contextKey{}, lease)
}

// FromContext returns the lease of a context, or an empty string.
func FromContext(ctx context.Context) string {
	lease, _ := ctx.Value(contextKey{}).(string)
	return lease
}

// Middleware puts the lease of each inbound request into the request context.
func Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(NewContext(r.Context(), r.Header.Get(Header))))
	})
}

// Transport adds the lease of the request context to each outbound request.
type Transport struct {
	// Base sends the requests. If it is nil, http.DefaultTransport sends them.
	Base http.RoundTripper
}

// RoundTrip implements http.RoundTripper.
func (t Transport) RoundTrip(r *http.Request) (*http.Response, error) {
	if lease := FromContext(r.Context()); lease != "" {
		r = r.Clone(r.Context())
		r.Header.Set(Header, lease)
	}
	if t.Base == nil {
		return http.DefaultTransport.RoundTrip(r)
	}
	return t.Base.RoundTrip(r)
}
