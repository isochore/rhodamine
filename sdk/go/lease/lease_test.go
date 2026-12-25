package lease_test

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/isochore/rhodamine/sdk/go/lease"
)

// echo answers with the leases that a request has.
func echo(w http.ResponseWriter, r *http.Request) {
	_, _ = fmt.Fprint(w, r.Header.Values(lease.Header))
}

func get(t *testing.T, client *http.Client, r *http.Request) string {
	t.Helper()
	answer, err := client.Do(r)
	if err != nil {
		t.Error(err)
		return ""
	}
	defer func() { _ = answer.Body.Close() }()
	body, err := io.ReadAll(answer.Body)
	if err != nil {
		t.Error(err)
	}
	return string(body)
}

func TestConcurrentRequestsKeepTheirLeases(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(echo))
	defer upstream.Close()

	const requests = 64
	var together sync.WaitGroup
	together.Add(requests)
	client := &http.Client{Transport: lease.Transport{}}
	server := httptest.NewServer(lease.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		together.Done()
		together.Wait()
		out, err := http.NewRequestWithContext(r.Context(), http.MethodGet, upstream.URL, nil)
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = io.WriteString(w, get(t, client, out))
	})))
	defer server.Close()

	var wg sync.WaitGroup
	for i := range requests {
		wg.Go(func() {
			r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
			if err != nil {
				t.Error(err)
				return
			}
			want := "[]"
			if i != 0 {
				r.Header.Set(lease.Header, fmt.Sprintf("%032x", i))
				want = fmt.Sprintf("[%032x]", i)
			}
			if got := get(t, server.Client(), r); got != want {
				t.Errorf("request %d: upstream got leases %s, want %s", i, got, want)
			}
		})
	}
	wg.Wait()
}

func TestTransportReplacesTheLeaseAndKeepsTheRequest(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(echo))
	defer upstream.Close()
	r, err := http.NewRequestWithContext(lease.NewContext(t.Context(), "new"), http.MethodGet, upstream.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set(lease.Header, "old")
	if got := get(t, &http.Client{Transport: lease.Transport{Base: upstream.Client().Transport}}, r); got != "[new]" {
		t.Errorf("upstream got leases %s, want [new]", got)
	}
	if got := r.Header.Get(lease.Header); got != "old" {
		t.Errorf("the request of the caller has lease %q, want old", got)
	}
}
