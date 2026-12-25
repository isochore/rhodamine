package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/isochore/rhodamine/sdk/go/lease"
)

func TestQuoteSendsTheLease(t *testing.T) {
	prices := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Header.Get(lease.Header))
	}))
	defer prices.Close()

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	r.Header.Set(lease.Header, "a")
	w := httptest.NewRecorder()
	handler(prices.URL).ServeHTTP(w, r)
	if got := w.Body.String(); w.Code != http.StatusOK || got != "a" {
		t.Errorf("the price service got lease %q with status %d, want a and 200", got, w.Code)
	}
}

func TestGuideHasThisProgram(t *testing.T) {
	guide, err := os.ReadFile("../../../../docs/guides/context-leases.md")
	if err != nil {
		t.Fatal(err)
	}
	program, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(guide), string(program)) {
		t.Error("docs/guides/context-leases.md has a different version of main.go")
	}
}
