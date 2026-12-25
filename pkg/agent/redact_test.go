package agent

import (
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
)

func TestRedact(t *testing.T) {
	settings := &pb.Settings{ClusterDomain: "cluster.local", InternalCidrs: []string{"10.0.0.0/8", "fd00::/8", "invalid"}}
	const path = "/v1/payouts"
	tests := []struct {
		name, destination, path, method       string
		wantDestination, wantPath, wantMethod string
	}{
		{"data_in_dns_name", "4111111111111111.jane-doe.attacker-cdn.example", "", "", "*.attacker-cdn.example", "", ""},
		{"data_in_name_with_port", "Secret.attacker.com:443", path, "GET", "*.attacker.com:443", "", "GET"},
		{"multi_part_suffix", "secret.shop.co.jp", "", "", "*.shop.co.jp", "", ""},
		{"registered_domain", "attacker.com.", "", "", "attacker.com", "", ""},
		{"public_suffix_only", "co.jp", "", "", "*", "", ""},
		{"single_label", "secret", path, "", "*", "", ""},
		{"cluster_name", "ledger.finance.svc.cluster.local:8080", path + "?card=4111#x", "POST", "ledger.finance.svc.cluster.local:8080", path, "POST"},
		{"cluster_short_name", "ledger.finance.svc", path, "POST", "ledger.finance.svc", path, "POST"},
		{"cluster_domain_as_label", "secret.cluster.local.attacker.com", path, "", "*.attacker.com", "", ""},
		{"internal_address", "10.1.2.3:8080", path + "#secret", "GET", "10.1.2.3:8080", path, "GET"},
		{"internal_mapped_address", "[::ffff:10.1.2.3]:8080", path, "GET", "[::ffff:10.1.2.3]:8080", path, "GET"},
		{"external_address", "203.0.113.7:443", path + "?secret", "GET", "203.0.113.7:443", "", "GET"},
		{"external_ipv6_without_port", "2001:db8::1", path, "GET", "2001:db8::1", "", "GET"},
		{"data_in_zone", "[fe80::1%secret]:80", path, "GET", "[fe80::1]:80", "", "GET"},
		{"invalid_name", "secret data.attacker.com:443", path, "GET", "*:443", "", "GET"},
		{"long_name", strings.Repeat("a.", 200) + "com", "", "", "*", "", ""},
		{"no_destination", "", path, "GET", "", "", "GET"},
		{"data_in_method", "10.1.2.3:80", path, "SECRET", "10.1.2.3:80", path, "_OTHER"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := &pb.Event{Destination: tt.destination, Path: tt.path, Method: tt.method}
			redact(e, settings)
			if e.Destination != tt.wantDestination || e.Path != tt.wantPath || e.Method != tt.wantMethod {
				t.Errorf("redact(%q, %q, %q) = %q, %q, %q, want %q, %q, %q", tt.destination, tt.path, tt.method,
					e.Destination, e.Path, e.Method, tt.wantDestination, tt.wantPath, tt.wantMethod)
			}
		})
	}
}

// Each way out of the event log must get the redacted event.
func TestEventLogRedacts(t *testing.T) {
	l, err := newEventLog(t.Context(), "node-1", "test", prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	all := func(*pb.Event) bool { return true }
	_, live, stop := l.subscribe(0, true, all)
	defer stop()
	l.add(t.Context(), &pb.Event{Destination: "secret.attacker.com", Path: "/secret"})
	history, _, _ := l.subscribe(10, false, all)
	if len(history) != 1 {
		t.Fatalf("the history has %d events, want 1", len(history))
	}
	for name, e := range map[string]*pb.Event{"history": history[0], "subscriber": <-live} {
		if e.Destination != "*.attacker.com" || e.Path != "" || e.Node != "node-1" {
			t.Errorf("the %s has the event %v, want it redacted", name, e)
		}
	}
}
