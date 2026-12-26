//go:build linux

package agent

import (
	"errors"
	"maps"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/prometheus/common/expfmt"
	"golang.org/x/sys/unix"

	"github.com/isochore/rhodamine/pkg/datapath"
)

// Each policy set keeps the dictionary of the time when the agent wrote it.
func TestCurrentBits(t *testing.T) {
	resource := &pb.Resource{}
	r := registry{
		dictionary: &pb.Dictionary{Bits: map[string]uint32{"PII": 1, "Same": 3, "New": 0}},
		policies: map[string]*policy{
			"old":     {id: 1, resource: resource, bits: map[string]uint32{"PII": 0, "Same": 3, "Gone": 1}},
			"current": {id: 2, resource: resource, bits: map[string]uint32{"PII": 1, "Same": 3, "New": 0}},
			"orphan":  {id: 3},
		},
	}
	for id, want := range map[uint32]map[uint32]uint32{1: {0: 1, 3: 3}, 2: nil, 3: nil} {
		if got := r.currentBits(id); !maps.Equal(got, want) {
			t.Errorf("currentBits(%d) = %v, want %v", id, got, want)
		}
	}
}

func TestEventMetrics(t *testing.T) {
	reg := prometheus.NewRegistry()
	if _, err := newEventLog(t.Context(), "node-a", "test", reg); err != nil {
		t.Fatal(err)
	}
	if got, want := testutil.CollectAndCount(reg, "rhodamine_events_total"), 2*len(pb.Event_Kind_name); got != want {
		t.Errorf("rhodamine_events_total has %d combinations before the first event, want %d", got, want)
	}
	lost := func(err error) string {
		b, collectErr := testutil.CollectAndFormat(lostEvents(func() (uint64, error) { return 3, err }), expfmt.TypeTextPlain, "rhodamine_events_lost_total")
		if collectErr != nil {
			return "error"
		}
		return string(b)
	}
	if got := lost(nil); !strings.Contains(got, "\nrhodamine_events_lost_total 3\n") {
		t.Errorf("the lost events are %q, want 3", got)
	}
	if got := lost(errors.New("no map")); got != "error" {
		t.Errorf("the lost events are %q without the map, want an error", got)
	}
	skipped, err := testutil.CollectAndFormat(skippedRuns(func() (map[string]uint64, error) {
		return map[string]uint64{"file_open": 4}, nil
	}), expfmt.TypeTextPlain, "rhodamine_program_runs_skipped_total")
	if want := "\nrhodamine_program_runs_skipped_total{program=\"file_open\"} 4\n"; err != nil || !strings.Contains(string(skipped), want) {
		t.Errorf("the skipped runs are %q, %v, want %q", skipped, err, want)
	}
}

func TestEventReason(t *testing.T) {
	for want, test := range map[string]struct {
		in    datapath.Event
		skips bool
	}{
		"a kernel key":          {in: datapath.Event{Kind: datapath.EventKey}},
		"a volume with a guard": {in: datapath.Event{Kind: datapath.EventUnixStream}},
		"the kernel can skip":   {in: datapath.Event{Kind: datapath.EventUnixStream}, skips: true},
		"fragments":             {in: datapath.Event{Kind: datapath.EventViolation, Protocol: unix.IPPROTO_FRAGMENT}},
	} {
		a := &Agent{caps: datapath.Capabilities{SkipsTracing: test.skips}}
		test.in.Blocked = true
		e := a.kernelEvent(test.in)
		if e.Kind != pb.Event_KIND_VIOLATION || !e.Blocked || !strings.Contains(e.Reason, want) {
			t.Errorf("the event is %v, want a blocked violation with the reason %q", e, want)
		}
	}
}

func TestRuleNamesOfDenial(t *testing.T) {
	rule := &pb.Rule{Sources: []string{"source"}, SinkGuards: []*pb.SinkGuard{
		{Name: "egress", Bounds: lattice.Guard{MaxSecrecy: 64, AllowedCompartments: math.MaxUint64}.Proto()},
		{Name: "api", Bounds: lattice.Unguarded.Proto(), CredentialNames: []string{"api.example.com"}},
	}}
	for secrecy, want := range map[uint8]string{0: "api", 128: "egress"} {
		if got := ruleNames(rule, pb.Event_KIND_VIOLATION, lattice.Label{Secrecy: secrecy}); len(got) != 1 || got[0] != want {
			t.Errorf("ruleNames(secrecy %d) = %v, want %s", secrecy, got, want)
		}
	}
}

func TestVolumeDevices(t *testing.T) {
	dir := t.TempDir()
	for _, v := range []string{"kubernetes.io~secret/token", "kubernetes.io~csi/pvc-1/mount"} {
		if err := os.MkdirAll(filepath.Join(dir, "pods", "u1", "volumes", v), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// These volumes share the file system of the node, so no device identifies them.
	got, err := volumeDevices(dir, "u1")
	if err != nil || len(got) != 0 {
		t.Errorf("volumeDevices() = %v, %v, want no device", got, err)
	}
	if _, err := volumeDevices(dir, "../u1"); err == nil {
		t.Error("volumeDevices(../u1) succeeded, want an error")
	}
}

func TestMixedMounts(t *testing.T) {
	mounts := mountTable{
		1: {parent: 0, dev: 1},
		2: {parent: 1, dev: 2}, 3: {parent: 2, dev: 2}, 4: {parent: 3, dev: 3},
		5: {parent: 1, dev: 2}, 6: {parent: 5, dev: 2},
		7: {parent: 8, dev: 4}, 8: {parent: 7, dev: 4}, // a loop
	}
	for id, want := range map[uint64]bool{1: true, 2: true, 3: true, 4: false, 5: false, 6: false, 7: false} {
		if got := mounts.mixed(id); got != want {
			t.Errorf("mixed(%d) = %v, want %v", id, got, want)
		}
	}
}
