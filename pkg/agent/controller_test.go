//go:build linux

package agent

import (
	"context"
	"log/slog"
	"testing"
	"testing/synctest"

	"github.com/google/go-cmp/cmp"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/datapath"
)

func newTestAgent() *Agent {
	return &Agent{
		log: slog.New(slog.DiscardHandler), events: &eventLog{},
		wake: make(chan struct{}, 1), reportChanged: make(chan struct{}, 1),
	}
}

func TestSetConfig(t *testing.T) {
	a := newTestAgent()
	peer := func(ip string) map[string]*pb.Resource {
		return map[string]*pb.Resource{"peer/" + ip: {Kind: &pb.Resource_Peer{Peer: &pb.Peer{Ip: ip}}}}
	}
	expect := func(step string, connected bool, ip string) {
		t.Helper()
		c := a.registry.config
		if a.connected != connected || len(c.peers) != 1 || c.peers[ip] == nil {
			t.Errorf("%s: connected = %v and peers = %v, want %v and only %s", step, a.connected, c.peers, connected, ip)
		}
		select {
		case <-a.wake:
		default:
			t.Errorf("%s: the loop does not run", step)
		}
	}
	a.setConfig(peer("10.0.0.1"))
	expect("snapshot", true, "10.0.0.1")
	a.setConfig(peer("10.0.0.2"))
	expect("change", true, "10.0.0.2")
	a.controllerLost()
	expect("no connection", false, "10.0.0.2")
}

func TestReportKeys(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newTestAgent()
		for _, stream := range []struct {
			name     string
			first    uint32 // epoch of the keys at the start; 0 = no keys
			reported uint32
		}{{"first", 0, 1}, {"after_reconnect", 1, 2}} {
			var last uint32
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() {
				done <- a.report(ctx, func(r *pb.NodeReport) error {
					last = r.GetKeys().Keys[0].Epoch
					return nil
				})
			}()
			synctest.Wait()
			if last != stream.first {
				t.Errorf("%s: the stream starts with the keys of epoch %d, want %d", stream.name, last, stream.first)
			}
			keys := &pb.PublicKeys{Keys: []*pb.PublicKey{{Epoch: stream.reported}}}
			a.wireReport(ctx, &pb.NodeReport{Report: &pb.NodeReport_Keys{Keys: keys}})
			synctest.Wait()
			if last != stream.reported {
				t.Errorf("%s: the last keys have epoch %d, want %d", stream.name, last, stream.reported)
			}
			cancel()
			if err := <-done; err != nil {
				t.Errorf("%s: reportKeys() = %v, want nil after cancellation", stream.name, err)
			}
		}
	})
}

// The controller removes the list when the node connects again, so each stream starts with it.
func TestReportSandboxes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newTestAgent()
		a.opts = Options{Sandboxes: true, BlockUnregistered: true}
		a.caps = datapath.Capabilities{Hooks: datapath.HooksLSM, Tcx: true}
		guest := &pod{uid: "guest", sandbox: sandbox{border: true}}
		a.registry.pods = map[string]*pod{"guest": guest, "other": {uid: "other"}}
		for _, stream := range []string{"first", "after_reconnect"} {
			var got [][]string
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() {
				done <- a.report(ctx, func(r *pb.NodeReport) error {
					got = append(got, r.GetSandboxes().Uids)
					return nil
				})
			}()
			for _, border := range []bool{true, false, true} {
				synctest.Wait()
				a.mu.Lock()
				guest.sandbox.border = border
				a.mu.Unlock()
				a.reportAgain()
			}
			synctest.Wait()
			if want := [][]string{{"guest"}, nil, {"guest"}}; !cmp.Equal(got, want) {
				t.Errorf("%s: the reports are %v, want %v", stream, got, want)
			}
			cancel()
			if err := <-done; err != nil {
				t.Errorf("%s: report() = %v, want nil after cancellation", stream, err)
			}
		}
	})
}
