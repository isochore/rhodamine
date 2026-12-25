package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	corev1 "k8s.io/api/core/v1"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/configstream"
)

func peers(n int, node string) map[string]*pb.Resource {
	out := make(map[string]*pb.Resource, n)
	for i := range n {
		name := fmt.Sprintf("peer/10.0.%d.%d", i/256, i%256)
		out[name] = &pb.Resource{Name: name, Kind: &pb.Resource_Peer{Peer: &pb.Peer{Ip: name[5:], Node: node}}}
	}
	return out
}

// states returns a function that makes the next state with the given global resources.
func states() func(global map[string]*pb.Resource) *state {
	prev := &state{}
	return func(global map[string]*pb.Resource) *state {
		next := &state{version: prev.version + 1}
		intern(prev.global.all(), global)
		next.global = prev.global.next(next.version, global)
		prev = next
		return next
	}
}

func apply(t *testing.T, resources map[string]*pb.Resource, messages []*pb.ConfigDelta) {
	t.Helper()
	for _, m := range messages {
		for _, r := range m.Upserts {
			resources[r.Name] = r
		}
		for _, name := range m.Removed {
			if resources[name] == nil {
				t.Errorf("removed %s, which the client does not have", name)
			}
			delete(resources, name)
		}
	}
}

func TestDeltas(t *testing.T) {
	node := identity{node: "n"}
	next := states()
	first := next(peers(3, "a"))
	changed := peers(4, "a")
	delete(changed, "peer/10.0.0.0")
	changed["peer/10.0.0.1"].GetPeer().Node = "b"
	second := next(changed)
	third := next(peers(2, "c"))

	for _, tt := range []struct {
		name     string
		from, to *state
		upserts  int
		removed  int
	}{
		{"snapshot", nil, first, 3, 0},
		{"next", first, second, 2, 1},
		{"skipped_state", first, third, 2, 1},
		{"no_change", third, third, 0, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := map[string]*pb.Resource{}
			if tt.from != nil {
				apply(t, client, deltas(nil, tt.from.view(node)))
			}
			messages := deltas(tt.from.view(node), tt.to.view(node))
			apply(t, client, messages)
			var upserts, removed int
			for _, m := range messages {
				upserts, removed = upserts+len(m.Upserts), removed+len(m.Removed)
			}
			if upserts != tt.upserts || removed != tt.removed {
				t.Errorf("%d upserts and %d removed, want %d and %d", upserts, removed, tt.upserts, tt.removed)
			}
			if want := tt.to.global.resources; len(client) != len(want) {
				t.Errorf("the client has %d resources, want %d", len(client), len(want))
			}
		})
	}
}

// A policy set can move from the resources of one node to those of all nodes.
func TestDeltaBetweenSegments(t *testing.T) {
	set := &pb.Resource{Name: "policyset/a"}
	resources := map[string]*pb.Resource{set.Name: set}
	private := &state{version: 1, global: (*segment)(nil).next(1, nil), nodes: map[string]*segment{"n": (*segment)(nil).next(1, resources)}}
	shared := &state{version: 2, global: private.global.next(2, resources)}
	id := identity{node: "n"}
	if got := deltas(private.view(id), shared.view(id)); len(got) != 0 {
		t.Errorf("deltas = %v, want none", got)
	}
}

func TestSnapshotChunks(t *testing.T) {
	global := peers(60000, "a-node-name-that-uses-some-space")
	pod := &pb.Resource{Name: "pod/1"}
	set := &pb.Resource{Name: "policyset/1"}
	global[pod.Name], global[set.Name] = pod, set
	messages := deltas(nil, states()(global).view(identity{node: "n"}))
	if len(messages) < 3 {
		t.Fatalf("%d messages, want at least 3", len(messages))
	}
	var order []string
	for i, m := range messages {
		if size := proto.Size(m); size > configstream.MaxDelta {
			t.Errorf("message %d has %d bytes, want %d or less", i, size, configstream.MaxDelta)
		}
		if last := i == len(messages)-1; m.Synced != last {
			t.Errorf("message %d has synced = %v, want %v", i, m.Synced, last)
		}
		for _, r := range m.Upserts {
			order = append(order, r.Name)
		}
	}
	if len(order) != len(global) || slices.Index(order, set.Name) > slices.Index(order, pod.Name) {
		t.Errorf("%d resources with the policy set at %d and the pod at %d, want %d with the policy set first",
			len(order), slices.Index(order, set.Name), slices.Index(order, pod.Name), len(global))
	}

	empty := deltas(nil, states()(map[string]*pb.Resource{}).view(identity{node: "n"}))
	if len(empty) != 1 || !empty[0].Synced {
		t.Errorf("snapshot without resources = %v, want one message with synced = true", empty)
	}
}

// blockedStream is a client that does not read until it is released.
type blockedStream struct {
	grpc.BidiStreamingServer[pb.NodeReport, pb.ConfigDelta]
	sending, release chan struct{}
	messages         chan *pb.ConfigDelta
}

func (s *blockedStream) Send(d *pb.ConfigDelta) error {
	s.sending <- struct{}{}
	<-s.release
	s.messages <- d
	return nil
}

func TestSlowClientGetsOnlyTheNewestState(t *testing.T) {
	const updates = 1000
	// The states are older than the node, so they do not have it.
	createNode(t, "n")
	srv := &server{store: newStore(), registry: &registry{live: cluster.client}}
	next := states()
	srv.store.publish(next(peers(10, "0")))
	stream := &blockedStream{sending: make(chan struct{}), release: make(chan struct{}), messages: make(chan *pb.ConfigDelta, 10)}
	ctx, cancel := context.WithCancelCause(t.Context())
	done := make(chan error)
	go func() { done <- srv.send(ctx, stream, identity{node: "n"}) }()

	select {
	case <-stream.sending:
	case err := <-done:
		t.Fatalf("send returned %v before the first message", err)
	}
	for i := range updates {
		srv.store.publish(next(peers(10, fmt.Sprint(i+1))))
	}
	client := map[string]*pb.Resource{}
	stream.release <- struct{}{}
	apply(t, client, []*pb.ConfigDelta{<-stream.messages})
	<-stream.sending
	stream.release <- struct{}{}
	apply(t, client, []*pb.ConfigDelta{<-stream.messages})
	for name, r := range client {
		if got, want := r.GetPeer().Node, fmt.Sprint(updates); got != want {
			t.Errorf("%s has the node %s after two messages, want %s", name, got, want)
		}
	}
	select {
	case <-stream.sending:
		t.Error("the server sent a third message")
	case <-time.After(50 * time.Millisecond):
	}
	cancel(context.Canceled)
	if err := <-done; err == nil {
		t.Error("send returned no error after the end of the stream")
	}
}

type rejectingStream struct {
	grpc.BidiStreamingServer[pb.NodeReport, pb.ConfigDelta]
}

func (rejectingStream) Send(*pb.ConfigDelta) error { return errors.New("the server sent a message") }

// The cache can have a node that an operator deleted before the Secret of a key.
func TestPrivateKeyForDeletedNode(t *testing.T) {
	for _, key := range []*pb.Resource{
		{Name: "geneve/1", Kind: &pb.Resource_GeneveKey{GeneveKey: &pb.GeneveKey{Epoch: 1}}},
		{Name: interceptionResource, Kind: &pb.Resource_InterceptionCa{InterceptionCa: &pb.InterceptionCA{}}},
	} {
		t.Run(key.Name, func(t *testing.T) {
			st := states()(map[string]*pb.Resource{key.Name: key})
			st.known = map[string]*corev1.Node{"deleted": {}}
			srv := &server{store: newStore(), registry: &registry{live: cluster.client}}
			srv.store.publish(st)
			if err := srv.send(t.Context(), rejectingStream{}, identity{node: "deleted"}); status.Code(err) != codes.PermissionDenied {
				t.Errorf("send = %v, want PermissionDenied", err)
			}
		})
	}
}
