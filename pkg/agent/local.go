//go:build linux

package agent

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"os"
	"slices"

	"golang.org/x/sync/errgroup"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/isoyuki/laminar/api/proto/v1alpha1"
	"github.com/isoyuki/laminar/pkg/configstream"
)

// listenLocal makes the Unix socket with mode 0600.
func listenLocal(path string) (net.Listener, error) {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("removing the old agent socket: %w", err)
	}
	old := unix.Umask(0o177)
	l, err := net.Listen("unix", path)
	unix.Umask(old)
	if err != nil {
		return nil, fmt.Errorf("opening the agent socket: %w", err)
	}
	return l, nil
}

// localServer serves the wire proxy and laminarctl on the node.
type localServer struct {
	pb.UnimplementedNodeLocalServer
	agent *Agent
}

// wireSession is the connection of the wire proxy.
type wireSession struct {
	cancel  context.CancelFunc
	changed chan struct{}
	sent    map[string]*pb.Resource // a nil value needs only a removal
	synced  bool
}

func (s *wireSession) notify() {
	select {
	case s.changed <- struct{}{}:
	default:
	}
}

// deltas returns the messages that change the resources of the proxy into view.
func (s *wireSession) deltas(view map[string]*pb.Resource, retired []string) []*pb.ConfigDelta {
	var upserts []*pb.Resource
	for name, r := range view {
		if s.sent[name] != r {
			s.sent[name] = r
			upserts = append(upserts, r)
		}
	}
	var out []*pb.ConfigDelta
	if len(upserts) > 0 || !s.synced {
		slices.SortFunc(upserts, func(a, b *pb.Resource) int { // Pods refer to policy sets.
			return cmp.Or(cmp.Compare(btoi(a.GetPod() != nil), btoi(b.GetPod() != nil)), cmp.Compare(a.Name, b.Name))
		})
		out = configstream.Divide(upserts, nil, !s.synced)
	}
	if !s.synced {
		s.synced = true
		// The proxy must confirm each pod that was removed before this session.
		for _, name := range retired {
			s.sent[name] = nil
		}
	}
	var removed []string
	for name := range s.sent {
		if _, ok := view[name]; !ok {
			removed = append(removed, name)
			delete(s.sent, name)
		}
	}
	if len(removed) > 0 {
		out = append(out, configstream.Divide(nil, removed, false)...)
	}
	return out
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Attach gives the wire proxy its configuration and reads its reports.
func (l *localServer) Attach(stream pb.NodeLocal_AttachServer) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	if first.GetHello().GetRole() != pb.Hello_ROLE_WIRE {
		return status.Error(codes.InvalidArgument, "the first message must be the hello of a wire proxy")
	}
	a := l.agent
	ctx, cancel := context.WithCancel(stream.Context())
	defer cancel()
	s := &wireSession{cancel: cancel, changed: make(chan struct{}, 1), sent: map[string]*pb.Resource{}}
	a.wireAttached(s)
	defer a.wireDetached(s)
	s.notify()

	reports := make(chan error, 1)
	go func() {
		for {
			r, err := stream.Recv()
			if err != nil {
				reports <- err
				return
			}
			a.wireReport(ctx, r)
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return status.Error(codes.Aborted, "a new wire proxy attached")
		case err := <-reports:
			return err
		case <-s.changed:
			for _, d := range a.wireDeltas(s) {
				if err := stream.Send(d); err != nil {
					return err
				}
			}
		}
	}
}

// Observe sends recent events and, on request, new events.
func (l *localServer) Observe(req *pb.ObserveRequest, stream pb.NodeLocal_ObserveServer) error {
	match := func(e *pb.Event) bool {
		return (req.Namespace == "" || req.Namespace == e.Namespace) && (req.Pod == "" || req.Pod == e.Pod)
	}
	recent, live, stop := l.agent.events.subscribe(int(min(req.History, historySize)), req.Follow, match)
	defer stop()
	for _, e := range slices.Backward(recent) {
		if err := stream.Send(e); err != nil {
			return err
		}
	}
	if !req.Follow {
		return nil
	}
	for {
		select {
		case <-stream.Context().Done():
			return nil
		case e := <-live:
			if !match(e) {
				continue
			}
			if err := stream.Send(e); err != nil {
				return err
			}
		}
	}
}

// ListPods returns the pods of the node with their labels.
func (l *localServer) ListPods(context.Context, *pb.ListPodsRequest) (*pb.ListPodsResponse, error) {
	return l.agent.listPods(), nil
}

// serveLocal runs the server until ctx ends.
func (a *Agent) serveLocal(ctx context.Context, listener net.Listener) error {
	// A handler reads labels, and the datapath closes after this function.
	server := grpc.NewServer(grpc.WaitForHandlers(true))
	pb.RegisterNodeLocalServer(server, &localServer{agent: a})
	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		if err := server.Serve(listener); err != nil {
			return fmt.Errorf("serving the agent socket: %w", err)
		}
		return nil
	})
	g.Go(func() error {
		<-ctx.Done()
		server.Stop()
		return nil
	})
	return g.Wait()
}
