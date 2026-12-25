package agent

import (
	"context"
	"errors"
	"fmt"
	"io"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
)

const maxPodList = 64 << 20

// Observe writes events from the agent on this node, one JSON message on each line.
func Observe(ctx context.Context, socket string, req *pb.ObserveRequest, w io.Writer) error {
	return withAgent(socket, func(c pb.NodeLocalClient) error {
		stream, err := c.Observe(ctx, req)
		if err != nil {
			return fmt.Errorf("reading events: %w", err)
		}
		for {
			e, err := stream.Recv()
			if errors.Is(err, io.EOF) || ctx.Err() != nil {
				return nil
			}
			if err != nil {
				return fmt.Errorf("reading events: %w", err)
			}
			if err := writeJSON(w, e); err != nil {
				return err
			}
		}
	})
}

// ListPods writes the pods and the labels of this node as one JSON message.
func ListPods(ctx context.Context, socket string, w io.Writer) error {
	return withAgent(socket, func(c pb.NodeLocalClient) error {
		pods, err := c.ListPods(ctx, &pb.ListPodsRequest{}, grpc.MaxCallRecvMsgSize(maxPodList))
		if err != nil {
			return fmt.Errorf("reading pods: %w", err)
		}
		return writeJSON(w, pods)
	})
}

func withAgent(socket string, f func(pb.NodeLocalClient) error) error {
	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return fmt.Errorf("connecting to the agent: %w", err)
	}
	defer conn.Close() //nolint:errcheck // the call already has the error that matters
	return f(pb.NewNodeLocalClient(conn))
}

func writeJSON(w io.Writer, m proto.Message) error {
	b, err := protojson.MarshalOptions{EmitUnpopulated: true}.Marshal(m)
	if err != nil {
		return fmt.Errorf("encoding the output: %w", err)
	}
	if _, err := w.Write(append(b, '\n')); err != nil {
		return fmt.Errorf("writing the output: %w", err)
	}
	return nil
}
