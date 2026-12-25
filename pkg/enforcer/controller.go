package enforcer

import (
	"log/slog"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/pkg/configstream"
)

// ControllerClient returns the client that gives the configuration of the
// controller to store. The store keeps the last configuration while there is no
// connection.
func ControllerClient(options configstream.Options, version string, store *Store, metrics *Metrics, log *slog.Logger) *configstream.Client {
	return &configstream.Client{
		Options: options,
		Hello:   &pb.Hello{Role: pb.Hello_ROLE_GATEWAY, Version: version},
		Configure: func(resources map[string]*pb.Resource) {
			if err := store.replace(resources); err != nil {
				log.Error("part of the configuration is not valid", "error", err)
			}
			metrics.connected.Set(1)
		},
		Disconnected: func() { metrics.connected.Set(0) },
		Log:          log,
	}
}
