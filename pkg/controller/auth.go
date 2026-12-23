package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffegrpc/grpccredentials"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// TokenAudience is the audience of the ServiceAccount tokens that the controller
// accepts.
const TokenAudience = "laminar-controller"

// Claims of a ServiceAccount token that is bound to a pod.
const (
	podNameClaim = "authentication.kubernetes.io/pod-name"
	podUIDClaim  = "authentication.kubernetes.io/pod-uid"
)

// authenticator returns the identity of the client of a stream.
type authenticator func(context.Context) (identity, error)

var errUnauthenticated = status.Error(codes.Unauthenticated, "the client has no valid credentials")

// onePerAddress runs f for only one stream of a client address at a time. A client that
// fails keeps its place for one second. Without this limit, a pod without credentials could
// send so many tokens to the API server that the agents get no answer.
func onePerAddress(f authenticator) authenticator {
	var busy sync.Map
	return func(ctx context.Context) (identity, error) {
		var client netip.AddrPort // all clients without an address have one place
		if p, ok := peer.FromContext(ctx); ok {
			client, _ = netip.ParseAddrPort(p.Addr.String())
		}
		address := client.Addr()
		if _, taken := busy.LoadOrStore(address, nil); taken {
			return identity{}, status.Error(codes.ResourceExhausted, "the authentication of a different stream from this address is not complete")
		}
		defer busy.Delete(address)
		id, err := f(ctx)
		if err != nil {
			time.Sleep(time.Second) // also if the client does not wait for the answer
		}
		return id, err
	}
}

// tokenAuthenticator accepts the ServiceAccount tokens of agents and enforcers. The
// token must be bound to a pod, and the node name comes from that pod in the API.
func tokenAuthenticator(c client.Client, live client.Reader, opts Options) authenticator {
	prefix := "system:serviceaccount:" + opts.Namespace + ":"
	return func(ctx context.Context) (identity, error) {
		values := metadata.ValueFromIncomingContext(ctx, "authorization")
		if len(values) != 1 {
			return identity{}, errUnauthenticated
		}
		token, ok := strings.CutPrefix(values[0], "Bearer ")
		if !ok || token == "" {
			return identity{}, errUnauthenticated
		}
		review := &authenticationv1.TokenReview{Spec: authenticationv1.TokenReviewSpec{Token: token, Audiences: []string{TokenAudience}}}
		if err := c.Create(ctx, review); err != nil {
			slog.ErrorContext(ctx, "the API server did not review a token", "error", err)
			return identity{}, status.Error(codes.Unavailable, "the controller cannot review the token now")
		}
		if !review.Status.Authenticated || !slices.Contains(review.Status.Audiences, TokenAudience) {
			return identity{}, errUnauthenticated
		}
		account, ok := strings.CutPrefix(review.Status.User.Username, prefix)
		if !ok || account != opts.AgentServiceAccount && account != opts.EnforcerServiceAccount {
			return identity{}, status.Errorf(codes.PermissionDenied, "%s is not an agent or an enforcer", review.Status.User.Username)
		}
		pod, err := boundPod(ctx, live, opts.Namespace, account, review.Status.User.Extra)
		if err != nil {
			return identity{}, err
		}
		if account == opts.EnforcerServiceAccount {
			return identity{gateway: true}, nil
		}
		if pod.Spec.NodeName == "" {
			return identity{}, errUnauthenticated
		}
		return identity{node: pod.Spec.NodeName}, nil
	}
}

func boundPod(ctx context.Context, live client.Reader, namespace, account string, extra map[string]authenticationv1.ExtraValue) (*corev1.Pod, error) {
	name, uid := extra[podNameClaim], extra[podUIDClaim]
	if len(name) != 1 || len(uid) != 1 {
		return nil, errUnauthenticated
	}
	pod := &corev1.Pod{}
	err := live.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name[0]}, pod)
	switch {
	case apierrors.IsNotFound(err):
		return nil, errUnauthenticated
	case err != nil:
		slog.ErrorContext(ctx, "the API server did not return the pod of a token", "pod", name[0], "error", err)
		return nil, status.Error(codes.Unavailable, "the controller cannot read the pod of the token now")
	case string(pod.UID) != uid[0] || pod.Spec.ServiceAccountName != account:
		return nil, errUnauthenticated
	}
	return pod, nil
}

// spiffeAuthenticator reads the identity from the SVID that the TLS handshake
// verified: /laminar/node/<node> or /laminar/gateway in the trust domain.
func spiffeAuthenticator(ctx context.Context) (identity, error) {
	id, ok := grpccredentials.PeerIDFromContext(ctx)
	if !ok {
		return identity{}, errUnauthenticated
	}
	out, err := identityFromPath(id.Path())
	if err != nil {
		return identity{}, status.Errorf(codes.PermissionDenied, "%s: %v", id, err)
	}
	return out, nil
}

func identityFromPath(path string) (identity, error) {
	if path == "/laminar/gateway" {
		return identity{gateway: true}, nil
	}
	node, ok := strings.CutPrefix(path, "/laminar/node/")
	if !ok {
		return identity{}, errors.New("the SPIFFE ID is not a node or a gateway")
	}
	if faults := validation.IsDNS1123Subdomain(node); len(faults) > 0 {
		return identity{}, fmt.Errorf("the node name is not valid: %s", strings.Join(faults, ", "))
	}
	return identity{node: node}, nil
}
