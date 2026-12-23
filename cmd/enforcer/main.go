// Command enforcer is the Envoy ext_authz service that applies sink guards,
// Cedar policies, and OPA policies at gateways.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/isoyuki/laminar/pkg/enforcer"
	"github.com/isoyuki/laminar/pkg/lattice"
)

const shutdownTimeout = 10 * time.Second

type options struct {
	listen, bundleListen, metricsListen          string
	controller, caFile, tokenFile                string
	spiffeSocket, controllerID                   string
	tlsCertFile, tlsKeyFile                      string
	bundleTokenFile, policyDir                   string
	externalSecrecy, externalIntegrity, maxNonce uint
	forwardLabel                                 bool
}

func main() {
	var o options
	flag.StringVar(&o.listen, "listen-address", ":9191", "address of the ext_authz gRPC server")
	flag.StringVar(&o.bundleListen, "bundle-listen-address", ":9192", "address of the HTTP server for the Envoy filter")
	flag.StringVar(&o.metricsListen, "metrics-listen-address", ":9467", "address of /metrics, /healthz, and /readyz")
	flag.StringVar(&o.controller, "controller-address", "controller.laminar-system.svc:9443", "address of the controller")
	flag.StringVar(&o.caFile, "controller-ca-file", "/etc/controller-ca/ca.crt", "CA certificate of the controller")
	flag.StringVar(&o.tokenFile, "token-file", "/var/run/secrets/controller/token", "ServiceAccount token for the audience laminar-controller")
	flag.StringVar(&o.spiffeSocket, "spiffe-socket", "", "path of the SPIFFE Workload API socket; it replaces the CA and the token")
	flag.StringVar(&o.controllerID, "controller-spiffe-id", "", "SPIFFE ID of the controller; necessary with -spiffe-socket")
	flag.StringVar(&o.tlsCertFile, "tls-cert-file", "", "certificate of the ext_authz and bundle servers; without it, they use plain text, which is safe only in a mesh that has mutual TLS")
	flag.StringVar(&o.tlsKeyFile, "tls-key-file", "", "private key for -tls-cert-file")
	flag.StringVar(&o.bundleTokenFile, "bundle-token-file", "", "file with the bearer token of the Envoy filter; without it, there is no bundle server")
	flag.StringVar(&o.policyDir, "policy-dir", "", "directory with Cedar (*.cedar) and Rego v1 (*.rego) policies")
	flag.UintVar(&o.externalSecrecy, "external-secrecy-tier", 0, "secrecy tier of a request without an envelope, if the mode of the route is optional or ingress")
	flag.UintVar(&o.externalIntegrity, "external-integrity-tier", 0, "integrity tier of a request without an envelope, if the mode of the route is optional or ingress")
	flag.UintVar(&o.maxNonce, "max-nonces", 1<<20, "maximum number of live envelopes in 20 seconds; more are denied")
	flag.BoolVar(&o.forwardLabel, "forward-label", false, "send the verified label to the upstream in x-laminar-label-* headers")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, o, log); err != nil {
		log.Error("the enforcer stopped", "error", err)
		os.Exit(1) //nolint:gocritic // the process ends, so the signal handler needs no cleanup
	}
}

func run(ctx context.Context, o options, log *slog.Logger) error {
	if o.externalSecrecy > math.MaxUint8 || o.externalIntegrity > math.MaxUint8 {
		return errors.New("a tier of the external label is not in the range 0 to 255")
	}
	if (o.tlsCertFile == "") != (o.tlsKeyFile == "") {
		return errors.New("-tls-cert-file and -tls-key-file need each other")
	}
	var serverTLS *tls.Config
	var rpcOptions []grpc.ServerOption
	if o.tlsCertFile != "" {
		var err error
		if serverTLS, err = enforcer.ServerTLS(o.tlsCertFile, o.tlsKeyFile); err != nil {
			return err
		}
		rpcOptions = append(rpcOptions, grpc.Creds(credentials.NewTLS(serverTLS)))
	}
	registry := prometheus.NewRegistry()
	registry.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	metrics := enforcer.NewMetrics(registry)
	store := enforcer.NewStore(int(o.maxNonce))

	security := enforcer.TokenSecurity(o.caFile, o.tokenFile)
	if o.spiffeSocket != "" {
		source, err := workloadapi.NewX509Source(ctx, workloadapi.WithClientOptions(workloadapi.WithAddr("unix://"+o.spiffeSocket)))
		if err != nil {
			return fmt.Errorf("reading the SVID: %w", err)
		}
		defer source.Close() //nolint:errcheck // the process ends
		if security, err = enforcer.SPIFFESecurity(source, o.controllerID); err != nil {
			return err
		}
	}
	server := &enforcer.Server{
		Store:        store,
		External:     lattice.Label{Secrecy: uint8(o.externalSecrecy), Integrity: uint8(o.externalIntegrity)},
		ForwardLabel: o.forwardLabel,
		Metrics:      metrics,
		Log:          log,
	}
	if o.policyDir != "" {
		var err error
		if server.Policies, err = enforcer.NewPolicyDir(ctx, o.policyDir); err != nil {
			return err
		}
	}
	version := "devel"
	if info, ok := debug.ReadBuildInfo(); ok {
		version = info.Main.Version
	}
	controller := &enforcer.Controller{Address: o.controller, Security: security, Version: version, Store: store, Metrics: metrics, Log: log}

	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error { controller.Run(ctx); return nil })
	if server.Policies != nil {
		g.Go(func() error { server.Policies.Run(ctx, metrics, log); return nil })
	}

	listener, err := new(net.ListenConfig).Listen(ctx, "tcp", o.listen)
	if err != nil {
		return fmt.Errorf("opening the ext_authz listener: %w", err)
	}
	rpc := grpc.NewServer(rpcOptions...)
	authv3.RegisterAuthorizationServer(rpc, server)
	g.Go(func() error { return rpc.Serve(listener) })
	g.Go(func() error {
		<-ctx.Done()
		// Envoy keeps its connection open, so a graceful stop needs a limit.
		timer := time.AfterFunc(shutdownTimeout, rpc.Stop)
		defer timer.Stop()
		rpc.GracefulStop()
		return nil
	})

	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{}))
	mux.HandleFunc("GET /healthz", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !store.Synced() {
			http.Error(w, "the enforcer has no configuration", http.StatusServiceUnavailable)
		}
	})
	serveHTTP(ctx, g, o.metricsListen, nil, mux)
	if o.bundleTokenFile != "" {
		serveHTTP(ctx, g, o.bundleListen, serverTLS, enforcer.BundleHandler(store, o.bundleTokenFile, log))
	}
	return g.Wait()
}

func serveHTTP(ctx context.Context, g *errgroup.Group, address string, config *tls.Config, handler http.Handler) {
	server := &http.Server{
		Addr:              address,
		Handler:           handler,
		TLSConfig:         config,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	g.Go(func() error {
		listen := server.ListenAndServe
		if config != nil {
			listen = func() error { return server.ListenAndServeTLS("", "") }
		}
		if err := listen(); !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serving HTTP on %s: %w", address, err)
		}
		return nil
	})
	g.Go(func() error {
		<-ctx.Done()
		stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
		defer cancel()
		return server.Shutdown(stop)
	})
}
