package controller

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

var (
	streams = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "rhodamine_controller_streams",
		Help: "Open configuration streams.",
	}, []string{"role"})
	authenticationFailures = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "rhodamine_controller_authentication_failures_total",
		Help: "Streams that the controller rejected, by gRPC code.",
	}, []string{"code"})
	sentResources = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "rhodamine_controller_sent_resources_total",
		Help: "Changed and removed resources in all messages to clients.",
	})
	policySets = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "rhodamine_controller_policy_sets",
		Help: "Compiled policy sets.",
	})
	rejectedPolicies = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "rhodamine_controller_rejected_policies",
		Help: "Policies with the condition Accepted = False.",
	})
	rejectedServices = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "rhodamine_controller_rejected_services",
		Help: "Services with a governed endpoint that are above a limit. Nodes get only their cluster addresses.",
	})
	unconfinedPods = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "rhodamine_controller_unconfined_pods",
		Help: "Governed pods that can avoid the guards, because of a privilege, a runtime class, or a node without enforcement.",
	})
	compileSeconds = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:    "rhodamine_controller_compile_seconds",
		Help:    "Time to compile one policy set.",
		Buckets: prometheus.ExponentialBuckets(0.0001, 4, 8),
	})
	buildSeconds = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:    "rhodamine_controller_build_seconds",
		Help:    "Time to compute the configuration of the cluster.",
		Buckets: prometheus.ExponentialBuckets(0.001, 4, 8),
	})
)

func init() {
	metrics.Registry.MustRegister(streams, authenticationFailures, sentResources, policySets, rejectedPolicies, rejectedServices, unconfinedPods, compileSeconds, buildSeconds)
}

func observe(h prometheus.Histogram, start time.Time) { h.Observe(time.Since(start).Seconds()) }
