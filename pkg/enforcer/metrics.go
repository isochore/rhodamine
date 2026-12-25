package enforcer

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// Metrics are the metrics of the enforcer.
type Metrics struct {
	checks          *prometheus.HistogramVec
	violations      *prometheus.CounterVec
	rejections      *prometheus.CounterVec
	clockDifference prometheus.Histogram
	connected       prometheus.Gauge
	policiesValid   prometheus.Gauge
}

// NewMetrics registers the metrics of the enforcer.
func NewMetrics(r prometheus.Registerer) *Metrics {
	f := promauto.With(r)
	m := &Metrics{
		checks: f.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "rhodamine_enforcer_check_duration_seconds",
			Help:    "Duration of authorization checks by HTTP status of the decision.",
			Buckets: prometheus.ExponentialBuckets(0.00005, 2, 12),
		}, []string{"status"}),
		violations: f.NewCounterVec(prometheus.CounterOpts{
			Name: "rhodamine_enforcer_guard_violations_total",
			Help: "Requests that violate a sink guard. The mode audit does not deny the request.",
		}, []string{"guard", "mode"}),
		rejections: f.NewCounterVec(prometheus.CounterOpts{
			Name: "rhodamine_enforcer_envelope_rejections_total",
			Help: "Requests that the enforcer denied because the envelope is missing or not valid.",
		}, []string{"reason"}),
		clockDifference: f.NewHistogram(prometheus.HistogramOpts{
			Name:    "rhodamine_enforcer_envelope_clock_difference_seconds",
			Help:    "Absolute difference between the time of a signed envelope and the local clock.",
			Buckets: []float64{0.01, 0.05, 0.1, 0.5, 1, 2, 5, 10, 60},
		}),
		connected: f.NewGauge(prometheus.GaugeOpts{
			Name: "rhodamine_enforcer_controller_connected",
			Help: "1 if the enforcer has a stream to the controller.",
		}),
		policiesValid: f.NewGauge(prometheus.GaugeOpts{
			Name: "rhodamine_enforcer_policies_valid",
			Help: "1 if the last read of the policy directory was successful.",
		}),
	}
	m.policiesValid.Set(1)
	return m
}
