package agent

import (
	"context"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploggrpc"
	"go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/resource"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
)

const (
	historySize      = 4096
	subscriberBuffer = 256
	receiptEventName = "rhodamine.declassification.receipt"
	flowEventName    = "rhodamine.flow"
)

// eventLog sends events to OTLP, to observers, and to a short history.
type eventLog struct {
	node     string
	provider *sdklog.LoggerProvider
	logger   log.Logger
	events   *prometheus.CounterVec
	lost     prometheus.Counter
	receipts prometheus.Counter
	// settings has a lock of its own, because add runs with and without Agent.mu.
	settings atomic.Pointer[pb.Settings]

	mu          sync.Mutex
	history     []*pb.Event // ring
	next        int
	subscribers map[chan *pb.Event]struct{}
}

// newEventLog exports over OTLP only if the standard OpenTelemetry variables
// set an endpoint.
func newEventLog(ctx context.Context, node, version string, reg prometheus.Registerer) (*eventLog, error) {
	res := resource.NewSchemaless(
		attribute.String("service.name", "rhodamine-agent"),
		attribute.String("service.version", version),
		attribute.String("k8s.node.name", node),
	)
	options := []sdklog.LoggerProviderOption{sdklog.WithResource(res)}
	if os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") != "" || os.Getenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT") != "" {
		exporter, err := otlploggrpc.New(ctx)
		if err != nil {
			return nil, fmt.Errorf("creating the OTLP exporter: %w", err)
		}
		options = append(options, sdklog.WithProcessor(sdklog.NewBatchProcessor(exporter)))
	}
	provider := sdklog.NewLoggerProvider(options...)
	l := &eventLog{
		node:     node,
		provider: provider,
		logger:   provider.Logger("github.com/isochore/rhodamine/pkg/agent"),
		events: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "rhodamine_events_total", Help: "Events from the kernel datapath and the wire proxy.",
		}, []string{"kind", "blocked"}),
		lost: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "rhodamine_observer_events_lost_total", Help: "Events that an observer was too slow to read.",
		}),
		receipts: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "rhodamine_declassification_receipts_total", Help: "Declassification receipts from the wire proxy.",
		}),
		history:     make([]*pb.Event, historySize),
		subscribers: map[chan *pb.Event]struct{}{},
	}
	reg.MustRegister(l.events, l.lost, l.receipts)
	// A rate needs the value 0 before the first event.
	for _, kind := range pb.Event_Kind_name {
		l.events.WithLabelValues(kind, "true")
		l.events.WithLabelValues(kind, "false")
	}
	return l, nil
}

func (l *eventLog) close(ctx context.Context) error { return l.provider.Shutdown(ctx) }

// add is the only way into the log. It redacts the event first.
func (l *eventLog) add(ctx context.Context, e *pb.Event) {
	redact(e, l.settings.Load())
	e.Node = l.node
	if e.Time == nil {
		e.Time = timestamppb.Now()
	}
	l.events.WithLabelValues(e.Kind.String(), fmt.Sprint(e.Blocked)).Inc()
	l.logger.Emit(ctx, eventRecord(e))

	l.mu.Lock()
	defer l.mu.Unlock()
	l.history[l.next%historySize] = e
	l.next++
	for ch := range l.subscribers {
		select {
		case ch <- e:
		default:
			l.lost.Inc()
		}
	}
}

func (l *eventLog) addReceipt(ctx context.Context, r *pb.Receipt) {
	l.receipts.Inc()
	var rec log.Record
	rec.SetTimestamp(time.Now())
	rec.SetEventName(receiptEventName)
	rec.SetSeverity(log.SeverityInfo)
	rec.SetBody(attribute.StringValue(string(r.DsseJson)))
	l.logger.Emit(ctx, rec)
}

// subscribe returns the last events, and the events that follow them if follow
// is true. The caller must call the returned function when it stops.
func (l *eventLog) subscribe(history int, follow bool, match func(*pb.Event) bool) ([]*pb.Event, <-chan *pb.Event, func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var recent []*pb.Event
	for i := l.next - 1; i >= max(0, l.next-historySize) && len(recent) < history; i-- {
		if e := l.history[i%historySize]; match(e) {
			recent = append(recent, e)
		}
	}
	if !follow {
		return recent, nil, func() {}
	}
	ch := make(chan *pb.Event, subscriberBuffer)
	l.subscribers[ch] = struct{}{}
	return recent, ch, func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		delete(l.subscribers, ch)
	}
}

func eventRecord(e *pb.Event) log.Record {
	var rec log.Record
	rec.SetTimestamp(e.Time.AsTime())
	rec.SetEventName(flowEventName)
	severity := log.SeverityInfo
	if e.Blocked || e.Kind == pb.Event_KIND_FAIL_OPEN {
		severity = log.SeverityWarn
	}
	rec.SetSeverity(severity)
	rec.SetBody(attribute.StringValue(e.Reason))
	rec.AddAttributes(
		attribute.String("rhodamine.event.kind", e.Kind.String()),
		attribute.Bool("rhodamine.event.blocked", e.Blocked),
		attribute.Int64("rhodamine.label.secrecy", int64(e.Label.GetSecrecy())),
		attribute.Int64("rhodamine.label.integrity", int64(e.Label.GetIntegrity())),
		attribute.String("rhodamine.label.compartments", fmt.Sprintf("%#x", e.Label.GetCompartments())),
		attribute.String("rhodamine.label.lineage", fmt.Sprintf("%#x", e.Label.GetLineage())),
		attribute.StringSlice("rhodamine.rules", e.Rules),
		attribute.String("k8s.pod.uid", e.PodUid),
		attribute.String("k8s.pod.name", e.Pod),
		attribute.String("k8s.namespace.name", e.Namespace),
		attribute.String("destination.address", e.Destination),
		attribute.String("network.protocol.name", e.Protocol),
		attribute.String("http.request.method", e.Method),
		attribute.String("url.path", e.Path),
		attribute.Int64("process.pid", int64(e.Pid)),
	)
	return rec
}
