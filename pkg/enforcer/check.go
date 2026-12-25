package enforcer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"

	pb "github.com/isoyuki/laminar/api/proto/v1alpha1"
	"github.com/isoyuki/laminar/pkg/lattice"
)

const (
	headerPrefix       = "x-laminar-"
	labelPrefix        = headerPrefix + "label-"
	declassifierHeader = headerPrefix + "declassifier-uri"
	leaseHeader        = headerPrefix + "lease"
	partialBodyHeader  = "x-envoy-auth-partial-body"

	sinkExtension  = "laminar.sink"
	routeExtension = "laminar.route"
	modeExtension  = "laminar.mode"
)

// Server implements the Envoy ext_authz service.
type Server struct {
	authv3.UnimplementedAuthorizationServer

	Store *Store
	// Policies is nil if there is no policy directory.
	Policies *PolicyDir
	// External is the label of a request without a source that the enforcer can verify.
	External lattice.Label
	// ForwardLabel sends the verified label to the upstream in x-laminar-label-* headers.
	ForwardLabel bool
	Metrics      *Metrics
	Log          *slog.Logger
}

// decision is the result of a check. StatusOK permits the request.
type decision struct {
	status       int
	reason       string // never has text from the request
	declassifier string
	subject      subject
}

// subject is the source of a request.
type subject struct {
	envelope     *pb.FlowEnvelope // nil if the source has the external label
	label        lattice.Label
	workload     string
	compartments []string
}

func deny(status int, format string, args ...any) decision {
	return decision{status: status, reason: fmt.Sprintf(format, args...)}
}

// Check decides one request.
func (s *Server) Check(ctx context.Context, r *authv3.CheckRequest) (*authv3.CheckResponse, error) {
	start := time.Now()
	request := r.GetAttributes().GetRequest().GetHttp()
	headers := requestHeaders(request)
	extensions := r.GetAttributes().GetContextExtensions()
	d := s.decide(ctx, request, headers, extensions, start)
	s.Metrics.checks.WithLabelValues(strconv.Itoa(d.status)).Observe(time.Since(start).Seconds())
	if d.status != http.StatusOK {
		// The request can contain the data that a guard blocked, so the log has no part of it.
		s.Log.WarnContext(ctx, "denied a request", "status", d.status, "reason", d.reason,
			"route", extensions[routeExtension], "sinks", extensions[sinkExtension], "workload", d.subject.workload)
		return denied(d), nil
	}
	return s.permitted(headers, d.subject), nil
}

func (s *Server) decide(ctx context.Context, r *authv3.AttributeContext_HttpRequest, headers, extensions map[string]string, now time.Time) decision {
	if r.GetMethod() == "" {
		return deny(http.StatusForbidden, "the check has no HTTP request")
	}
	d, in := s.checkGuards(r, headers, extensions, now)
	if d.status != http.StatusOK || s.Policies == nil {
		return d
	}
	if in.route == "" {
		d.status, d.reason = http.StatusForbidden, "the route has no "+routeExtension
		return d
	}
	if err := s.Policies.permits(ctx, in); err != nil {
		d.status, d.reason = http.StatusForbidden, err.Error()
	}
	return d
}

// checkGuards verifies the envelope and applies the sink guards of the route.
func (s *Server) checkGuards(r *authv3.AttributeContext_HttpRequest, headers, extensions map[string]string, now time.Time) (decision, policyInput) {
	s.Store.mu.RLock()
	defer s.Store.mu.RUnlock()
	if !s.Store.synced {
		return deny(http.StatusServiceUnavailable, "the enforcer has no configuration"), policyInput{}
	}
	from, err := s.subject(r, headers, extensions[modeExtension], now)
	if err != nil {
		return deny(http.StatusForbidden, "%v", err), policyInput{}
	}
	d := decision{status: http.StatusOK, subject: from}
	var guards []*namedGuard
	if names, ok := extensions[sinkExtension]; ok {
		for name := range strings.SplitSeq(names, ",") {
			name = strings.TrimSpace(name)
			guard := s.Store.guards[name]
			if guard == nil {
				d.status, d.reason = http.StatusForbidden, fmt.Sprintf("sink guard %q does not exist", name)
				return d, policyInput{}
			}
			guards = append(guards, guard)
		}
	}
	// Each server can use the envelope of a request that it receives, but not here.
	isTarget := func(g *namedGuard) bool { return g.contains(from.envelope.Destination) }
	if from.envelope != nil && !slices.ContainsFunc(guards, isTarget) {
		s.Metrics.rejections.WithLabelValues("destination").Inc()
		d.status, d.reason = http.StatusForbidden, "envelope rejected: destination. The envelope is for a different server, or the route names no guard with the Service of this gateway in its target"
		return d, policyInput{}
	}
	methods := requestMethods(r.Method, headers)
	tools, known := requestTools(r, headers, methods)
	apply := func(needsBody bool) {
		for _, guard := range guards {
			for _, g := range guard.variants {
				if len(g.McpTools) > 0 == needsBody && guardApplies(g.SinkGuard, methods, tools, known) && !from.label.Satisfies(g.bounds) {
					s.violation(&d, g.SinkGuard)
				}
			}
		}
	}
	// The Envoy filter decides before it has the body if a guard without mcpTools denies
	// the request, and the two components must give the same result.
	if apply(false); d.status == http.StatusOK {
		apply(true)
	}
	return d, policyInput{
		workload: from.workload, methods: methods, route: extensions[routeExtension],
		secrecyTier: from.label.Secrecy, integrityTier: from.label.Integrity, compartments: from.compartments,
		declassified: from.label.Flags&lattice.FlagDeclassified != 0,
	}
}

// violation reports a violation and adds it to d. A guard that denies has
// priority over a guard that permits declassification.
func (s *Server) violation(d *decision, g *pb.SinkGuard) {
	if g.Audit {
		s.Metrics.violations.WithLabelValues(g.Name, "audit").Inc()
		s.Log.Warn("a request violates a guard in audit mode", "guard", g.Name, "label", d.subject.label, "workload", d.subject.workload)
		return
	}
	s.Metrics.violations.WithLabelValues(g.Name, "enforce").Inc()
	binding := s.Store.bindings[g.Binding]
	switch {
	case g.Action != pb.SinkGuard_ACTION_REDIRECT_TO_DECLASSIFIER || binding == nil:
		d.status, d.reason, d.declassifier = http.StatusForbidden, "the label violates sink guard "+g.Name, ""
	case d.status == http.StatusOK:
		d.status, d.reason, d.declassifier = http.StatusPreconditionRequired, "sink guard "+g.Name+" needs declassification", declassifierURI(binding)
	}
}

// subject returns the source of a request. A governed pod can send its own TLS to
// a gateway, and then the wire proxy cannot attach an envelope. The external label
// thus applies to a request without an envelope only if the route permits it.
func (s *Server) subject(r *authv3.AttributeContext_HttpRequest, headers map[string]string, mode string, now time.Time) (subject, error) {
	from := subject{label: s.External, compartments: s.Store.compartmentNames(s.External.Compartments)}
	value, present := headers[lattice.FlowHeader]
	switch {
	case mode == "ingress", mode == "optional" && !present:
		return from, nil
	case mode != "" && mode != "internal" && mode != "optional":
		return subject{}, fmt.Errorf("%s has the unknown value %q", modeExtension, mode)
	case !present:
		s.Metrics.rejections.WithLabelValues("missing").Inc()
		return subject{}, errors.New("the request has no envelope")
	}
	envelope, err := lattice.DecodeHeader(value)
	if err == nil {
		from.envelope, from.workload = envelope, envelope.SourceWorkloadId
		from.label, err = s.Store.verifier.Verify(envelope, lattice.HTTPBinding(r.Method, r.Host, r.Path), now)
	}
	if err == nil || errors.Is(err, lattice.ErrClock) {
		s.Metrics.clockDifference.Observe(now.Sub(time.UnixMilli(envelope.IssuedAtUnixMs)).Abs().Seconds())
	}
	if err != nil {
		var reason lattice.VerifyError
		if errors.As(err, &reason) {
			s.Metrics.rejections.WithLabelValues(string(reason)).Inc()
		}
		return subject{}, err
	}
	from.compartments = s.Store.compartmentNames(from.label.Compartments)
	return from, nil
}

// requestHeaders returns the headers in the form that Envoy sends without
// encode_raw_headers.
func requestHeaders(r *authv3.AttributeContext_HttpRequest) map[string]string {
	if len(r.GetHeaderMap().GetHeaders()) == 0 {
		return r.GetHeaders()
	}
	headers := map[string]string{}
	for _, h := range r.HeaderMap.Headers {
		value := string(h.RawValue)
		if first, ok := headers[h.Key]; ok {
			value = first + "," + value
		}
		headers[h.Key] = value
	}
	return headers
}

// requestTools returns the MCP tools that a request calls. known is false if the
// request can have a body that Envoy did not send completely.
func requestTools(r *authv3.AttributeContext_HttpRequest, headers map[string]string, methods []string) (tools []string, known bool) {
	body := r.RawBody
	if len(body) == 0 {
		body = []byte(r.Body)
	}
	if headers[partialBodyHeader] == "true" {
		return nil, false
	}
	if len(body) > 0 {
		return mcpTools(headers, body)
	}
	return nil, !canHaveBody(r, headers, methods)
}

// canHaveBody reports whether a request can have a body that the enforcer does
// not have. Envoy removes transfer-encoding before the check, and HTTP/2 does not
// announce a body, so an absent content-length is no proof. A GET without it opens
// an MCP event stream. It has a body only if the client does not obey MCP, or if a
// header replaces the method.
func canHaveBody(r *authv3.AttributeContext_HttpRequest, headers map[string]string, methods []string) bool {
	if r.Size > 0 {
		return true
	}
	if length, ok := headers["content-length"]; ok {
		return length != "0"
	}
	return len(methods) != 1 || methods[0] != http.MethodGet && methods[0] != http.MethodHead
}

func (s *Server) permitted(headers map[string]string, from subject) *authv3.CheckResponse {
	set := map[string]string{}
	if s.ForwardLabel {
		set = map[string]string{
			labelPrefix + "secrecy":      strconv.Itoa(int(from.label.Secrecy)),
			labelPrefix + "integrity":    strconv.Itoa(int(from.label.Integrity)),
			labelPrefix + "compartments": strings.Join(from.compartments, ","),
			labelPrefix + "workload":     from.workload,
			labelPrefix + "declassified": strconv.FormatBool(from.label.Flags&lattice.FlagDeclassified != 0),
		}
	}
	ok := &authv3.OkHttpResponse{}
	// Envoy sets headers before it removes headers, so a name must not be in both lists.
	remove := map[string]bool{lattice.FlowHeader: true, leaseHeader: true}
	for name := range headers {
		if strings.HasPrefix(name, headerPrefix) {
			remove[name] = true
		}
	}
	for name, value := range set {
		if value == "" {
			continue
		}
		ok.Headers = append(ok.Headers, header(name, value))
		delete(remove, name)
	}
	for name := range remove {
		ok.HeadersToRemove = append(ok.HeadersToRemove, name)
	}
	return &authv3.CheckResponse{
		Status:       &rpcstatus.Status{Code: int32(codes.OK)},
		HttpResponse: &authv3.CheckResponse_OkResponse{OkResponse: ok},
	}
}

func denied(d decision) *authv3.CheckResponse {
	response := &authv3.DeniedHttpResponse{
		Status: &typev3.HttpStatus{Code: typev3.StatusCode(d.status)},
		Body:   d.reason + "\n",
	}
	if d.declassifier != "" {
		response.Headers = []*corev3.HeaderValueOption{header(declassifierHeader, d.declassifier)}
	}
	return &authv3.CheckResponse{
		Status:       &rpcstatus.Status{Code: int32(codes.PermissionDenied), Message: d.reason},
		HttpResponse: &authv3.CheckResponse_DeniedResponse{DeniedResponse: response},
	}
}

func header(name, value string) *corev3.HeaderValueOption {
	return &corev3.HeaderValueOption{
		Header:       &corev3.HeaderValue{Key: name, Value: value},
		AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
	}
}
