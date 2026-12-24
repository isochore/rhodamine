package agent

import (
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"

	pb "github.com/isoyuki/laminar/api/proto/v1alpha1"
)

var (
	hostName = regexp.MustCompile(`^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$`)

	knownMethods = []string{
		"", http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodConnect, http.MethodOptions, http.MethodTrace,
	}
)

const (
	maxHostName  = 253
	hiddenName   = "*"
	otherMethod  = "_OTHER" // OpenTelemetry value for an unknown method
	clusterShort = ".svc"
)

// redact removes the parts of an event that a pod can use to send data out
// (RFC section 8.5). A blocked request must not leave the node as an event.
func redact(e *pb.Event, s *pb.Settings) {
	var internal bool
	e.Destination, internal = redactDestination(e.Destination, s)
	if i := strings.IndexAny(e.Path, "?#"); i >= 0 {
		e.Path = e.Path[:i]
	}
	if !internal {
		e.Path = ""
	}
	if !slices.Contains(knownMethods, e.Method) {
		e.Method = otherMethod
	}
}

// redactDestination returns a destination that is safe to export, and reports
// whether it is in the cluster.
func redactDestination(destination string, s *pb.Settings) (string, bool) {
	if destination == "" {
		return "", false
	}
	// A zone is free text, so the result comes from the parsed address.
	if ap, err := netip.ParseAddrPort(destination); err == nil {
		addr := ap.Addr().WithZone("")
		return netip.AddrPortFrom(addr, ap.Port()).String(), isInternal(addr, s)
	}
	if addr, err := netip.ParseAddr(destination); err == nil {
		addr = addr.WithZone("")
		return addr.String(), isInternal(addr, s)
	}
	host, port := destination, ""
	if i := strings.LastIndexByte(destination, ':'); i >= 0 {
		if n, err := strconv.ParseUint(destination[i+1:], 10, 16); err == nil {
			host, port = destination[:i], ":"+strconv.FormatUint(n, 10)
		}
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if len(host) > maxHostName || !hostName.MatchString(host) {
		return hiddenName + port, false
	}
	domain := s.GetClusterDomain()
	if strings.HasSuffix(host, clusterShort) || (domain != "" && strings.HasSuffix(host, "."+domain)) {
		return host + port, true
	}
	registered, err := publicsuffix.EffectiveTLDPlusOne(host)
	switch {
	case err != nil:
		return hiddenName + port, false
	case registered == host:
		return host + port, false
	default:
		return hiddenName + "." + registered + port, false
	}
}

func isInternal(addr netip.Addr, s *pb.Settings) bool {
	return slices.ContainsFunc(s.GetInternalCidrs(), func(cidr string) bool {
		p, err := netip.ParsePrefix(cidr)
		return err == nil && p.Contains(addr.Unmap())
	})
}
