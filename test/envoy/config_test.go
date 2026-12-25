//go:build envoy

package envoy

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/isochore/rhodamine/pkg/lattice"
)

type object = map[string]any

// listener is one configuration of a gateway. The test makes it twice, with the
// enforcer and with the filter.
type listener struct {
	sinks    []string
	mode     string
	withBody bool
}

var listeners = map[string]listener{
	"guarded":  {sinks: []string{"prod/ledger/all", "prod/ledger/audit"}},
	"changes":  {sinks: []string{"prod/ledger/changes"}},
	"mcp":      {sinks: []string{"prod/ledger/payout"}, withBody: true},
	"async":    {sinks: []string{"prod/ledger/async"}},
	"json":     {sinks: []string{"prod/ledger/field"}, withBody: true},
	"both":     {sinks: []string{"prod/ledger/payout", "prod/ledger/changes"}, withBody: true},
	"redirect": {sinks: []string{"prod/ledger/payout", "prod/ledger/async"}, withBody: true},
	"unknown":  {sinks: []string{"prod/ledger/none"}},
	"optional": {sinks: []string{"prod/ledger/changes"}, mode: "optional"},
	"ingress":  {sinks: []string{"prod/ledger/changes"}, mode: "ingress"},
}

type addresses struct {
	upstream, extAuthz, bundle string
	// listeners has the address of each listener, by "<kind>/<name>".
	listeners map[string]string
}

func typed(name string, fields object) object {
	fields["@type"] = "type.googleapis.com/envoy." + name
	return fields
}

func socketAddress(address string) object {
	host, port, _ := strings.Cut(address, ":")
	return object{"socket_address": object{"address": host, "port_value": json.Number(port)}}
}

func writeEnvoyConfig(t *testing.T, path, caFile, wasmFile, token string, a addresses) {
	t.Helper()
	cluster := func(name, address string, http2, tls bool) object {
		c := object{
			"name": name, "type": "STATIC", "connect_timeout": "2s",
			"load_assignment": object{"cluster_name": name, "endpoints": []object{{
				"lb_endpoints": []object{{"endpoint": object{"address": socketAddress(address)}}},
			}}},
		}
		if http2 {
			c["typed_extension_protocol_options"] = object{
				"envoy.extensions.upstreams.http.v3.HttpProtocolOptions": typed("extensions.upstreams.http.v3.HttpProtocolOptions", object{
					"explicit_http_config": object{"http2_protocol_options": object{}},
				}),
			}
		}
		if tls {
			c["transport_socket"] = object{"name": "tls", "typed_config": typed("extensions.transport_sockets.tls.v3.UpstreamTlsContext", object{
				"common_tls_context": object{
					"tls_params":         object{"tls_maximum_protocol_version": "TLSv1_3"},
					"validation_context": object{"trusted_ca": object{"filename": caFile}},
				},
			})}
		}
		return c
	}
	var all []object
	for name, address := range a.listeners {
		kind, name, _ := strings.Cut(name, "/")
		l := listeners[name]
		filters := []object{{"name": "router", "typed_config": typed("extensions.filters.http.router.v3.Router", object{})}}
		route := object{"match": object{"prefix": "/"}, "route": object{"cluster": "upstream"}}
		switch kind {
		case "filter":
			filters = slices.Insert(filters, 0, object{"name": "wasm", "typed_config": wasmFilter(t, l, wasmFile, token)})
		case "enforcer":
			filters = slices.Insert(filters, 0, object{"name": "ext_authz", "typed_config": extAuthz(l)})
			extensions := object{"rhodamine.route": name, "rhodamine.sink": strings.Join(l.sinks, ",")}
			if l.mode != "" {
				extensions["rhodamine.mode"] = l.mode
			}
			route["typed_per_filter_config"] = object{"ext_authz": typed("extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute", object{
				"check_settings": object{"context_extensions": extensions},
			})}
		}
		all = append(all, object{
			"name": kind + "/" + name, "address": socketAddress(address),
			"filter_chains": []object{{"filters": []object{{
				"name": "http", "typed_config": typed("extensions.filters.network.http_connection_manager.v3.HttpConnectionManager", object{
					"stat_prefix": "http",
					"route_config": object{
						"virtual_hosts":             []object{{"name": "all", "domains": []string{"*"}, "routes": []object{route}}},
						"request_headers_to_remove": []string{lattice.FlowHeader},
					},
					"http_filters": filters,
				}),
			}}}},
		})
	}
	b, err := json.Marshal(object{"static_resources": object{
		"listeners": all,
		"clusters": []object{
			cluster("upstream", a.upstream, false, false),
			cluster("enforcer", a.extAuthz, true, true),
			cluster("bundle", a.bundle, false, true),
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func extAuthz(l listener) object {
	config := typed("extensions.filters.http.ext_authz.v3.ExtAuthz", object{
		"transport_api_version": "V3",
		"grpc_service":          object{"envoy_grpc": object{"cluster_name": "enforcer"}, "timeout": "2s"},
	})
	if l.withBody {
		config["with_request_body"] = object{"max_request_bytes": 1024, "allow_partial_message": true}
	}
	return config
}

func wasmFilter(t *testing.T, l listener, wasmFile, token string) object {
	t.Helper()
	config := object{"cluster": "bundle", "sinks": l.sinks}
	if l.mode != "" {
		config["mode"] = l.mode
	}
	b, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	return typed("extensions.filters.http.wasm.v3.Wasm", object{"config": object{
		"configuration": object{"@type": "type.googleapis.com/google.protobuf.StringValue", "value": string(b)},
		"vm_config": object{
			"runtime":               "envoy.wasm.runtime.v8",
			"code":                  object{"local": object{"filename": wasmFile}},
			"environment_variables": object{"key_values": object{"ENFORCER_TOKEN": token}},
		},
	}})
}
