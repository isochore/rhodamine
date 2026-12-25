package enforcer

import (
	"encoding/json"
	"os"
	"slices"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
)

func TestSinkVectors(t *testing.T) {
	var v struct {
		MCPTools []struct {
			Name, Body string
			Headers    [][2]string
			Want       *[]string
		} `json:"mcp_tools"`
		RequestMethods []struct {
			Name, Method string
			Headers      map[string]string
			Want         []string
		} `json:"request_methods"`
		IsReserved []struct {
			Name string
			Want bool
		} `json:"is_reserved"`
		GuardApplies []struct {
			Name        string
			HTTPMethods []string `json:"http_methods"`
			MCPTools    []string `json:"mcp_tools"`
			Methods     []string
			Tools       *[]string
			Want        bool
		} `json:"guard_applies"`
		DeclassifierURI []struct{ Namespace, Name, Endpoint, Want string } `json:"declassifier_uri"`
	}
	b, err := os.ReadFile("../../test/vectors/sink.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	optional := func(tools *[]string) ([]string, bool) {
		if tools == nil {
			return nil, false
		}
		return *tools, true
	}
	for _, c := range v.MCPTools {
		want, wantKnown := optional(c.Want)
		var list corev3.HeaderMap
		for _, h := range c.Headers {
			list.Headers = append(list.Headers, &corev3.HeaderValue{Key: h[0], RawValue: []byte(h[1])})
		}
		headers := requestHeaders(&authv3.AttributeContext_HttpRequest{HeaderMap: &list})
		if got, known := mcpTools(headers, []byte(c.Body)); known != wantKnown || !slices.Equal(got, want) {
			t.Errorf("%s: mcpTools(%q, %s) = %q, %v, want %q, %v", c.Name, headers, c.Body, got, known, want, wantKnown)
		}
	}
	for _, c := range v.RequestMethods {
		got := requestMethods(c.Method, c.Headers)
		if slices.Sort(got); !slices.Equal(got, c.Want) {
			t.Errorf("%s: requestMethods(%q, %q) = %q, want %q", c.Name, c.Method, c.Headers, got, c.Want)
		}
	}
	for _, c := range v.IsReserved {
		if got := isReserved(c.Name); got != c.Want {
			t.Errorf("isReserved(%q) = %v, want %v", c.Name, got, c.Want)
		}
	}
	for _, c := range v.GuardApplies {
		tools, known := optional(c.Tools)
		if got := guardApplies(&pb.SinkGuard{HttpMethods: c.HTTPMethods, McpTools: c.MCPTools}, c.Methods, tools, known); got != c.Want {
			t.Errorf("%s: guardApplies() = %v, want %v", c.Name, got, c.Want)
		}
	}
	for _, c := range v.DeclassifierURI {
		if got := declassifierURI(&pb.DeclassifierBinding{Namespace: c.Namespace, Name: c.Name, Endpoint: c.Endpoint}); got != c.Want {
			t.Errorf("declassifierURI() = %q, want %q", got, c.Want)
		}
	}
}
