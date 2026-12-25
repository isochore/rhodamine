package enforcer

import (
	"bytes"
	"fmt"
	"slices"
	"strings"

	"github.com/go-json-experiment/json"

	pb "github.com/isoyuki/laminar/api/proto/v1alpha1"
)

// This file is the same code as crates/lattice/src/sink.rs, and
// test/vectors/sink.json keeps the two equal.

// requestMethods returns each method that a server can use for a request: the
// method of the request, and the values of the headers with which some frameworks
// replace it. The result is empty if a value has a character that no guard can have
// in a method, because Envoy can change such a character and a framework can remove it.
func requestMethods(method string, headers map[string]string) []string {
	var methods []string
	separator := func(r rune) bool { return strings.ContainsRune(", \t", r) }
	other := func(r rune) bool { return (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') && r != '-' }
	for _, value := range []string{method, headers["x-http-method-override"], headers["x-http-method"], headers["x-method-override"]} {
		for _, item := range strings.FieldsFunc(value, separator) {
			if strings.ContainsFunc(item, other) {
				return nil
			}
			methods = append(methods, item)
		}
	}
	return methods
}

// guardApplies reports whether the L7 conditions of a guard match a request.
// methods is the result of requestMethods. A condition matches if its values are
// not known.
func guardApplies(g *pb.SinkGuard, methods, tools []string, known bool) bool {
	methodMatches := len(g.HttpMethods) == 0 || len(methods) == 0 ||
		slices.ContainsFunc(methods, func(method string) bool {
			return slices.ContainsFunc(g.HttpMethods, func(m string) bool { return strings.EqualFold(m, method) })
		})
	toolMatches := len(g.McpTools) == 0 || !known ||
		slices.ContainsFunc(tools, func(tool string) bool {
			return slices.ContainsFunc(g.McpTools, func(glob string) bool { return globMatches([]rune(glob), []rune(tool)) })
		})
	return methodMatches && toolMatches
}

// globMatches matches a pattern in which * stands for any text and ? for one character.
func globMatches(pattern, text []rune) bool {
	p, t := 0, 0
	afterStar, taken := -1, 0
	for t < len(text) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			p++
			afterStar, taken = p, t
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == text[t]):
			p++
			t++
		case afterStar >= 0:
			taken++
			p, t = afterStar, taken
		default:
			return false
		}
	}
	return strings.Trim(string(pattern[p:]), "*") == ""
}

// isUTF8 reports whether each server decodes the body of a message as UTF-8 without
// a content coding. Some servers use the charset of the content type, and with UTF-7
// they read different text in the same bytes. They do not read an unusual or repeated
// header in the same way, so the result is then false. A repeated header has its
// values in one list with commas.
func isUTF8(headers map[string]string) bool {
	if coding, ok := headers["content-encoding"]; ok && !strings.EqualFold(coding, "identity") {
		return false
	}
	contentType := headers["content-type"]
	unusual := func(r rune) bool {
		return (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') && (r < '0' || r > '9') && !strings.ContainsRune(" \t\"+-./:;=_", r)
	}
	if strings.ContainsFunc(contentType, unusual) {
		return false
	}
	contentType = strings.ToLower(contentType)
	switch strings.Count(contentType, "charset") {
	case 0:
		return true
	case 1:
		return slices.ContainsFunc(strings.Split(contentType, ";"), func(p string) bool {
			p = strings.TrimSpace(p)
			return p == "charset=utf-8" || p == `charset="utf-8"`
		})
	default:
		return false
	}
}

// mcpTools returns the names of the tools that an MCP message or batch calls.
// known is false if the body is not a JSON-RPC message that all servers read in
// the same way. Some servers ignore the case of names, and parsers disagree
// about the second of two equal names, so the first is accepted and the second
// is an error.
func mcpTools(headers map[string]string, body []byte) (tools []string, known bool) {
	if !isUTF8(headers) {
		return nil, false
	}
	type message struct {
		Method string `json:"method"`
		Params *struct {
			Name *string `json:"name"`
		} `json:"params"`
	}
	var messages []*message
	body = bytes.TrimLeft(body, " \t\r\n")
	target := any(&messages)
	if !bytes.HasPrefix(body, []byte("[")) {
		messages = make([]*message, 1)
		target = &messages[0]
	}
	if json.Unmarshal(body, target, json.MatchCaseInsensitiveNames(true)) != nil {
		return nil, false
	}
	for _, m := range messages {
		switch {
		case m == nil:
			return nil, false
		case m.Method != "tools/call":
		case m.Params == nil || m.Params.Name == nil:
			return nil, false
		default:
			tools = append(tools, *m.Params.Name)
		}
	}
	return tools, true
}

// declassifierURI returns the endpoint of a binding, or its Kubernetes API path
// if it has no endpoint.
func declassifierURI(b *pb.DeclassifierBinding) string {
	if b.Endpoint != "" {
		return b.Endpoint
	}
	return fmt.Sprintf("/apis/laminar.yukiku.me/v1alpha1/namespaces/%s/declassifierbindings/%s", b.Namespace, b.Name)
}
