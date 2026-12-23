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

// guardApplies reports whether the L7 conditions of a guard match a request. If
// the tools are not known, the tool condition matches.
func guardApplies(g *pb.SinkGuard, method string, tools []string, known bool) bool {
	methodMatches := len(g.HttpMethods) == 0 ||
		slices.ContainsFunc(g.HttpMethods, func(m string) bool { return strings.EqualFold(m, method) })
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

// mcpTools returns the names of the tools that an MCP message or batch calls.
// known is false if the body is not a JSON-RPC message that all parsers read in
// the same way. Some servers ignore the case of names, and parsers disagree
// about the second of two equal names, so the first is accepted and the second
// is an error.
func mcpTools(body []byte) (tools []string, known bool) {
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
