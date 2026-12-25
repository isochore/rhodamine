package enforcer

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"

	"github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
)

// This file is the same code as crates/lattice/src/sink.rs, and
// test/vectors/sink.json keeps the two equal.

// hasPrefix reports whether some server reads the name of a header as one that starts
// with prefix. A server that makes a variable from the name, as CGI does, reads _ as -.
// Some servers do this with each character that is not a letter or a digit. The names
// are in lowercase.
func hasPrefix(name, prefix string) bool {
	if len(name) < len(prefix) {
		return false
	}
	for i := range len(prefix) {
		c := name[i]
		isAlphanumeric := 'a' <= c && c <= 'z' || '0' <= c && c <= '9'
		if c != prefix[i] && (prefix[i] != '-' || isAlphanumeric) {
			return false
		}
	}
	return true
}

// isReserved reports whether only Rhodamine can set the header with this name, in lowercase.
func isReserved(name string) bool {
	return hasPrefix(name, headerPrefix)
}

// headerValues returns the values that some server reads for a header.
func headerValues(headers map[string]string, name string) []string {
	var values []string
	for n, value := range headers {
		if len(n) == len(name) && hasPrefix(n, name) {
			values = append(values, value)
		}
	}
	return values
}

// requestMethods returns each method that a server can use for a request: the
// method of the request, and the values of the headers with which some frameworks
// replace it. The result is empty if a value has a character that no guard can have
// in a method, because Envoy can change such a character and a framework can remove it.
func requestMethods(method string, headers map[string]string) []string {
	var methods []string
	separator := func(r rune) bool { return strings.ContainsRune(", \t", r) }
	other := func(r rune) bool { return (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') && r != '-' }
	values := []string{method}
	for _, name := range []string{"x-http-method-override", "x-http-method", "x-method-override"} {
		values = append(values, headerValues(headers, name)...)
	}
	for _, value := range values {
		for _, item := range strings.FieldsFunc(value, separator) {
			if strings.ContainsFunc(item, other) {
				return nil
			}
			methods = append(methods, item)
		}
	}
	return methods
}

// guardApplies reports whether the L7 conditions of a guard, except jsonFields, match a request.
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
	codings := headerValues(headers, "content-encoding")
	if len(codings) > 1 || len(codings) == 1 && !strings.EqualFold(codings[0], "identity") {
		return false
	}
	contentType := strings.Join(headerValues(headers, "content-type"), ",")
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

// maxJSONDepth is the largest number of arrays and objects around a value.
const maxJSONDepth = 128

// hasJSONField reports whether the condition jsonFields of a guard matches a request
// with this body. It matches a document that has one of the members at any depth, a body
// that is not one valid JSON document, and a NUL in a name or in a value with a pattern.
// A server can find different members in a form with the same bytes, so the content type
// must be JSON.
func hasJSONField(headers map[string]string, body []byte, fields []*pb.JsonField) bool {
	if len(body) == 0 {
		return false
	}
	essence, _, _ := strings.Cut(strings.Join(headerValues(headers, "content-type"), ","), ";")
	if !isUTF8(headers) || !strings.EqualFold(strings.Trim(essence, " \t"), "application/json") {
		return true
	}
	decoder := jsontext.NewDecoder(bytes.NewReader(body), jsontext.AllowDuplicateNames(true))
	if found, err := findJSONField(decoder, fields, nil, 0); found || err != nil {
		return true
	}
	_, err := decoder.ReadToken()
	return !errors.Is(err, io.EOF)
}

// findJSONField reads one value. current has the fields with this value.
func findJSONField(d *jsontext.Decoder, fields, current []*pb.JsonField, depth int) (bool, error) {
	token, err := d.ReadToken()
	if err != nil {
		return false, err
	}
	kind := token.Kind()
	switch kind {
	case '{', '[':
		if depth == maxJSONDepth {
			return false, errors.New("the document is too deep")
		}
	case '0':
		// One number can have more than one text, so each pattern matches it.
		return len(current) > 0, nil
	default:
		return slices.ContainsFunc(current, func(f *pb.JsonField) bool { return matchesValue(f, token.String()) }), nil
	}
	for end := kind + 2; d.PeekKind() != end; {
		if kind == '{' {
			token, err := d.ReadToken()
			if err != nil {
				return false, err
			}
			name := foldName(token.String())
			if hasNUL(name) {
				return true, nil
			}
			current = nil
			for _, f := range fields {
				if foldName(f.Name) != name {
					continue
				}
				if len(f.Values) == 0 {
					return true, nil
				}
				current = append(current, f)
			}
		}
		if found, err := findJSONField(d, fields, current, depth+1); found || err != nil {
			return found, err
		}
	}
	_, err = d.ReadToken()
	return false, err
}

// matchesValue compares a value with the patterns of a field. Parsers of URLs remove
// white space and control characters, so the comparison ignores them.
func matchesValue(f *pb.JsonField, value string) bool {
	if hasNUL(value) {
		return true
	}
	text := []rune(strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == '\ufeff' {
			return -1
		}
		return foldCase(r)
	}, value))
	return slices.ContainsFunc(f.Values, func(glob string) bool {
		return globMatches([]rune(strings.Map(foldCase, glob)), text)
	})
}

// hasNUL reports whether a server with strings of C reads only a part of the text.
func hasNUL(text string) bool { return strings.ContainsRune(text, 0) }

// mcpTools returns the names of the tools that an MCP message or batch calls.
// known is false if the body is not a JSON-RPC message that all servers read in
// the same way.
func mcpTools(headers map[string]string, body []byte) (tools []string, known bool) {
	if !isUTF8(headers) {
		return nil, false
	}
	body = bytes.TrimLeft(body, " \t\r\n")
	messages := []jsontext.Value{body}
	if bytes.HasPrefix(body, []byte("[")) && json.Unmarshal(body, &messages) != nil {
		return nil, false
	}
	for _, m := range messages {
		var method string
		var params jsontext.Value
		if members(m, map[string]any{"method": &method, "params": &params}) != nil || hasNUL(method) {
			return nil, false
		}
		if method != "tools/call" {
			if params != nil && params.Kind() != 'n' && members(params, nil) != nil {
				return nil, false
			}
			continue
		}
		var name *string
		if members(params, map[string]any{"name": &name}) != nil || name == nil || hasNUL(*name) {
			return nil, false
		}
		tools = append(tools, *name)
	}
	return tools, true
}

// members decodes the members of a JSON object into the targets with their
// names. Some parsers ignore the case and the separators of names, and parsers
// disagree about the second of two equal names, so two names that match one
// target are an error. A name that matches only before a NUL is also an error, because a
// server with strings of C does not read the rest.
func members(object jsontext.Value, targets map[string]any) error {
	var all map[string]jsontext.Value
	if err := json.Unmarshal(object, &all); err != nil {
		return err
	}
	if all == nil {
		return errors.New("the value is not an object")
	}
	for name, value := range all {
		start, _, isShort := strings.Cut(name, "\x00")
		name = foldName(start)
		target, ok := targets[name]
		if !ok {
			continue
		}
		if target == nil || isShort {
			return errors.New("a member is ambiguous")
		}
		if err := json.Unmarshal(value, target); err != nil {
			return err
		}
		targets[name] = nil
	}
	return nil
}

// foldName returns one form for all names that some parser reads as the same
// name. For example, encoding/json/v2 of Go can ignore _ and -, and fastjson2 of
// Java also spaces.
func foldName(name string) string {
	return strings.Map(func(r rune) rune {
		if r == '_' || r == '-' || r == ' ' {
			return -1
		}
		return foldCase(r)
	}, name)
}

// foldCase returns the lowercase form of an ASCII letter. The letters outside ASCII are
// equal to these letters in Unicode case folding, or in String.equalsIgnoreCase of Java.
func foldCase(r rune) rune {
	switch {
	case r == '\u0130' || r == '\u0131':
		return 'i'
	case r == '\u017f':
		return 's'
	case r == '\u212a':
		return 'k'
	case 'A' <= r && r <= 'Z':
		return r - 'A' + 'a'
	default:
		return r
	}
}

// declassifierURI returns the endpoint of a binding, or its Kubernetes API path
// if it has no endpoint.
func declassifierURI(b *pb.DeclassifierBinding) string {
	if b.Endpoint != "" {
		return b.Endpoint
	}
	return fmt.Sprintf("/apis/rhodamine.isochore.github.io/v1alpha1/namespaces/%s/declassifierbindings/%s", b.Namespace, b.Name)
}
