package terminal

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"unicode"
)

func TestEscape(t *testing.T) {
	tests := []struct{ name, text, keep, want string }{
		{"printable", "Kōbe 日本 1/2 \\u001b", "", "Kōbe 日本 1/2 \\u001b"},
		{"control", "a\x1b[2K\r\u007f\u009b", "", `a\u001b[2K\u000d\u007f\u009b`},
		{"direction", "a\u202eb", "", `a\u202eb`},
		{"two_units", "\U000e0001", "", `\udb40\udc01`},
		{"not_utf8", "a\x9bb", "", "a\ufffdb"},
		{"line", "a\tb\n", "", `a\u0009b\u000a`},
		{"keep", "a\tb\n\r", "\t\n", "a\tb\n\\u000d"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Escape(tt.text, tt.keep); got != tt.want {
				t.Errorf("Escape(%q, %q) = %q, want %q", tt.text, tt.keep, got, tt.want)
			}
		})
	}
}

func TestWriterKeepsTheMeaningOfJSON(t *testing.T) {
	var all strings.Builder
	for r := range rune(unicode.MaxRune + 1) {
		all.WriteRune(r) // a surrogate becomes U+FFFD
	}
	want := map[string]string{"a": all.String()}
	var out bytes.Buffer
	encoder := json.NewEncoder(Writer{&out})
	encoder.SetIndent("", "\t")
	if err := encoder.Encode(want); err != nil {
		t.Fatal(err)
	}
	if i := strings.IndexFunc(out.String(), func(r rune) bool { return !unicode.IsPrint(r) && r != '\n' && r != '\t' }); i >= 0 {
		t.Errorf("the output has the character %q", out.String()[i:i+4])
	}
	var got map[string]string
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || got["a"] != want["a"] {
		t.Errorf("the meaning of the JSON document changed: %v", err)
	}
}
