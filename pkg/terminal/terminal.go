// Package terminal writes text that a terminal cannot execute. The text of a pod, a node,
// or a file can have characters that control the terminal of the reader.
package terminal

import (
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf16"
)

// Writer escapes all text except tabs and new lines. The text of one call must have
// complete characters.
type Writer struct{ io.Writer }

// Write writes the text of b.
func (w Writer) Write(b []byte) (int, error) {
	if _, err := io.WriteString(w.Writer, Escape(string(b), "\t\n")); err != nil {
		return 0, err
	}
	return len(b), nil
}

// Escape replaces each character that is not printable and not in keep with its JSON
// form, for example \u001b. Thus the meaning of a JSON document does not change.
func Escape(s, keep string) string {
	var out strings.Builder
	for _, r := range s {
		switch {
		case unicode.IsPrint(r) || strings.ContainsRune(keep, r):
			out.WriteRune(r)
		case r > 0xffff:
			high, low := utf16.EncodeRune(r)
			_, _ = fmt.Fprintf(&out, `\u%04x\u%04x`, high, low)
		default:
			_, _ = fmt.Fprintf(&out, `\u%04x`, r)
		}
	}
	return out.String()
}
