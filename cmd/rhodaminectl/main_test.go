package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
)

func TestMain(m *testing.M) {
	if os.Getenv("RHODAMINECTL") != "" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// A policy file controls the text of each result.
func TestOutputDoesNotControlTheTerminal(t *testing.T) {
	const policy = `apiVersion: rhodamine.isochore.github.io/v1alpha1
kind: FlowLatticePolicy
metadata: {name: "a\e[2K\x9b2K\u202e", namespace: default}
spec: {workloadSelector: {}, sources: [{name: "b\e[2K\x9b2K", match: {cidrBlocks: [invalid]}, applyLabel: {integrityTier: 0, secrecyTier: 0}}]}
`
	tests := []struct {
		name, content string
		args          []string
	}{
		{"error", `kind: !!int "\e[2K\r1 policies, no findings\n1 policies, no findings\n\e[8m"`, nil},
		{"table", policy, nil},
		{"json", policy, []string{"-o", "json"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "policy.yaml")
			if err := os.WriteFile(file, []byte(tt.content), 0o600); err != nil {
				t.Fatal(err)
			}
			c := exec.CommandContext(t.Context(), os.Args[0], append([]string{"policy", "lint", "-f", file}, tt.args...)...)
			c.Env = append(os.Environ(), "RHODAMINECTL=1")
			b, err := c.CombinedOutput()
			out := string(b)
			if err == nil {
				t.Error("the exit status is 0, want 1")
			}
			if strings.ContainsFunc(out, func(r rune) bool { return r != '\n' && !unicode.IsPrint(r) }) {
				t.Errorf("the output has a character that is not printable: %q", out)
			}
			if !strings.Contains(out, `\u001b[2K`) {
				t.Errorf("the output does not show the text of the file: %q", out)
			}
			if strings.Contains(out, "\n1 policies") {
				t.Errorf("a line of the output is only text of the file: %q", out)
			}
		})
	}
}
