package policy

import (
	"encoding/json"
	"os"
	"testing"
)

func TestIsCredentialHeader(t *testing.T) {
	b, err := os.ReadFile("../../test/vectors/sink.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Names []struct {
			Name   string
			Want   bool
			Header *bool // is absent if it is the same as Want
		} `json:"is_identity"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Names {
		want := c.Want && (c.Header == nil || *c.Header)
		if got := IsCredentialHeader(c.Name); got != want {
			t.Errorf("IsCredentialHeader(%q) = %v, want %v", c.Name, got, want)
		}
	}
}
