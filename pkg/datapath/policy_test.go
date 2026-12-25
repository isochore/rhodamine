//go:build linux

package datapath

import (
	"encoding/binary"
	"testing"

	"google.golang.org/protobuf/proto"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
)

// The agent gets the policy sets through the network.
func TestCompileRejects(t *testing.T) {
	valid := guard("10.1.0.0/16", &pb.Rule{})
	valid.Fqdns = []*pb.FqdnRule{{Pattern: "*.example.com", Port: 443, Protocol: 6, Rule: 1}}
	valid.ExternalRule = 1
	if _, err := compile(1, valid); err != nil {
		t.Fatalf("compile() of a valid set = %v", err)
	}
	if _, err := compile(0, valid); err == nil {
		t.Error("compile() with the ID 0 = nil, want an error")
	}
	tests := []struct {
		name string
		edit func(*pb.PolicySet)
	}{
		{"rule without an index", func(s *pb.PolicySet) { s.Rules[0].Index = 0 }},
		{"secrecy out of range", func(s *pb.PolicySet) { s.Rules[0].Source = &pb.Label{Secrecy: 256} }},
		{"guard out of range", func(s *pb.PolicySet) { s.Rules[0].Enforce = &pb.Guard{MaxSecrecy: 256} }},
		{"external rule that does not exist", func(s *pb.PolicySet) { s.ExternalRule = 2 }},
		{"pattern with a rule that does not exist", func(s *pb.PolicySet) { s.Fqdns[0].Rule = 2 }},
		{"pattern with a port and no protocol", func(s *pb.PolicySet) { s.Fqdns[0].Protocol = 0 }},
		{"prefix with a rule that does not exist", func(s *pb.PolicySet) { s.Prefixes[0].Rule = 2 }},
		{"prefix without a rule", func(s *pb.PolicySet) { s.Prefixes[0].Rule = 0 }},
		{"IPv4 address with 4 bytes", func(s *pb.PolicySet) { s.Prefixes[0].Address = s.Prefixes[0].Address[12:] }},
		{"no address", func(s *pb.PolicySet) { s.Prefixes[0].Address = nil }},
		{"prefix length", func(s *pb.PolicySet) { s.Prefixes[0].Length = 129 }},
		{"host bits", func(s *pb.PolicySet) { s.Prefixes[0].Length = 100 }},
		{"port without a protocol", func(s *pb.PolicySet) { s.Prefixes[0].Port = 80 }},
		{"protocol without a port", func(s *pb.PolicySet) { s.Prefixes[0].Protocol = 6 }},
		{"port out of range", func(s *pb.PolicySet) { s.Prefixes[0].Port, s.Prefixes[0].Protocol = 1<<16, 6 }},
		{"protocol out of range", func(s *pb.PolicySet) { s.Prefixes[0].Port, s.Prefixes[0].Protocol = 1, 1<<8 }},
		{"two equal prefixes", func(s *pb.PolicySet) { s.Prefixes = append(s.Prefixes, s.Prefixes[0]) }},
	}
	for _, tt := range tests {
		set := proto.CloneOf(valid)
		tt.edit(set)
		if _, err := compile(1, set); err == nil {
			t.Errorf("%s: compile() = nil, want an error", tt.name)
		}
	}
}

// A policy set that does not fit leaves no rules.
func TestPolicyTooLarge(t *testing.T) {
	n := newNode(t)
	set := guard("10.1.0.0/16", &pb.Rule{})
	for i := range n.core.Maps[coreMapRules].MaxEntries() {
		address := make([]byte, 16)
		address[0] = 0xfd
		binary.BigEndian.PutUint32(address[12:], i)
		set.Prefixes = append(set.Prefixes, &pb.Prefix{Address: address, Length: 128, Rule: 1})
	}
	if err := n.WritePolicy(policyID, set); err == nil {
		t.Error("WritePolicy() of a large set = nil, want an error")
	}
	if ids, err := n.Policies(); err != nil || len(ids) != 0 {
		t.Errorf("Policies() = %v, %v, want none", ids, err)
	}
}
