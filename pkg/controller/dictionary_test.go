package controller

import (
	"encoding/json"
	"maps"
	"math"
	"os"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/isochore/rhodamine/api/v1alpha1"
)

func TestDictionaryRecord(t *testing.T) {
	epoch := func(n int32, bits map[string]int32) *v1alpha1.DictionaryEpoch {
		return &v1alpha1.DictionaryEpoch{Epoch: n, Bits: bits}
	}
	type bits = map[string]int32
	previous, current := epoch(300, bits{"A": 9}), epoch(301, bits{"A": 0, "B": 1})
	stored := dictionaryRecord{Current: current, Previous: previous}
	removed := dictionaryRecord{Current: epoch(303, bits{"A": 0, "B": 1}), Previous: epoch(302, bits{"A": 0, "B": 1}), Removed: []string{"B"}}
	for _, tt := range []struct {
		name    string
		record  dictionaryRecord
		epoch   int32
		bits    bits
		want    dictionaryRecord
		message string // of the error; empty = accepted
	}{
		{"first", dictionaryRecord{}, 7, bits{"A": 0}, dictionaryRecord{Current: epoch(7, bits{"A": 0})}, ""},
		{"no_change", stored, 301, bits{"A": 0, "B": 1}, stored, ""},
		{"addition", stored, 301, bits{"A": 0, "B": 1, "C": 2}, dictionaryRecord{Current: epoch(301, bits{"A": 0, "B": 1, "C": 2}), Previous: previous}, ""},
		{"higher_epoch", stored, 302, bits{"A": 1, "B": 0}, dictionaryRecord{Current: epoch(302, bits{"A": 1, "B": 0}), Previous: current}, ""},
		{"highest_epoch", stored, 556, bits{"A": 2}, dictionaryRecord{Current: epoch(556, bits{"A": 2, "B": 1}), Previous: current, Removed: []string{"B"}}, ""},
		{"bit_of_a_removed_compartment", stored, 302, bits{"A": 1}, stored, "the bit 1 of A is not permitted"},
		{"new_name_for_a_removed_compartment", stored, 302, bits{"A": 0, "C": 1}, stored, "the bit 1 of C is not permitted"},
		{"addition_on_the_bit_of_a_removed_compartment", removed, 303, bits{"A": 0, "C": 1}, removed, "the bit 1 of C is not permitted"},
		{"later_addition_on_the_bit_of_a_removed_compartment", removed, 304, bits{"A": 0, "C": 1}, removed, "labels can still have it for the removed compartment B"},
		{"addition_after_a_removal", removed, 303, bits{"A": 0, "C": 2}, dictionaryRecord{Current: epoch(303, bits{"A": 0, "B": 1, "C": 2}), Previous: removed.Previous, Removed: removed.Removed}, ""},
		{"removed_compartment_returns", removed, 303, bits{"A": 0, "B": 1}, dictionaryRecord{Current: epoch(303, bits{"A": 0, "B": 1}), Previous: removed.Previous}, ""},
		{"removed_compartment_returns_with_a_different_bit", removed, 304, bits{"A": 0, "B": 3}, dictionaryRecord{Current: epoch(304, bits{"A": 0, "B": 3}), Previous: removed.Current}, ""},
		{"removed_compartment_returns_with_a_different_bit_and_the_same_epoch", removed, 303, bits{"A": 0, "B": 3}, removed, "the lowest permitted epoch is 304"},
		{"same_low_bits_of_epoch", stored, 557, bits{"A": 1}, stored, "the highest is 556"},
		{"moved_bit", stored, 301, bits{"A": 0, "B": 2}, stored, "the lowest permitted epoch is 302"},
		{"swapped_bits", stored, 301, bits{"A": 1, "B": 0}, stored, "the lowest permitted epoch is 302"},
		{"removed", stored, 301, bits{"A": 0}, stored, "the lowest permitted epoch is 302"},
		{"lower_epoch_with_moved_bit", stored, 1, bits{"A": 1}, stored, "the lowest permitted epoch is 302"},
		{"lower_epoch_with_same_bits", stored, 1, bits{"A": 0, "B": 1}, stored, "the lowest permitted epoch is 301"},
		{"last_epoch", dictionaryRecord{Current: epoch(math.MaxInt32, bits{"A": 0})}, 1, nil, dictionaryRecord{Current: epoch(math.MaxInt32, bits{"A": 0})}, "the lowest permitted epoch is 2147483648"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.record.accept(dictionarySpec(tt.epoch, tt.bits))
			if diff := cmp.Diff(tt.want, got, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("record (-want +got):\n%s", diff)
			}
			if (err != nil) != (tt.message != "") || err != nil && !strings.Contains(err.Error(), tt.message) {
				t.Errorf("error = %v, want %q", err, tt.message)
			}
		})
	}
}

func dictionarySpec(epoch int32, bits map[string]int32) v1alpha1.CompartmentDictionarySpec {
	spec := v1alpha1.CompartmentDictionarySpec{Epoch: epoch}
	for name, bit := range bits {
		spec.Compartments = append(spec.Compartments, v1alpha1.Compartment{Name: v1alpha1.CompartmentName(name), BitIndex: bit})
	}
	return spec
}

// A node that did not get the second epoch must find each compartment of the first one.
// The agent and the wire proxy have tests with the same vectors.
func TestDictionaryVectors(t *testing.T) {
	data, err := os.ReadFile("../../test/vectors/dictionary.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Name   string
		Epochs []map[string]int32
		Sent   map[string]uint32
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) == 0 {
		t.Error("the file has no vector")
	}
	for _, v := range vectors {
		var record dictionaryRecord
		for i, bits := range v.Epochs {
			if record, err = record.accept(dictionarySpec(int32(i+1), bits)); err != nil {
				t.Fatalf("%s: %v", v.Name, err)
			}
		}
		if got := record.resource().GetDictionary().Bits; !maps.Equal(got, v.Sent) {
			t.Errorf("%s: the nodes get %v, want %v", v.Name, got, v.Sent)
		}
	}
}

func TestInvalidDictionaryRecord(t *testing.T) {
	for name, data := range map[string]string{
		"no_json":      "x",
		"no_file":      "",
		"no_epoch":     `{}`,
		"high_bit":     `{"current":{"epoch":1,"bits":{"A":64}}}`,
		"negative_bit": `{"current":{"epoch":1},"previous":{"epoch":1,"bits":{"A":-1}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			if r, err := parseDictionaryRecord(map[string][]byte{dictionaryFile: []byte(data)}); err == nil {
				t.Errorf("record = %v, want an error", r)
			}
		})
	}
}
