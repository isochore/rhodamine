package controller

import (
	"math"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/isoyuki/laminar/api/v1alpha1"
)

func TestDictionaryRecord(t *testing.T) {
	epoch := func(n int32, bits map[string]int32) *v1alpha1.DictionaryEpoch {
		return &v1alpha1.DictionaryEpoch{Epoch: n, Bits: bits}
	}
	type bits = map[string]int32
	previous, current := epoch(300, bits{"A": 9}), epoch(301, bits{"A": 0, "B": 1})
	stored := dictionaryRecord{Current: current, Previous: previous}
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
		{"addition", stored, 301, bits{"A": 0, "B": 1, "C": 2}, dictionaryRecord{epoch(301, bits{"A": 0, "B": 1, "C": 2}), previous}, ""},
		{"higher_epoch", stored, 302, bits{"A": 1}, dictionaryRecord{epoch(302, bits{"A": 1}), current}, ""},
		{"highest_epoch", stored, 556, bits{"A": 1}, dictionaryRecord{epoch(556, bits{"A": 1}), current}, ""},
		{"same_low_bits_of_epoch", stored, 557, bits{"A": 1}, stored, "the highest is 556"},
		{"moved_bit", stored, 301, bits{"A": 0, "B": 2}, stored, "the lowest permitted epoch is 302"},
		{"swapped_bits", stored, 301, bits{"A": 1, "B": 0}, stored, "the lowest permitted epoch is 302"},
		{"removed", stored, 301, bits{"A": 0}, stored, "the lowest permitted epoch is 302"},
		{"lower_epoch_with_moved_bit", stored, 1, bits{"A": 1}, stored, "the lowest permitted epoch is 302"},
		{"lower_epoch_with_same_bits", stored, 1, bits{"A": 0, "B": 1}, stored, "the lowest permitted epoch is 301"},
		{"last_epoch", dictionaryRecord{Current: epoch(math.MaxInt32, bits{"A": 0})}, 1, nil, dictionaryRecord{Current: epoch(math.MaxInt32, bits{"A": 0})}, "the lowest permitted epoch is 2147483648"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			spec := v1alpha1.CompartmentDictionarySpec{Epoch: tt.epoch}
			for name, bit := range tt.bits {
				spec.Compartments = append(spec.Compartments, v1alpha1.Compartment{Name: v1alpha1.CompartmentName(name), BitIndex: bit})
			}
			got, err := tt.record.accept(spec)
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("record (-want +got):\n%s", diff)
			}
			if (err != nil) != (tt.message != "") || err != nil && !strings.Contains(err.Error(), tt.message) {
				t.Errorf("error = %v, want %q", err, tt.message)
			}
		})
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
