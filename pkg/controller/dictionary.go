package controller

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
	"github.com/isochore/rhodamine/api/v1alpha1"
)

const (
	compartmentBits = 64
	// A label has the low 8 bits of its epoch.
	labelEpochs = 256
)

// dictionaryRecord has the epochs of the CompartmentDictionary that labels can have.
// It is in a Secret, because labels stay when a user deletes the object and creates
// it again. The API server does not compare the new object with the old one.
type dictionaryRecord struct {
	Current  *v1alpha1.DictionaryEpoch `json:"current,omitempty"`
	Previous *v1alpha1.DictionaryEpoch `json:"previous,omitempty"`
	// Removed has the compartments of Current that the object does not have. A label in use
	// keeps their bits without an end, so no other compartment can have them.
	Removed []string `json:"removed,omitempty"`
}

func parseDictionaryRecord(data map[string][]byte) (dictionaryRecord, error) {
	var r dictionaryRecord
	if len(data) == 0 {
		return r, nil
	}
	if err := json.Unmarshal(data[dictionaryFile], &r); err != nil {
		return dictionaryRecord{}, fmt.Errorf("reading the epochs of the dictionary: %w", err)
	}
	if r.Current == nil {
		return dictionaryRecord{}, errors.New("the epochs of the dictionary have no current epoch")
	}
	for _, e := range []*v1alpha1.DictionaryEpoch{r.Current, r.Previous} {
		if e == nil {
			continue
		}
		for name, bit := range e.Bits {
			if bit < 0 || bit >= compartmentBits {
				return dictionaryRecord{}, fmt.Errorf("the compartment %s of the epoch %d has the bit %d", name, e.Epoch, bit)
			}
		}
	}
	return r, nil
}

// accept returns the record after a change of the dictionary. A change that gives a
// bit of an existing label a new meaning returns the same record and an error.
//
// The new epoch keeps the names of the removed compartments. A node that did not get
// the last epoch finds them there when it translates its labels.
func (r dictionaryRecord) accept(spec v1alpha1.CompartmentDictionarySpec) (dictionaryRecord, error) {
	bits := make(map[string]int32, len(spec.Compartments))
	for _, c := range spec.Compartments {
		bits[string(c.Name)] = c.BitIndex
	}
	next := dictionaryRecord{Current: &v1alpha1.DictionaryEpoch{Epoch: spec.Epoch, Bits: bits}, Previous: r.Previous}
	if r.Current == nil {
		return next, nil
	}
	lowest := int64(r.Current.Epoch)
	for name, bit := range r.Current.Bits {
		b, ok := bits[name]
		if ok && b != bit || !ok && !slices.Contains(r.Removed, name) {
			lowest = int64(r.Current.Epoch) + 1
			break
		}
	}
	highest := int64(r.Current.Epoch) + labelEpochs - 1
	if epoch := int64(spec.Epoch); epoch < lowest || epoch > highest {
		return r, fmt.Errorf("the epoch %d is not permitted, so the compartments of the epoch %d stay in use; for this change, the lowest permitted epoch is %d and the highest is %d",
			epoch, r.Current.Epoch, lowest, highest)
	}
	for _, name := range slices.Sorted(maps.Keys(r.Current.Bits)) {
		if _, ok := bits[name]; ok {
			continue
		}
		bit := r.Current.Bits[name]
		for _, c := range spec.Compartments {
			if c.BitIndex == bit {
				return r, fmt.Errorf("the bit %d of %s is not permitted, so the compartments of the epoch %d stay in use; labels can still have it for the removed compartment %s",
					bit, c.Name, r.Current.Epoch, name)
			}
		}
		bits[name] = bit
		next.Removed = append(next.Removed, name)
	}
	if spec.Epoch != r.Current.Epoch {
		next.Previous = r.Current
	}
	return next, nil
}

// apply returns a dictionary with the grants of o and the compartments of r that are
// not removed.
func (r dictionaryRecord) apply(o *v1alpha1.CompartmentDictionary) *v1alpha1.CompartmentDictionary {
	d := &v1alpha1.CompartmentDictionary{Spec: v1alpha1.CompartmentDictionarySpec{
		Epoch: r.Current.Epoch, DeclassifierGrants: o.Spec.DeclassifierGrants,
	}}
	for name, bit := range r.Current.Bits {
		if !slices.Contains(r.Removed, name) {
			d.Spec.Compartments = append(d.Spec.Compartments, v1alpha1.Compartment{Name: v1alpha1.CompartmentName(name), BitIndex: bit})
		}
	}
	slices.SortFunc(d.Spec.Compartments, func(a, b v1alpha1.Compartment) int { return cmp.Compare(a.BitIndex, b.BitIndex) })
	return d
}

func (r dictionaryRecord) resource() *pb.Resource {
	bits := func(e *v1alpha1.DictionaryEpoch) map[string]uint32 {
		out := make(map[string]uint32, len(e.Bits))
		for name, bit := range e.Bits {
			out[name] = uint32(bit)
		}
		return out
	}
	out := &pb.Dictionary{Epoch: uint32(r.Current.Epoch), Bits: bits(r.Current)}
	if r.Previous != nil {
		out.PreviousEpoch, out.PreviousBits = uint32(r.Previous.Epoch), bits(r.Previous)
	}
	return &pb.Resource{Name: "dictionary", Kind: &pb.Resource_Dictionary{Dictionary: out}}
}
