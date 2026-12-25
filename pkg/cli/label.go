package cli

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/isochore/rhodamine/api/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
)

// labelView is a label with the names of its compartments.
type labelView struct {
	Secrecy      uint8    `json:"secrecy"`
	Integrity    uint8    `json:"integrity"`
	Compartments []string `json:"compartments"`
}

// newLabelView uses the bit number of a compartment that has no name.
func newLabelView(l lattice.Label, names map[uint32]string) labelView {
	v := labelView{Secrecy: l.Secrecy, Integrity: l.Integrity, Compartments: []string{}}
	for bit := range uint32(64) {
		if l.Compartments>>bit&1 == 1 {
			v.Compartments = append(v.Compartments, cmp.Or(names[bit], "bit"+strconv.Itoa(int(bit))))
		}
	}
	slices.Sort(v.Compartments)
	return v
}

func (v labelView) String() string {
	return fmt.Sprintf("S=%d C={%s} I=%d", v.Secrecy, strings.Join(v.Compartments, ","), v.Integrity)
}

// compartmentNames uses the status, because the controller can refuse the specification.
func compartmentNames(d *v1alpha1.CompartmentDictionary) map[uint32]string {
	names := map[uint32]string{}
	if d.Status.Current != nil {
		for name, bit := range d.Status.Current.Bits {
			names[uint32(bit)] = name
		}
	}
	return names
}
