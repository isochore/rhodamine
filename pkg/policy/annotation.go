package policy

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/isochore/rhodamine/api/v1alpha1"
	"github.com/isochore/rhodamine/pkg/lattice"
)

// AnnotatedLabel reads the label annotations of an object. A value that is not
// valid gives the strictest value, and an error.
func AnnotatedLabel(o metav1.Object, dictionary *v1alpha1.CompartmentDictionary, source string) (label lattice.Label, found bool, err error) {
	annotations := o.GetAnnotations()
	label = lattice.Bottom
	var faults []string
	if v, ok := annotations[v1alpha1.AnnotationSecrecy]; ok {
		found = true
		n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 8)
		if err != nil {
			n = math.MaxUint8
			faults = append(faults, v1alpha1.AnnotationSecrecy)
		}
		label.Secrecy = uint8(n)
	}
	if v, ok := annotations[v1alpha1.AnnotationIntegrity]; ok {
		found = true
		n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 8)
		if err != nil {
			n = 0
			faults = append(faults, v1alpha1.AnnotationIntegrity)
		}
		label.Integrity = uint8(n)
	}
	if v, ok := annotations[v1alpha1.AnnotationCompartments]; ok {
		found = true
		var names []v1alpha1.CompartmentName
		for name := range strings.SplitSeq(v, ",") {
			if name = strings.TrimSpace(name); name != "" {
				names = append(names, v1alpha1.CompartmentName(name))
			}
		}
		mask, known := Compartments(dictionary, names)
		if !known {
			mask = math.MaxUint64
			faults = append(faults, v1alpha1.AnnotationCompartments)
		}
		label.Compartments = mask
	}
	if !found {
		return lattice.Bottom, false, nil
	}
	label.Lineage = lattice.Lineage(source)
	if len(faults) > 0 {
		err = fmt.Errorf("%s has a value that is not valid in %s; the strictest value applies", source, strings.Join(faults, ", "))
	}
	return label, true, err
}
