package agent

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	pb "github.com/isochore/rhodamine/api/proto/v1alpha1"
)

// maxImages is the largest number of digests in a binding.
const maxImages = 64

var sha256Digest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// digests returns the distinct digests in image references of the forms
// "name@sha256:..." and "sha256:...".
func digests(refs []string) []string {
	var out []string
	for _, ref := range refs {
		d := ref[strings.LastIndexByte(ref, '@')+1:]
		if sha256Digest.MatchString(d) && !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	return out
}

// attest checks a declassifier pod against its binding. It returns the digest
// of each image that ran in the pod.
func attest(binding *pb.DeclassifierBinding, pod *pb.Pod, trustDomain string, history *pb.ContainerHistory) ([]string, error) {
	switch {
	case binding == nil:
		return nil, fmt.Errorf("binding %s does not exist", pod.Binding)
	case pod.Namespace != binding.Namespace || pod.ServiceAccount != binding.ServiceAccount || pod.ServiceAccount == "":
		return nil, fmt.Errorf("the ServiceAccount %s/%s does not match", pod.Namespace, pod.ServiceAccount)
	case binding.SpiffeId != "" && binding.SpiffeId != fmt.Sprintf("spiffe://%s/ns/%s/sa/%s", trustDomain, pod.Namespace, pod.ServiceAccount):
		return nil, fmt.Errorf("the SPIFFE ID does not match")
	case pod.ImageOverridden:
		return nil, fmt.Errorf("the pod changes the program or its settings, or has an ephemeral container")
	case history.GetMade() != history.GetSeen():
		return nil, fmt.Errorf("the kubelet made %d containers in the pod, and the agent knows %d", history.GetMade(), history.GetSeen())
	case len(history.GetImages()) == 0:
		return nil, fmt.Errorf("the pod has no container")
	}
	var matched []string
	for _, image := range history.Images {
		i := slices.IndexFunc(image.Digests, func(d string) bool { return slices.Contains(binding.ImageDigests, d) })
		if i < 0 {
			return nil, fmt.Errorf("an image with the digests %v ran in the pod and is not in the binding", image.Digests)
		}
		if !slices.Contains(matched, image.Digests[i]) {
			matched = append(matched, image.Digests[i])
		}
	}
	slices.Sort(matched)
	return matched, nil
}
