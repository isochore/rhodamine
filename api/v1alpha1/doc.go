// Package v1alpha1 has the Kubernetes API types of Rhodamine.
//
// +kubebuilder:object:generate=true
// +groupName=rhodamine.isochore.github.io
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

//go:generate go tool controller-gen object crd:maxDescLen=1024 paths=. output:crd:dir=../../deploy/helm/rhodamine/crds
//go:generate go run github.com/elastic/crd-ref-docs@v0.3.0 --source-path=. --config=crd-ref-docs.yaml --renderer=markdown --output-path=../../docs/reference/api.md --log-level=ERROR

// GroupVersion is the API group and version of the types in this package.
var GroupVersion = schema.GroupVersion{Group: "rhodamine.isochore.github.io", Version: "v1alpha1"}

// Annotations that give a label to a Secret or a PersistentVolumeClaim.
const (
	AnnotationSecrecy      = "rhodamine.isochore.github.io/secrecy"
	AnnotationIntegrity    = "rhodamine.isochore.github.io/integrity"
	AnnotationCompartments = "rhodamine.isochore.github.io/compartments"
)

// AnnotationCredentialFor permits the use of a Secret as the credential of sink guards. The
// value is a list of host names, with commas between them. For a Service, the name is
// <service>.<namespace>.svc.
const AnnotationCredentialFor = "rhodamine.isochore.github.io/credential-for"

// TaintAgentNotReady is the key of the taint that the controller can remove from a
// node after the start of the enforcement. The cluster autoscaler ignores a taint with
// this prefix. With a different key, a pending pod does not start a new node.
const TaintAgentNotReady = "startup-taint.cluster-autoscaler.kubernetes.io/rhodamine-agent-not-ready"

var schemeBuilder = runtime.NewSchemeBuilder(func(s *runtime.Scheme) error {
	s.AddKnownTypes(GroupVersion,
		&FlowLatticePolicy{}, &FlowLatticePolicyList{},
		&CompartmentDictionary{}, &CompartmentDictionaryList{},
		&DeclassifierBinding{}, &DeclassifierBindingList{},
		&FlowNode{}, &FlowNodeList{},
	)
	metav1.AddToGroupVersion(s, GroupVersion)
	return nil
})

// AddToScheme adds the types in this package to a scheme.
var AddToScheme = schemeBuilder.AddToScheme
