package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// DeclassifierBinding identifies a declassifier and the changes that it can make to
// a label. It has an effect only within the grant of its namespace in the
// CompartmentDictionary.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=dcb,categories=rhodamine
// +kubebuilder:printcolumn:name="ServiceAccount",type=string,JSONPath=`.spec.workloadSelector.serviceAccountName`
// +kubebuilder:printcolumn:name="Service",type=string,JSONPath=`.spec.endpoint.serviceName`
// +kubebuilder:printcolumn:name="Accepted",type=string,JSONPath=`.status.conditions[?(@.type=="Accepted")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type DeclassifierBinding struct {
	metav1.TypeMeta `json:",inline"`
	// +optional
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec DeclassifierBindingSpec `json:"spec"`
	// +optional
	Status DeclassifierBindingStatus `json:"status,omitempty"`
}

// DeclassifierBindingList is a list of bindings.
//
// +kubebuilder:object:root=true
type DeclassifierBindingList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []DeclassifierBinding `json:"items"`
}

// DeclassifierBindingSpec is the content of a binding.
type DeclassifierBindingSpec struct {
	// WorkloadSelector identifies the pods of the declassifier.
	//
	// +required
	WorkloadSelector DeclassifierSelector `json:"workloadSelector"`

	// Endpoint is the address of the declassifier. If it is absent, a violation gets
	// the response HTTP 428, and a person or a separate process continues the work.
	//
	// +optional
	Endpoint *DeclassifierEndpoint `json:"endpoint,omitempty"`

	// PermittedTransforms limits the changes. The grant of the namespace limits them
	// also.
	//
	// +required
	PermittedTransforms Transform `json:"permittedTransforms"`
}

// ImageDigest is the digest of a container image.
//
// +kubebuilder:validation:MaxLength=71
// +kubebuilder:validation:Pattern=`^sha256:[a-f0-9]{64}$`
type ImageDigest string

// DeclassifierSelector identifies the pods of a declassifier. All conditions must be
// true.
type DeclassifierSelector struct {
	// ServiceAccountName is a ServiceAccount in the namespace of the binding. Use it
	// for one binding only.
	//
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +required
	ServiceAccountName string `json:"serviceAccountName"`

	// SPIFFEID is the SPIFFE ID that the pod must have.
	//
	// +kubebuilder:validation:MaxLength=2048
	// +kubebuilder:validation:Pattern=`^spiffe://[a-z0-9._-]+(/[A-Za-z0-9._-]+)+$`
	// +optional
	SPIFFEID string `json:"spiffeID,omitempty"`

	// RequiredImageDigests are the images that the containers can run.
	//
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	// +required
	RequiredImageDigests []ImageDigest `json:"requiredImageDigests"`
}

// DeclassifierEndpoint is an HTTP endpoint in the namespace of the binding.
type DeclassifierEndpoint struct {
	// ServiceName is the name of the Service.
	//
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z]([a-z0-9-]*[a-z0-9])?$`
	// +required
	ServiceName string `json:"serviceName"`

	// Port is the service port.
	//
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	// +required
	Port int32 `json:"port"`

	// Path is the path of the endpoint.
	//
	// +kubebuilder:validation:MaxLength=1024
	// +kubebuilder:validation:Pattern=`^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$`
	// +optional
	Path string `json:"path,omitempty"`
}

// DeclassifierBindingStatus is the state of a binding.
type DeclassifierBindingStatus struct {
	// Effective is the intersection of permittedTransforms and the grant.
	//
	// +optional
	Effective *Transform `json:"effective,omitempty"`

	// Conditions has the Accepted condition.
	//
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}
