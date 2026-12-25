package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// DictionaryName is the only accepted name of a CompartmentDictionary.
const DictionaryName = "default"

// CompartmentDictionary gives each compartment name a bit, and limits what the
// declassifiers of each namespace can do.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,shortName=cdict,categories=rhodamine
// +kubebuilder:printcolumn:name="Epoch",type=integer,JSONPath=`.spec.epoch`
// +kubebuilder:printcolumn:name="Active",type=integer,JSONPath=`.status.current.epoch`
// +kubebuilder:printcolumn:name="Accepted",type=string,JSONPath=`.status.conditions[?(@.type=="Accepted")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:validation:XValidation:rule="self.metadata.name == 'default'",message="the name must be default"
type CompartmentDictionary struct {
	metav1.TypeMeta `json:",inline"`
	// +optional
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec CompartmentDictionarySpec `json:"spec"`
	// +optional
	Status CompartmentDictionaryStatus `json:"status,omitempty"`
}

// CompartmentDictionaryList is a list of dictionaries.
//
// +kubebuilder:object:root=true
type CompartmentDictionaryList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []CompartmentDictionary `json:"items"`
}

// CompartmentDictionarySpec is the content of the dictionary.
//
// +kubebuilder:validation:XValidation:rule="self.epoch >= oldSelf.epoch",message="epoch must not decrease"
// +kubebuilder:validation:XValidation:rule="self.epoch - oldSelf.epoch < 256",message="epoch must increase by less than 256, because a label has only its low 8 bits"
// +kubebuilder:validation:XValidation:rule="self.epoch > oldSelf.epoch || oldSelf.compartments.all(o, self.compartments.exists(c, c.name == o.name && c.bitIndex == o.bitIndex))",message="increase epoch to remove a compartment or to change its bitIndex"
type CompartmentDictionarySpec struct {
	// Epoch identifies the version of the bits. Increase it to remove a compartment or
	// to change its bit. The controller keeps the last epoch if this object is deleted,
	// so the same rule applies to a new object.
	//
	// +kubebuilder:validation:Minimum=1
	// +required
	Epoch int32 `json:"epoch"`

	// Compartments are the names of the 64 bits.
	//
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:XValidation:rule="self.all(a, self.exists_one(b, b.bitIndex == a.bitIndex))",message="each bitIndex must be unique"
	// +required
	Compartments []Compartment `json:"compartments"`

	// DeclassifierGrants limit the DeclassifierBindings of a namespace. A binding in a
	// namespace without a grant has no effect.
	//
	// +listType=map
	// +listMapKey=namespace
	// +kubebuilder:validation:MaxItems=1024
	// +optional
	DeclassifierGrants []DeclassifierGrant `json:"declassifierGrants,omitempty"`
}

// Compartment is one secrecy compartment.
type Compartment struct {
	// Name is unique in the dictionary.
	//
	// +required
	Name CompartmentName `json:"name"`

	// BitIndex is the bit of the compartment in a label. The bit of a removed
	// compartment is not available for a different one.
	//
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=63
	// +required
	BitIndex int32 `json:"bitIndex"`

	// Description is text for people.
	//
	// +kubebuilder:validation:MaxLength=1024
	// +optional
	Description string `json:"description,omitempty"`
}

// DeclassifierGrant is the largest transform that a namespace can use.
type DeclassifierGrant struct {
	// Namespace is the namespace of the bindings.
	//
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +required
	Namespace string `json:"namespace"`

	Transform `json:",inline"`
}

// Transform is a limit on declassification.
type Transform struct {
	// MaxIntegrityUpgradeTo is the highest integrity that the output can have, if the
	// input was lower.
	//
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=255
	// +required
	MaxIntegrityUpgradeTo int32 `json:"maxIntegrityUpgradeTo"`

	// MinSecrecyFloor is the lowest secrecy that the output can have, if the input was
	// higher.
	//
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=255
	// +required
	MinSecrecyFloor int32 `json:"minSecrecyFloor"`

	// RemovableCompartments are the compartments that the output can lose.
	//
	// +listType=set
	// +kubebuilder:validation:MaxItems=64
	// +optional
	RemovableCompartments []CompartmentName `json:"removableCompartments,omitempty"`
}

// CompartmentDictionaryStatus is the state of the dictionary.
type CompartmentDictionaryStatus struct {
	// Current has the bits that the controller sends to the nodes. It also has the
	// removed compartments, because labels in use keep their bits.
	//
	// +optional
	Current *DictionaryEpoch `json:"current,omitempty"`

	// Previous has the bits of the epoch before the current epoch. Receivers use it to
	// translate the envelopes that are in transit.
	//
	// +optional
	Previous *DictionaryEpoch `json:"previous,omitempty"`

	// Conditions has the Accepted condition.
	//
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// DictionaryEpoch has the bits of one epoch.
type DictionaryEpoch struct {
	// Epoch is the value of spec.epoch.
	//
	// +required
	Epoch int32 `json:"epoch"`

	// Bits has the bit index of each compartment.
	//
	// +optional
	Bits map[string]int32 `json:"bits,omitempty"`
}
