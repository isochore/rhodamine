package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// FlowNode has the capabilities and the public keys of one node. The controller
// makes and deletes it.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,shortName=fln,categories=rhodamine
// +kubebuilder:printcolumn:name="Connected",type=string,JSONPath=`.status.conditions[?(@.type=="Connected")].status`
// +kubebuilder:printcolumn:name="Hooks",type=string,JSONPath=`.status.capabilities.hooks`
// +kubebuilder:printcolumn:name="TaskScope",type=boolean,JSONPath=`.status.capabilities.taskScope`
// +kubebuilder:printcolumn:name="Geneve",type=boolean,JSONPath=`.status.capabilities.geneve`
// +kubebuilder:printcolumn:name="Sandboxes",type=boolean,JSONPath=`.status.capabilities.sandboxes`
// +kubebuilder:printcolumn:name="Kernel",type=string,JSONPath=`.status.capabilities.kernel`
// +kubebuilder:printcolumn:name="Version",type=string,JSONPath=`.status.agentVersion`,priority=1
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type FlowNode struct {
	metav1.TypeMeta `json:",inline"`
	// +optional
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +optional
	Status FlowNodeStatus `json:"status,omitempty"`
}

// FlowNodeList is a list of nodes.
//
// +kubebuilder:object:root=true
type FlowNodeList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []FlowNode `json:"items"`
}

// FlowNodeStatus is the state of a node.
type FlowNodeStatus struct {
	// AgentVersion is the version of the agent.
	//
	// +optional
	AgentVersion string `json:"agentVersion,omitempty"`

	// Capabilities are the results of the feature probes on the node.
	//
	// +optional
	Capabilities *NodeCapabilities `json:"capabilities,omitempty"`

	// BootID identifies the boot of the machine in which the agent started. If it is
	// different from the boot ID in the status of the Node, the node has no enforcement
	// until the agent starts again.
	//
	// +optional
	BootID string `json:"bootID,omitempty"`

	// EnforcedSince is the start of the enforcement in this boot. A restart or an upgrade
	// of the agent does not change it. The labels of a container that started before this
	// time are not complete.
	//
	// +optional
	EnforcedSince *metav1.Time `json:"enforcedSince,omitempty"`

	// Addresses are the addresses at which the node accepts a node port, except loopback
	// and link-local IPv6 addresses. One example is the address of the CNI bridge.
	//
	// +kubebuilder:validation:MaxItems=256
	// +listType=atomic
	// +optional
	Addresses []string `json:"addresses,omitempty"`

	// Sandboxes are the UIDs of the pods that have their own network stack, and whose
	// packets go through the guards.
	//
	// +kubebuilder:validation:MaxItems=1024
	// +listType=atomic
	// +optional
	Sandboxes []string `json:"sandboxes,omitempty"`

	// Keys are the public keys of the wire proxy.
	//
	// +listType=map
	// +listMapKey=usage
	// +listMapKey=epoch
	// +optional
	Keys []NodeKey `json:"keys,omitempty"`

	// Stream identifies the stream that wrote the Connected condition.
	//
	// +optional
	Stream string `json:"stream,omitempty"`

	// Conditions are Connected and FunctionsAvailable.
	//
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// ProcessHooks is the type of the process hooks on a node.
//
// +kubebuilder:validation:Enum=None;FmodRet;LSM
type ProcessHooks string

// Types of process hooks.
const (
	HooksNone    ProcessHooks = "None"
	HooksFmodRet ProcessHooks = "FmodRet"
	HooksLSM     ProcessHooks = "LSM"
)

// NodeCapabilities are the results of the feature probes on a node.
type NodeCapabilities struct {
	// Kernel is the kernel release.
	//
	// +optional
	Kernel string `json:"kernel,omitempty"`

	// Architecture is the CPU architecture.
	//
	// +optional
	Architecture string `json:"architecture,omitempty"`

	// Hooks is the type of the process hooks. If it is None, a Secret taints a pod at its
	// start and TaskScope is not available.
	//
	// +required
	Hooks ProcessHooks `json:"hooks"`

	// TaskScope is true if the node supports TaskScope.
	//
	// +required
	TaskScope bool `json:"taskScope"`

	// Geneve is true if the node adds the Geneve option.
	//
	// +required
	Geneve bool `json:"geneve"`

	// Sandboxes is true if the guards apply to a pod that starts in a sandbox, such as
	// gVisor or Kata Containers.
	//
	// +optional
	Sandboxes bool `json:"sandboxes,omitempty"`
}

// KeyUsage is the purpose of a key.
//
// +kubebuilder:validation:Enum=Live;Stored
type KeyUsage string

// Purposes of a key.
const (
	// KeyLive signs live envelopes and authenticates tunnels.
	KeyLive KeyUsage = "Live"
	// KeyStored signs stored envelopes and receipts.
	KeyStored KeyUsage = "Stored"
)

// NodeKey is a public key of the wire proxy on a node.
type NodeKey struct {
	// Usage is Live or Stored.
	//
	// +required
	Usage KeyUsage `json:"usage"`

	// Epoch identifies the key.
	//
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=4294967295
	// +required
	Epoch int64 `json:"epoch"`

	// PublicKey is an Ed25519 public key.
	//
	// +kubebuilder:validation:MaxLength=44
	// +required
	PublicKey []byte `json:"publicKey"`

	// NotBefore is the time of the registration.
	//
	// +required
	NotBefore metav1.Time `json:"notBefore"`

	// NotAfter is the end of verification. For the key that the node uses now, it
	// includes the emergency validity. For a key after rotation, it is the end of the
	// overlap or of the message retention.
	//
	// +required
	NotAfter metav1.Time `json:"notAfter"`

	// Retired is true if the node does not sign with this key now.
	//
	// +optional
	Retired bool `json:"retired,omitempty"`
}
