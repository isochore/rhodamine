package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Condition types.
const (
	// ConditionAccepted is true if the object is valid and in effect.
	ConditionAccepted = "Accepted"
	// ConditionResolvedRefs is true if each object that a policy refers to exists.
	ConditionResolvedRefs = "ResolvedRefs"
	// ConditionPodsConfined is true if no selected pod has a privilege that can let it
	// avoid the guards.
	ConditionPodsConfined = "PodsConfined"
	// ConditionConnected is true if the agent of the node has a stream to the controller.
	ConditionConnected = "Connected"
	// ConditionFunctionsAvailable is true if the kernel of the node permits each function.
	ConditionFunctionsAvailable = "FunctionsAvailable"
	// ReasonNodeDeleted is the reason of ConditionConnected if the Kubernetes node does not
	// exist. The FlowNode stays until its last key ends.
	ReasonNodeDeleted = "NodeDeleted"
)

// FlowLatticePolicy gives labels to the data that the selected pods receive, and
// guards the destinations that they send data to. If more than one policy selects
// a pod, all sources and all guards apply.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=flp,categories=rhodamine
// +kubebuilder:printcolumn:name="Mode",type=string,JSONPath=`.spec.enforcementMode`
// +kubebuilder:printcolumn:name="Granularity",type=string,JSONPath=`.spec.granularityMode`
// +kubebuilder:printcolumn:name="Pods",type=integer,JSONPath=`.status.selectedPods`
// +kubebuilder:printcolumn:name="Accepted",type=string,JSONPath=`.status.conditions[?(@.type=="Accepted")].status`
// +kubebuilder:printcolumn:name="Resolved",type=string,JSONPath=`.status.conditions[?(@.type=="ResolvedRefs")].status`
// +kubebuilder:printcolumn:name="Confined",type=string,JSONPath=`.status.conditions[?(@.type=="PodsConfined")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type FlowLatticePolicy struct {
	metav1.TypeMeta `json:",inline"`
	// +optional
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec FlowLatticePolicySpec `json:"spec"`
	// +optional
	Status FlowLatticePolicyStatus `json:"status,omitempty"`
}

// FlowLatticePolicyList is a list of policies.
//
// +kubebuilder:object:root=true
type FlowLatticePolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []FlowLatticePolicy `json:"items"`
}

// EnforcementMode selects the effect of the guards in a policy.
//
// +kubebuilder:validation:Enum=Audit;Enforce
type EnforcementMode string

// Enforcement modes.
const (
	// Audit reports a violation and permits the flow.
	Audit EnforcementMode = "Audit"
	// Enforce blocks the flow and reports it.
	Enforce EnforcementMode = "Enforce"
)

// GranularityMode selects the subject that has a label.
//
// +kubebuilder:validation:Enum=SandboxScope;TaskScope;ContextLeaseScope
type GranularityMode string

// Granularity modes.
const (
	// SandboxScope gives one label to the pod.
	SandboxScope GranularityMode = "SandboxScope"
	// TaskScope gives one label to each process and its descendants.
	TaskScope GranularityMode = "TaskScope"
	// ContextLeaseScope gives one label to each request lease.
	ContextLeaseScope GranularityMode = "ContextLeaseScope"
)

// FlowLatticePolicySpec is the content of a policy.
//
// +kubebuilder:validation:XValidation:rule="self.strictHeapIsolation || self.granularityMode == 'ContextLeaseScope'",message="strictHeapIsolation: false needs granularityMode: ContextLeaseScope"
type FlowLatticePolicySpec struct {
	// EnforcementMode applies to all guards in this policy.
	//
	// +kubebuilder:default=Enforce
	// +optional
	EnforcementMode EnforcementMode `json:"enforcementMode,omitempty"`

	// GranularityMode selects the subject that has a label. If more than one policy
	// selects a pod, the strictest mode applies: SandboxScope, ContextLeaseScope,
	// TaskScope.
	//
	// +kubebuilder:default=SandboxScope
	// +optional
	GranularityMode GranularityMode `json:"granularityMode,omitempty"`

	// StrictHeapIsolation joins the labels of concurrent leases. Set it to false only
	// if the runtime isolates the memory of each request.
	//
	// +kubebuilder:default=true
	// +optional
	StrictHeapIsolation *bool `json:"strictHeapIsolation,omitempty"`

	// WorkloadSelector selects pods in the namespace of the policy. An empty selector
	// selects all pods. A selector that is not valid also selects all pods, and the
	// Accepted condition reports it. The maximum is 64 labels, 64 expressions, and 64
	// values for each expression.
	//
	// +kubebuilder:validation:XValidation:rule="(!has(self.matchLabels) || size(self.matchLabels) <= 64) && (!has(self.matchExpressions) || size(self.matchExpressions) <= 64 && self.matchExpressions.all(e, !has(e.values) || size(e.values) <= 64))",message="matchLabels, matchExpressions, and values can have 64 items at most"
	// +required
	WorkloadSelector metav1.LabelSelector `json:"workloadSelector"`

	// DefaultExternalLabel is the label of each peer outside the cluster that no
	// source matches on all ports. If no policy of a pod sets it, the label has
	// secrecy 0 and integrity 0.
	//
	// +optional
	DefaultExternalLabel *LatticeLabel `json:"defaultExternalLabel,omitempty"`

	// Sources give labels to the data that the pod receives.
	//
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=64
	// +optional
	Sources []Source `json:"sources,omitempty"`

	// SinkGuards limit the labels that can flow to a destination.
	//
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=64
	// +optional
	SinkGuards []SinkGuard `json:"sinkGuards,omitempty"`
}

// CompartmentName is the name of a compartment in the dictionary.
//
// +kubebuilder:validation:MinLength=1
// +kubebuilder:validation:MaxLength=63
// +kubebuilder:validation:Pattern=`^[A-Za-z0-9]([A-Za-z0-9_.-]*[A-Za-z0-9])?$`
type CompartmentName string

// LatticeLabel is a position in the lattice.
type LatticeLabel struct {
	// SecrecyTier is 0 for public data and 255 for the most secret data.
	//
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=255
	// +required
	SecrecyTier int32 `json:"secrecyTier"`

	// IntegrityTier is 0 for data that is not trusted and 255 for data that the
	// system verified.
	//
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=255
	// +required
	IntegrityTier int32 `json:"integrityTier"`

	// Compartments are names from the CompartmentDictionary. A name that the
	// dictionary does not have gives the label all compartments.
	//
	// +listType=set
	// +kubebuilder:validation:MaxItems=64
	// +optional
	Compartments []CompartmentName `json:"compartments,omitempty"`
}

// LatticeBounds is the highest label that a sink accepts.
type LatticeBounds struct {
	// MaxSecrecyTier is the highest secrecy that can flow to the sink.
	//
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=255
	// +required
	MaxSecrecyTier int32 `json:"maxSecrecyTier"`

	// AllowedCompartments are the compartments that can flow to the sink. An empty
	// list permits only labels without a compartment.
	//
	// +listType=set
	// +kubebuilder:validation:MaxItems=64
	// +optional
	AllowedCompartments []CompartmentName `json:"allowedCompartments,omitempty"`

	// MinIntegrityTier is the lowest integrity that can flow to the sink.
	//
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=255
	// +required
	MinIntegrityTier int32 `json:"minIntegrityTier"`
}

// ItemName identifies a source or a guard in a policy.
//
// +kubebuilder:validation:MinLength=1
// +kubebuilder:validation:MaxLength=63
// +kubebuilder:validation:Pattern=`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`
type ItemName string

// Source gives a label to the data from a set of peers.
//
// +kubebuilder:validation:XValidation:rule="!has(self.match.httpMethods) && !has(self.match.mcpTools) && !has(self.match.jsonFields) && !has(self.match.persistentVolumeClaims)",message="httpMethods, mcpTools, jsonFields, and persistentVolumeClaims are valid only in a sink guard"
type Source struct {
	// Name is unique in the policy.
	//
	// +required
	Name ItemName `json:"name"`

	// Match selects the peers.
	//
	// +required
	Match Destination `json:"match"`

	// ApplyLabel is joined into the label of the subject before it receives data.
	//
	// +required
	ApplyLabel LatticeLabel `json:"applyLabel"`
}

// SinkGuard limits the labels that can flow to a set of destinations.
//
// +kubebuilder:validation:XValidation:rule="!has(self.credential) || !(has(self.target.httpMethods) || has(self.target.mcpTools) || has(self.target.jsonFields) || has(self.target.protocol) || has(self.target.mcpServers))",message="a credential applies to all requests to the target, so httpMethods, mcpTools, jsonFields, protocol, and mcpServers must not be set"
// +kubebuilder:validation:XValidation:rule="!has(self.credential) || has(self.target.dnsPatterns) || has(self.target.kubernetesService)",message="a credential needs dnsPatterns or kubernetesService"
// +kubebuilder:validation:XValidation:rule="!has(self.credential) || !has(self.target.dnsPatterns) || self.target.dnsPatterns.all(name, !name.startsWith('*'))",message="a credential needs exact names in dnsPatterns"
// +kubebuilder:validation:XValidation:rule="!has(self.credential) || !(has(self.target.dnsPatterns) || has(self.target.cidrBlocks)) || (has(self.target.tls) && has(self.target.tls.mode) && self.target.tls.mode != 'Passthrough')",message="with a credential, dnsPatterns and cidrBlocks need tls.mode Originate or Intercept"
// +kubebuilder:validation:XValidation:rule="!has(self.credential) || !has(self.failureMode) || self.failureMode != 'FailOpenWithAlert'",message="FailOpenWithAlert is not valid with a credential"
// +kubebuilder:validation:XValidation:rule="!has(self.target.persistentVolumeClaims) || (!has(self.onViolation) || !has(self.onViolation.action) || self.onViolation.action == 'Deny') && (!has(self.failureMode) || self.failureMode == 'FailClosed')",message="persistentVolumeClaims need the action Deny and the failureMode FailClosed"
type SinkGuard struct {
	// Name is unique in the policy.
	//
	// +required
	Name ItemName `json:"name"`

	// Target selects the destinations and the requests.
	//
	// +required
	Target Destination `json:"target"`

	// Bounds is the highest label that the target accepts.
	//
	// +required
	Bounds LatticeBounds `json:"bounds"`

	// OnViolation selects the action for a flow that is not in the bounds.
	//
	// +kubebuilder:default={action: Deny}
	// +optional
	OnViolation ViolationResponse `json:"onViolation,omitempty"`

	// FailureMode selects the behavior while the wire proxy does not operate.
	//
	// +kubebuilder:default=FailClosed
	// +optional
	FailureMode FailureMode `json:"failureMode,omitempty"`

	// Credential is a secret that the wire proxy sets in each request to the target. The
	// proxy removes the credentials that the application sends. Only HTTP requests to the
	// names in dnsPatterns, or to the DNS names of the Service, get to the target.
	//
	// +optional
	Credential *Credential `json:"credential,omitempty"`
}

// Credential is a header with the value of a Secret.
type Credential struct {
	// Header is the name of the header, such as authorization or x-api-key. The name must
	// have a word for a credential, because a server can return each other header.
	//
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9-]+$`
	// +kubebuilder:validation:XValidation:rule="self.lowerAscii().matches('(auth|authentication|authorization|bearer|cookie|credentials?|jwt|passphrase|passwd|password|pwd|secret|sig|signature|token|(^|[^a-z]|access|account|api|app|auth|client|license|private|secret|shared|subscription)key)([^a-z]|$)') && !self.lowerAscii().matches('^(proxy|x-rhodamine)-|(idempotency|websocket)[^a-z]*key|(continuation|delta|next|page|skip|sync)[^a-z]*token')",message="the name of the header must show a credential, for example authorization, x-api-key, or x-auth-token"
	// +required
	Header string `json:"header"`

	// Prefix comes before the value of the Secret, such as "Bearer ".
	//
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[!-~][ -~]*$`
	// +optional
	Prefix string `json:"prefix,omitempty"`

	// SecretKeyRef selects a Secret in the namespace of the policy. The annotation
	// rhodamine.isochore.github.io/credential-for of the Secret must have each name in
	// dnsPatterns, and <service>.<namespace>.svc for a Service.
	//
	// +required
	SecretKeyRef SecretKeyReference `json:"secretKeyRef"`
}

// SecretKeyReference selects a value in a Secret.
type SecretKeyReference struct {
	// Name is the name of the Secret.
	//
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +required
	Name string `json:"name"`

	// Key is the name of the value in the Secret. The value must have only printable
	// ASCII characters, without a space or a new line at its ends.
	//
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[-._a-zA-Z0-9]+$`
	// +required
	Key string `json:"key"`
}

// FailureMode selects the behavior while the wire proxy does not operate.
//
// +kubebuilder:validation:Enum=FailClosed;FailOpenWithAlert
type FailureMode string

// Failure modes.
const (
	// FailClosed stops the flows that need the proxy.
	FailClosed FailureMode = "FailClosed"
	// FailOpenWithAlert applies only the guards that need no proxy, and reports each flow.
	FailOpenWithAlert FailureMode = "FailOpenWithAlert"
)

// ViolationAction is the result of a flow that is not in the bounds.
//
// +kubebuilder:validation:Enum=Deny;RedirectToDeclassifier
type ViolationAction string

// Violation actions.
const (
	// Deny blocks the flow.
	Deny ViolationAction = "Deny"
	// RedirectToDeclassifier sends the request to a declassifier.
	RedirectToDeclassifier ViolationAction = "RedirectToDeclassifier"
)

// ViolationResponse selects the action for a violation.
//
// +kubebuilder:validation:XValidation:rule="(self.action == 'RedirectToDeclassifier') == has(self.declassifierBindingRef)",message="declassifierBindingRef is necessary for RedirectToDeclassifier and not valid for Deny"
type ViolationResponse struct {
	// Action is Deny or RedirectToDeclassifier.
	//
	// +kubebuilder:default=Deny
	// +optional
	Action ViolationAction `json:"action,omitempty"`

	// DeclassifierBindingRef is the name of a DeclassifierBinding in the namespace of
	// the policy.
	//
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +optional
	DeclassifierBindingRef string `json:"declassifierBindingRef,omitempty"`
}

// Destination selects peers or volumes. A peer matches if at least one of cidrBlocks,
// dnsPatterns, kubernetesService, and mcpServers selects its address, and all the
// other conditions are true.
//
// +kubebuilder:validation:XValidation:rule="has(self.cidrBlocks) || has(self.dnsPatterns) || has(self.kubernetesService) || has(self.mcpServers) || has(self.persistentVolumeClaims)",message="at least one of cidrBlocks, dnsPatterns, kubernetesService, mcpServers, and persistentVolumeClaims is necessary"
// +kubebuilder:validation:XValidation:rule="!has(self.persistentVolumeClaims) || !(has(self.cidrBlocks) || has(self.dnsPatterns) || has(self.kubernetesService) || has(self.mcpServers) || has(self.ports) || has(self.httpMethods) || has(self.mcpTools) || has(self.jsonFields) || has(self.protocol) || has(self.tls))",message="a target with persistentVolumeClaims must have no other field"
// +kubebuilder:validation:XValidation:rule="!has(self.excludeCIDRs) || has(self.cidrBlocks)",message="excludeCIDRs needs cidrBlocks"
// +kubebuilder:validation:XValidation:rule="!has(self.protocol) || !(has(self.httpMethods) || has(self.mcpTools) || has(self.jsonFields) || has(self.mcpServers))",message="httpMethods, mcpTools, jsonFields, and mcpServers need HTTP, so protocol must not be set"
// +kubebuilder:validation:XValidation:rule="!has(self.protocol) || !has(self.tls) || !has(self.tls.mode) || self.tls.mode != 'Originate'",message="tls.mode Originate needs HTTP, so protocol must not be set"
type Destination struct {
	// CIDRBlocks select addresses. A block selects only addresses of its own family.
	//
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=256
	// +optional
	CIDRBlocks []CIDR `json:"cidrBlocks,omitempty"`

	// ExcludeCIDRs removes addresses from cidrBlocks.
	//
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=256
	// +optional
	ExcludeCIDRs []CIDR `json:"excludeCIDRs,omitempty"`

	// DNSPatterns select the addresses in DNS answers. A pattern is an exact name, or
	// "*." and a suffix. The wildcard matches one or more labels.
	//
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=256
	// +optional
	DNSPatterns []DNSPattern `json:"dnsPatterns,omitempty"`

	// KubernetesService selects all addresses of a Service: the service ports on its
	// cluster, external, and node addresses, and the target ports on its endpoints.
	//
	// +optional
	KubernetesService *ServiceReference `json:"kubernetesService,omitempty"`

	// MCPServers select Model Context Protocol servers. The host is a Service, such as
	// mcp://name.namespace.svc, or a DNS name.
	//
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	// +optional
	MCPServers []MCPServer `json:"mcpServers,omitempty"`

	// PersistentVolumeClaims select volumes that a pod writes to, in the namespace of the
	// policy. A pattern is an exact name, or a prefix and "*".
	//
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	// +optional
	PersistentVolumeClaims []ClaimPattern `json:"persistentVolumeClaims,omitempty"`

	// Ports are TCP and UDP ports. For a Service, they are service ports. If the list
	// is absent, all ports match.
	//
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:Minimum=1
	// +kubebuilder:validation:items:Maximum=65535
	// +optional
	Ports []int32 `json:"ports,omitempty"`

	// HTTPMethods are the methods that the guard applies to. If the list is absent, the
	// guard applies to all traffic.
	//
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	// +optional
	HTTPMethods []HTTPMethod `json:"httpMethods,omitempty"`

	// MCPTools are the names of the MCP tools that the guard applies to. The characters
	// * and ? are wildcards. If the list is absent, the guard applies to all traffic.
	//
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	// +optional
	MCPTools []MCPToolPattern `json:"mcpTools,omitempty"`

	// JSONFields are the members in the JSON body of a request that the guard applies
	// to. The guard also applies to a body that is not one JSON document with the content
	// type application/json, but not to a request without a body. If the list is absent,
	// the guard applies to all traffic.
	//
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	// +optional
	JSONFields []JSONField `json:"jsonFields,omitempty"`

	// Protocol is the message protocol of the peer. HTTP, MCP, and A2A are detected and
	// need no declaration.
	//
	// +optional
	Protocol Protocol `json:"protocol,omitempty"`

	// TLS selects how the wire proxy handles TLS.
	//
	// +optional
	TLS *TLSOptions `json:"tls,omitempty"`
}

// CIDR is an address block, such as 10.0.0.0/8 or fd00::/8.
//
// +kubebuilder:validation:Format=cidr
// +kubebuilder:validation:MaxLength=49
type CIDR string

// DNSPattern is an exact DNS name or a wildcard pattern in lower case, without a
// final dot.
//
// +kubebuilder:validation:MinLength=1
// +kubebuilder:validation:MaxLength=253
// +kubebuilder:validation:Pattern=`^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`
type DNSPattern string

// MCPServer is the URL of an MCP server: mcp://<host>[:<port>].
//
// +kubebuilder:validation:MaxLength=265
// +kubebuilder:validation:Pattern=`^mcp://([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(:[1-9][0-9]{0,4})?$`
// +kubebuilder:validation:XValidation:rule="!self.matches(':[0-9]+$') || int(self.substring(self.lastIndexOf(':') + 1)) <= 65535",message="the port must be 65535 or lower"
type MCPServer string

// ClaimPattern is the name of a PersistentVolumeClaim, or a prefix and "*".
//
// +kubebuilder:validation:MaxLength=253
// +kubebuilder:validation:Pattern=`^([a-z0-9]([a-z0-9.-]*[a-z0-9])?|([a-z0-9][a-z0-9.-]*)?\*)$`
type ClaimPattern string

// HTTPMethod is an HTTP method in upper case.
//
// +kubebuilder:validation:MaxLength=32
// +kubebuilder:validation:Pattern=`^[A-Z][A-Z-]*$`
type HTTPMethod string

// MCPToolPattern is the name of an MCP tool, with the wildcards * and ?.
//
// +kubebuilder:validation:MaxLength=128
// +kubebuilder:validation:Pattern=`^[A-Za-z0-9_./*?-]+$`
type MCPToolPattern string

// JSONField selects a member of the objects in a JSON document, at each depth.
type JSONField struct {
	// Name is the name of the member, in ASCII. The comparison ignores the case, "_", "-",
	// and spaces, because some parsers do the same.
	//
	// +kubebuilder:validation:MaxLength=128
	// +kubebuilder:validation:Pattern=`^[ -~]*[!-,.-^a-~][ -~]*$`
	// +required
	Name string `json:"name"`

	// Values are the values of the member that the guard applies to. A number matches
	// each pattern, an array matches if one of its elements matches, and an object does
	// not match. If the list is absent, each value matches.
	//
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=32
	// +optional
	Values []JSONValuePattern `json:"values,omitempty"`
}

// JSONValuePattern is a text, true, false, or null, with the wildcards * and ?. The
// comparison ignores the case, white space, and control characters.
//
// +kubebuilder:validation:MaxLength=100
// +kubebuilder:validation:Pattern=`^[!-~]+$`
type JSONValuePattern string

// Protocol is a message protocol that the wire proxy cannot detect.
//
// +kubebuilder:validation:Enum=Kafka;NATS
type Protocol string

// Protocols.
const (
	ProtocolKafka Protocol = "Kafka"
	ProtocolNATS  Protocol = "NATS"
)

// ServiceReference identifies a Service.
type ServiceReference struct {
	// Name is the name of the Service.
	//
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +required
	Name string `json:"name"`

	// Namespace is the namespace of the Service. The default is the namespace of the
	// policy.
	//
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +optional
	Namespace string `json:"namespace,omitempty"`
}

// TLSMode selects how the wire proxy handles TLS.
//
// +kubebuilder:validation:Enum=Passthrough;Originate;Intercept
type TLSMode string

// TLS modes.
const (
	// TLSPassthrough does not read TLS. All guards apply, also those with an L7 condition.
	TLSPassthrough TLSMode = "Passthrough"
	// TLSOriginate adds TLS to plain HTTP from the application.
	TLSOriginate TLSMode = "Originate"
	// TLSIntercept ends the TLS connection with a certificate from the interception CA.
	TLSIntercept TLSMode = "Intercept"
)

// TLSOptions selects how the wire proxy handles TLS.
type TLSOptions struct {
	// Mode is Passthrough, Originate, or Intercept.
	//
	// +kubebuilder:default=Passthrough
	// +optional
	Mode TLSMode `json:"mode,omitempty"`
}

// FlowLatticePolicyStatus is the state of a policy.
type FlowLatticePolicyStatus struct {
	// SelectedPods is the number of pods that the policy selects.
	//
	// +optional
	SelectedPods int32 `json:"selectedPods"`

	// Conditions are Accepted, ResolvedRefs, and PodsConfined.
	//
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}
