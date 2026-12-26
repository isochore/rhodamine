# API Reference

## Packages
- [rhodamine.isochore.github.io/v1alpha1](#rhodamineisochoregithubiov1alpha1)


## rhodamine.isochore.github.io/v1alpha1

Package v1alpha1 has the Kubernetes API types of Rhodamine.


### Resource Types
- [CompartmentDictionary](#compartmentdictionary)
- [DeclassifierBinding](#declassifierbinding)
- [FlowLatticePolicy](#flowlatticepolicy)
- [FlowNode](#flownode)



#### CIDR

_Underlying type:_ _string_

CIDR is an address block, such as 10.0.0.0/8 or fd00::/8.

_Validation:_
- Format: cidr
- MaxLength: 49

_Appears in:_
- [Destination](#destination)



#### ClaimPattern

_Underlying type:_ _string_

ClaimPattern is the name of a PersistentVolumeClaim, or a prefix and "*".

_Validation:_
- MaxLength: 253
- Pattern: `^([a-z0-9]([a-z0-9.-]*[a-z0-9])?|([a-z0-9][a-z0-9.-]*)?\*)$`

_Appears in:_
- [Destination](#destination)



#### Compartment



Compartment is one secrecy compartment.



_Appears in:_
- [CompartmentDictionarySpec](#compartmentdictionaryspec)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `name` _[CompartmentName](#compartmentname)_ | Name is unique in the dictionary. |  | MaxLength: 63 <br />MinLength: 1 <br />Pattern: `^[A-Za-z0-9]([A-Za-z0-9_.-]*[A-Za-z0-9])?$` <br />Required: \{\} <br /> |
| `bitIndex` _integer_ | BitIndex is the bit of the compartment in a label. The bit of a removed<br />compartment is not available for a different one. |  | Maximum: 63 <br />Minimum: 0 <br />Required: \{\} <br /> |
| `description` _string_ | Description is text for people. |  | MaxLength: 1024 <br />Optional: \{\} <br /> |


#### CompartmentDictionary



CompartmentDictionary gives each compartment name a bit, and limits what the
declassifiers of each namespace can do.





| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `apiVersion` _string_ | `rhodamine.isochore.github.io/v1alpha1` | | |
| `kind` _string_ | `CompartmentDictionary` | | |
| `kind` _string_ | Kind is a string value representing the REST resource this object represents.<br />Servers may infer this from the endpoint the client submits requests to.<br />Cannot be updated.<br />In CamelCase.<br />More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#types-kinds |  | Optional: \{\} <br /> |
| `apiVersion` _string_ | APIVersion defines the versioned schema of this representation of an object.<br />Servers should convert recognized schemas to the latest internal value, and<br />may reject unrecognized values.<br />More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#resources |  | Optional: \{\} <br /> |
| `metadata` _[ObjectMeta](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#objectmeta-v1-meta)_ | Refer to Kubernetes API documentation for fields of `metadata`. |  | Optional: \{\} <br /> |
| `spec` _[CompartmentDictionarySpec](#compartmentdictionaryspec)_ |  |  | Required: \{\} <br /> |
| `status` _[CompartmentDictionaryStatus](#compartmentdictionarystatus)_ |  |  | Optional: \{\} <br /> |


#### CompartmentDictionarySpec



CompartmentDictionarySpec is the content of the dictionary.



_Appears in:_
- [CompartmentDictionary](#compartmentdictionary)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `epoch` _integer_ | Epoch identifies the version of the bits. Increase it to remove a compartment or<br />to change its bit. The controller keeps the last epoch if this object is deleted,<br />so the same rule applies to a new object. |  | Minimum: 1 <br />Required: \{\} <br /> |
| `compartments` _[Compartment](#compartment) array_ | Compartments are the names of the 64 bits. |  | MaxItems: 64 <br />Required: \{\} <br /> |
| `declassifierGrants` _[DeclassifierGrant](#declassifiergrant) array_ | DeclassifierGrants limit the DeclassifierBindings of a namespace. A binding in a<br />namespace without a grant has no effect. |  | MaxItems: 1024 <br />Optional: \{\} <br /> |


#### CompartmentDictionaryStatus



CompartmentDictionaryStatus is the state of the dictionary.



_Appears in:_
- [CompartmentDictionary](#compartmentdictionary)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `current` _[DictionaryEpoch](#dictionaryepoch)_ | Current has the bits that the controller sends to the nodes. It also has the<br />removed compartments, because labels in use keep their bits. |  | Optional: \{\} <br /> |
| `previous` _[DictionaryEpoch](#dictionaryepoch)_ | Previous has the bits of the epoch before the current epoch. Receivers use it to<br />translate the envelopes that are in transit. |  | Optional: \{\} <br /> |
| `conditions` _[Condition](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#condition-v1-meta) array_ | Conditions has the Accepted condition. |  | Optional: \{\} <br /> |


#### CompartmentName

_Underlying type:_ _string_

CompartmentName is the name of a compartment in the dictionary.

_Validation:_
- MaxLength: 63
- MinLength: 1
- Pattern: `^[A-Za-z0-9]([A-Za-z0-9_.-]*[A-Za-z0-9])?$`

_Appears in:_
- [Compartment](#compartment)
- [DeclassifierGrant](#declassifiergrant)
- [LatticeBounds](#latticebounds)
- [LatticeLabel](#latticelabel)
- [Transform](#transform)



#### Credential



Credential is a header with the value of a Secret.



_Appears in:_
- [SinkGuard](#sinkguard)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `header` _string_ | Header is the name of the header, such as authorization or x-api-key. The name must<br />have a word for a credential, because a server can return each other header. |  | MaxLength: 64 <br />MinLength: 1 <br />Pattern: `^[A-Za-z0-9-]+$` <br />Required: \{\} <br /> |
| `prefix` _string_ | Prefix comes before the value of the Secret, such as "Bearer ". |  | MaxLength: 64 <br />MinLength: 1 <br />Pattern: `^[!-~][ -~]*$` <br />Optional: \{\} <br /> |
| `secretKeyRef` _[SecretKeyReference](#secretkeyreference)_ | SecretKeyRef selects a Secret in the namespace of the policy. The annotation<br />rhodamine.isochore.github.io/credential-for of the Secret must have each name in<br />dnsPatterns, and <service>.<namespace>.svc for a Service. |  | Required: \{\} <br /> |


#### DNSPattern

_Underlying type:_ _string_

DNSPattern is an exact DNS name or a wildcard pattern in lower case, without a
final dot.

_Validation:_
- MaxLength: 253
- MinLength: 1
- Pattern: `^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`

_Appears in:_
- [Destination](#destination)



#### DeclassifierBinding



DeclassifierBinding identifies a declassifier and the changes that it can make to
a label. It has an effect only within the grant of its namespace in the
CompartmentDictionary.





| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `apiVersion` _string_ | `rhodamine.isochore.github.io/v1alpha1` | | |
| `kind` _string_ | `DeclassifierBinding` | | |
| `kind` _string_ | Kind is a string value representing the REST resource this object represents.<br />Servers may infer this from the endpoint the client submits requests to.<br />Cannot be updated.<br />In CamelCase.<br />More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#types-kinds |  | Optional: \{\} <br /> |
| `apiVersion` _string_ | APIVersion defines the versioned schema of this representation of an object.<br />Servers should convert recognized schemas to the latest internal value, and<br />may reject unrecognized values.<br />More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#resources |  | Optional: \{\} <br /> |
| `metadata` _[ObjectMeta](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#objectmeta-v1-meta)_ | Refer to Kubernetes API documentation for fields of `metadata`. |  | Optional: \{\} <br /> |
| `spec` _[DeclassifierBindingSpec](#declassifierbindingspec)_ |  |  | Required: \{\} <br /> |
| `status` _[DeclassifierBindingStatus](#declassifierbindingstatus)_ |  |  | Optional: \{\} <br /> |


#### DeclassifierBindingSpec



DeclassifierBindingSpec is the content of a binding.



_Appears in:_
- [DeclassifierBinding](#declassifierbinding)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `workloadSelector` _[DeclassifierSelector](#declassifierselector)_ | WorkloadSelector identifies the pods of the declassifier. |  | Required: \{\} <br /> |
| `endpoint` _[DeclassifierEndpoint](#declassifierendpoint)_ | Endpoint is the address of the declassifier. If it is absent, a violation gets<br />the response HTTP 428, and a person or a separate process continues the work. |  | Optional: \{\} <br /> |
| `permittedTransforms` _[Transform](#transform)_ | PermittedTransforms limits the changes. The grant of the namespace limits them<br />also. |  | Required: \{\} <br /> |


#### DeclassifierBindingStatus



DeclassifierBindingStatus is the state of a binding.



_Appears in:_
- [DeclassifierBinding](#declassifierbinding)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `effective` _[Transform](#transform)_ | Effective is the intersection of permittedTransforms and the grant. |  | Optional: \{\} <br /> |
| `conditions` _[Condition](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#condition-v1-meta) array_ | Conditions has the Accepted condition. |  | Optional: \{\} <br /> |


#### DeclassifierEndpoint



DeclassifierEndpoint is an HTTP endpoint in the namespace of the binding.



_Appears in:_
- [DeclassifierBindingSpec](#declassifierbindingspec)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `serviceName` _string_ | ServiceName is the name of the Service. |  | MaxLength: 63 <br />Pattern: `^[a-z]([a-z0-9-]*[a-z0-9])?$` <br />Required: \{\} <br /> |
| `port` _integer_ | Port is the service port. |  | Maximum: 65535 <br />Minimum: 1 <br />Required: \{\} <br /> |
| `path` _string_ | Path is the path of the endpoint. |  | MaxLength: 1024 <br />Pattern: `^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$` <br />Optional: \{\} <br /> |


#### DeclassifierGrant



DeclassifierGrant is the largest transform that a namespace can use.



_Appears in:_
- [CompartmentDictionarySpec](#compartmentdictionaryspec)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `namespace` _string_ | Namespace is the namespace of the bindings. |  | MaxLength: 63 <br />MinLength: 1 <br />Required: \{\} <br /> |
| `maxIntegrityUpgradeTo` _integer_ | MaxIntegrityUpgradeTo is the highest integrity that the output can have, if the<br />input was lower. |  | Maximum: 255 <br />Minimum: 0 <br />Required: \{\} <br /> |
| `minSecrecyFloor` _integer_ | MinSecrecyFloor is the lowest secrecy that the output can have, if the input was<br />higher. |  | Maximum: 255 <br />Minimum: 0 <br />Required: \{\} <br /> |
| `removableCompartments` _[CompartmentName](#compartmentname) array_ | RemovableCompartments are the compartments that the output can lose. |  | MaxItems: 64 <br />MaxLength: 63 <br />MinLength: 1 <br />Pattern: `^[A-Za-z0-9]([A-Za-z0-9_.-]*[A-Za-z0-9])?$` <br />Optional: \{\} <br /> |


#### DeclassifierSelector



DeclassifierSelector identifies the pods of a declassifier. All conditions must be
true.



_Appears in:_
- [DeclassifierBindingSpec](#declassifierbindingspec)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `serviceAccountName` _string_ | ServiceAccountName is a ServiceAccount in the namespace of the binding. Use it<br />for one binding only. |  | MaxLength: 253 <br />MinLength: 1 <br />Required: \{\} <br /> |
| `spiffeID` _string_ | SPIFFEID is the SPIFFE ID that the pod must have. |  | MaxLength: 2048 <br />Pattern: `^spiffe://[a-z0-9._-]+(/[A-Za-z0-9._-]+)+$` <br />Optional: \{\} <br /> |
| `requiredImageDigests` _[ImageDigest](#imagedigest) array_ | RequiredImageDigests are the images that the containers can run. |  | MaxItems: 64 <br />MaxLength: 71 <br />MinItems: 1 <br />Pattern: `^sha256:[a-f0-9]\{64\}$` <br />Required: \{\} <br /> |


#### Destination



Destination selects peers or volumes. A peer matches if at least one of cidrBlocks,
dnsPatterns, kubernetesService, and mcpServers selects its address, and all the
other conditions are true.



_Appears in:_
- [SinkGuard](#sinkguard)
- [Source](#source)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `cidrBlocks` _[CIDR](#cidr) array_ | CIDRBlocks select addresses. A block selects only addresses of its own family. |  | Format: cidr <br />MaxItems: 256 <br />MaxLength: 49 <br />MinItems: 1 <br />Optional: \{\} <br /> |
| `excludeCIDRs` _[CIDR](#cidr) array_ | ExcludeCIDRs removes addresses from cidrBlocks. |  | Format: cidr <br />MaxItems: 256 <br />MaxLength: 49 <br />MinItems: 1 <br />Optional: \{\} <br /> |
| `dnsPatterns` _[DNSPattern](#dnspattern) array_ | DNSPatterns select the addresses in DNS answers. A pattern is an exact name, or<br />"*." and a suffix. The wildcard matches one or more labels. |  | MaxItems: 256 <br />MaxLength: 253 <br />MinItems: 1 <br />MinLength: 1 <br />Pattern: `^(\*\.)?([a-z0-9_]([a-z0-9_-]\{0,61\}[a-z0-9_])?\.)*[a-z0-9]([a-z0-9-]\{0,61\}[a-z0-9])?$` <br />Optional: \{\} <br /> |
| `kubernetesService` _[ServiceReference](#servicereference)_ | KubernetesService selects all addresses of a Service: the service ports on its<br />cluster, external, and node addresses, and the target ports on its endpoints. |  | Optional: \{\} <br /> |
| `mcpServers` _[MCPServer](#mcpserver) array_ | MCPServers select Model Context Protocol servers. The host is a Service, such as<br />mcp://name.namespace.svc, or a DNS name. |  | MaxItems: 64 <br />MaxLength: 265 <br />MinItems: 1 <br />Pattern: `^mcp://([a-z0-9]([a-z0-9-]\{0,61\}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]\{0,61\}[a-z0-9])?(:[1-9][0-9]\{0,4\})?$` <br />Optional: \{\} <br /> |
| `persistentVolumeClaims` _[ClaimPattern](#claimpattern) array_ | PersistentVolumeClaims select volumes that a pod writes to, in the namespace of the<br />policy. A pattern is an exact name, or a prefix and "*". |  | MaxItems: 64 <br />MaxLength: 253 <br />MinItems: 1 <br />Pattern: `^([a-z0-9]([a-z0-9.-]*[a-z0-9])?\|([a-z0-9][a-z0-9.-]*)?\*)$` <br />Optional: \{\} <br /> |
| `ports` _integer array_ | Ports are TCP and UDP ports. For a Service, they are service ports. If the list<br />is absent, all ports match. |  | MaxItems: 64 <br />MinItems: 1 <br />items:Maximum: 65535 <br />items:Minimum: 1 <br />Optional: \{\} <br /> |
| `httpMethods` _[HTTPMethod](#httpmethod) array_ | HTTPMethods are the methods that the guard applies to. If the list is absent, the<br />guard applies to all traffic. |  | MaxItems: 16 <br />MaxLength: 32 <br />MinItems: 1 <br />Pattern: `^[A-Z][A-Z-]*$` <br />Optional: \{\} <br /> |
| `mcpTools` _[MCPToolPattern](#mcptoolpattern) array_ | MCPTools are the names of the MCP tools that the guard applies to. The characters<br />* and ? are wildcards. If the list is absent, the guard applies to all traffic. |  | MaxItems: 64 <br />MaxLength: 128 <br />MinItems: 1 <br />Pattern: `^[A-Za-z0-9_./*?-]+$` <br />Optional: \{\} <br /> |
| `jsonFields` _[JSONField](#jsonfield) array_ | JSONFields are the members in the JSON body of a request that the guard applies<br />to. The guard also applies to a body that is not one JSON document with the content<br />type application/json, but not to a request without a body. If the list is absent,<br />the guard applies to all traffic. |  | MaxItems: 16 <br />MinItems: 1 <br />Optional: \{\} <br /> |
| `protocol` _[Protocol](#protocol)_ | Protocol is the message protocol of the peer. HTTP, MCP, and A2A are detected and<br />need no declaration. |  | Enum: [Kafka NATS] <br />Optional: \{\} <br /> |
| `tls` _[TLSOptions](#tlsoptions)_ | TLS selects how the wire proxy handles TLS. |  | Optional: \{\} <br /> |


#### DictionaryEpoch



DictionaryEpoch has the bits of one epoch.



_Appears in:_
- [CompartmentDictionaryStatus](#compartmentdictionarystatus)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `epoch` _integer_ | Epoch is the value of spec.epoch. |  | Required: \{\} <br /> |
| `bits` _object (keys:string, values:integer)_ | Bits has the bit index of each compartment. |  | Optional: \{\} <br /> |


#### EnforcementMode

_Underlying type:_ _string_

EnforcementMode selects the effect of the guards in a policy.

_Validation:_
- Enum: [Audit Enforce]

_Appears in:_
- [FlowLatticePolicySpec](#flowlatticepolicyspec)

| Field | Description |
| --- | --- |
| `Audit` | Audit reports a violation and permits the flow.<br /> |
| `Enforce` | Enforce blocks the flow and reports it.<br /> |


#### FailureMode

_Underlying type:_ _string_

FailureMode selects the behavior while the wire proxy does not operate.

_Validation:_
- Enum: [FailClosed FailOpenWithAlert]

_Appears in:_
- [SinkGuard](#sinkguard)

| Field | Description |
| --- | --- |
| `FailClosed` | FailClosed stops the flows that need the proxy.<br /> |
| `FailOpenWithAlert` | FailOpenWithAlert applies only the guards that need no proxy, and reports each flow.<br /> |


#### FlowLatticePolicy



FlowLatticePolicy gives labels to the data that the selected pods receive, and
guards the destinations that they send data to. If more than one policy selects
a pod, all sources and all guards apply.





| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `apiVersion` _string_ | `rhodamine.isochore.github.io/v1alpha1` | | |
| `kind` _string_ | `FlowLatticePolicy` | | |
| `kind` _string_ | Kind is a string value representing the REST resource this object represents.<br />Servers may infer this from the endpoint the client submits requests to.<br />Cannot be updated.<br />In CamelCase.<br />More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#types-kinds |  | Optional: \{\} <br /> |
| `apiVersion` _string_ | APIVersion defines the versioned schema of this representation of an object.<br />Servers should convert recognized schemas to the latest internal value, and<br />may reject unrecognized values.<br />More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#resources |  | Optional: \{\} <br /> |
| `metadata` _[ObjectMeta](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#objectmeta-v1-meta)_ | Refer to Kubernetes API documentation for fields of `metadata`. |  | Optional: \{\} <br /> |
| `spec` _[FlowLatticePolicySpec](#flowlatticepolicyspec)_ |  |  | Required: \{\} <br /> |
| `status` _[FlowLatticePolicyStatus](#flowlatticepolicystatus)_ |  |  | Optional: \{\} <br /> |


#### FlowLatticePolicySpec



FlowLatticePolicySpec is the content of a policy.



_Appears in:_
- [FlowLatticePolicy](#flowlatticepolicy)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `enforcementMode` _[EnforcementMode](#enforcementmode)_ | EnforcementMode applies to all guards in this policy. | Enforce | Enum: [Audit Enforce] <br />Optional: \{\} <br /> |
| `granularityMode` _[GranularityMode](#granularitymode)_ | GranularityMode selects the subject that has a label. If more than one policy<br />selects a pod, the strictest mode applies: SandboxScope, ContextLeaseScope,<br />TaskScope. | SandboxScope | Enum: [SandboxScope TaskScope ContextLeaseScope] <br />Optional: \{\} <br /> |
| `strictHeapIsolation` _boolean_ | StrictHeapIsolation joins the labels of concurrent leases. Set it to false only<br />if the runtime isolates the memory of each request. | true | Optional: \{\} <br /> |
| `workloadSelector` _[LabelSelector](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#labelselector-v1-meta)_ | WorkloadSelector selects pods in the namespace of the policy. An empty selector<br />selects all pods. A selector that is not valid also selects all pods, and the<br />Accepted condition reports it. The maximum is 64 labels, 64 expressions, and 64<br />values for each expression. |  | Required: \{\} <br /> |
| `defaultExternalLabel` _[LatticeLabel](#latticelabel)_ | DefaultExternalLabel is the label of each peer outside the cluster that no<br />source matches on all ports. If no policy of a pod sets it, the label has<br />secrecy 0 and integrity 0. |  | Optional: \{\} <br /> |
| `sources` _[Source](#source) array_ | Sources give labels to the data that the pod receives. |  | MaxItems: 64 <br />Optional: \{\} <br /> |
| `sinkGuards` _[SinkGuard](#sinkguard) array_ | SinkGuards limit the labels that can flow to a destination. |  | MaxItems: 64 <br />Optional: \{\} <br /> |


#### FlowLatticePolicyStatus



FlowLatticePolicyStatus is the state of a policy.



_Appears in:_
- [FlowLatticePolicy](#flowlatticepolicy)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `selectedPods` _integer_ | SelectedPods is the number of pods that the policy selects. |  | Optional: \{\} <br /> |
| `conditions` _[Condition](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#condition-v1-meta) array_ | Conditions are Accepted, ResolvedRefs, and PodsConfined. |  | Optional: \{\} <br /> |


#### FlowNode



FlowNode has the capabilities and the public keys of one node. The controller
makes and deletes it.





| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `apiVersion` _string_ | `rhodamine.isochore.github.io/v1alpha1` | | |
| `kind` _string_ | `FlowNode` | | |
| `kind` _string_ | Kind is a string value representing the REST resource this object represents.<br />Servers may infer this from the endpoint the client submits requests to.<br />Cannot be updated.<br />In CamelCase.<br />More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#types-kinds |  | Optional: \{\} <br /> |
| `apiVersion` _string_ | APIVersion defines the versioned schema of this representation of an object.<br />Servers should convert recognized schemas to the latest internal value, and<br />may reject unrecognized values.<br />More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#resources |  | Optional: \{\} <br /> |
| `metadata` _[ObjectMeta](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#objectmeta-v1-meta)_ | Refer to Kubernetes API documentation for fields of `metadata`. |  | Optional: \{\} <br /> |
| `status` _[FlowNodeStatus](#flownodestatus)_ |  |  | Optional: \{\} <br /> |


#### FlowNodeStatus



FlowNodeStatus is the state of a node.



_Appears in:_
- [FlowNode](#flownode)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `agentVersion` _string_ | AgentVersion is the version of the agent. |  | Optional: \{\} <br /> |
| `capabilities` _[NodeCapabilities](#nodecapabilities)_ | Capabilities are the results of the feature probes on the node. |  | Optional: \{\} <br /> |
| `bootID` _string_ | BootID identifies the boot of the machine in which the agent started. If it is<br />different from the boot ID in the status of the Node, the node has no enforcement<br />until the agent starts again. |  | Optional: \{\} <br /> |
| `enforcedSince` _[Time](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#time-v1-meta)_ | EnforcedSince is the start of the enforcement in this boot. A restart or an upgrade<br />of the agent does not change it. The labels of a container that started before this<br />time are not complete. |  | Optional: \{\} <br /> |
| `addresses` _string array_ | Addresses are the addresses at which the node accepts a node port, except loopback<br />and link-local IPv6 addresses. One example is the address of the CNI bridge. |  | MaxItems: 256 <br />Optional: \{\} <br /> |
| `sandboxes` _string array_ | Sandboxes are the UIDs of the pods that have their own network stack, and whose<br />packets go through the guards. |  | MaxItems: 1024 <br />Optional: \{\} <br /> |
| `keys` _[NodeKey](#nodekey) array_ | Keys are the public keys of the wire proxy. |  | Optional: \{\} <br /> |
| `stream` _string_ | Stream identifies the stream that wrote the Connected condition. |  | Optional: \{\} <br /> |
| `conditions` _[Condition](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#condition-v1-meta) array_ | Conditions are Connected and FunctionsAvailable. |  | Optional: \{\} <br /> |


#### GranularityMode

_Underlying type:_ _string_

GranularityMode selects the subject that has a label.

_Validation:_
- Enum: [SandboxScope TaskScope ContextLeaseScope]

_Appears in:_
- [FlowLatticePolicySpec](#flowlatticepolicyspec)

| Field | Description |
| --- | --- |
| `SandboxScope` | SandboxScope gives one label to the pod.<br /> |
| `TaskScope` | TaskScope gives one label to each process and its descendants.<br /> |
| `ContextLeaseScope` | ContextLeaseScope gives one label to each request lease.<br /> |


#### HTTPMethod

_Underlying type:_ _string_

HTTPMethod is an HTTP method in upper case.

_Validation:_
- MaxLength: 32
- Pattern: `^[A-Z][A-Z-]*$`

_Appears in:_
- [Destination](#destination)



#### ImageDigest

_Underlying type:_ _string_

ImageDigest is the digest of a container image.

_Validation:_
- MaxLength: 71
- Pattern: `^sha256:[a-f0-9]{64}$`

_Appears in:_
- [DeclassifierSelector](#declassifierselector)



#### ItemName

_Underlying type:_ _string_

ItemName identifies a source or a guard in a policy.

_Validation:_
- MaxLength: 63
- MinLength: 1
- Pattern: `^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`

_Appears in:_
- [SinkGuard](#sinkguard)
- [Source](#source)



#### JSONField



JSONField selects a member of the objects in a JSON document, at each depth.



_Appears in:_
- [Destination](#destination)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `name` _string_ | Name is the name of the member, in ASCII. The comparison ignores the case, "_", "-",<br />and spaces, because some parsers do the same. |  | MaxLength: 128 <br />Pattern: `^[ -~]*[!-,.-^a-~][ -~]*$` <br />Required: \{\} <br /> |
| `values` _[JSONValuePattern](#jsonvaluepattern) array_ | Values are the values of the member that the guard applies to. A number matches<br />each pattern, an array matches if one of its elements matches, and an object does<br />not match. If the list is absent, each value matches. |  | MaxItems: 32 <br />MaxLength: 100 <br />MinItems: 1 <br />Pattern: `^[!-~]+$` <br />Optional: \{\} <br /> |


#### JSONValuePattern

_Underlying type:_ _string_

JSONValuePattern is a text, true, false, or null, with the wildcards * and ?. The
comparison ignores the case, white space, and control characters.

_Validation:_
- MaxLength: 100
- Pattern: `^[!-~]+$`

_Appears in:_
- [JSONField](#jsonfield)



#### KeyUsage

_Underlying type:_ _string_

KeyUsage is the purpose of a key.

_Validation:_
- Enum: [Live Stored]

_Appears in:_
- [NodeKey](#nodekey)

| Field | Description |
| --- | --- |
| `Live` | KeyLive signs live envelopes and authenticates tunnels.<br /> |
| `Stored` | KeyStored signs stored envelopes and receipts.<br /> |


#### LatticeBounds



LatticeBounds is the highest label that a sink accepts.



_Appears in:_
- [SinkGuard](#sinkguard)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `maxSecrecyTier` _integer_ | MaxSecrecyTier is the highest secrecy that can flow to the sink. |  | Maximum: 255 <br />Minimum: 0 <br />Required: \{\} <br /> |
| `allowedCompartments` _[CompartmentName](#compartmentname) array_ | AllowedCompartments are the compartments that can flow to the sink. An empty<br />list permits only labels without a compartment. |  | MaxItems: 64 <br />MaxLength: 63 <br />MinLength: 1 <br />Pattern: `^[A-Za-z0-9]([A-Za-z0-9_.-]*[A-Za-z0-9])?$` <br />Optional: \{\} <br /> |
| `minIntegrityTier` _integer_ | MinIntegrityTier is the lowest integrity that can flow to the sink. |  | Maximum: 255 <br />Minimum: 0 <br />Required: \{\} <br /> |


#### LatticeLabel



LatticeLabel is a position in the lattice.



_Appears in:_
- [FlowLatticePolicySpec](#flowlatticepolicyspec)
- [Source](#source)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `secrecyTier` _integer_ | SecrecyTier is 0 for public data and 255 for the most secret data. |  | Maximum: 255 <br />Minimum: 0 <br />Required: \{\} <br /> |
| `integrityTier` _integer_ | IntegrityTier is 0 for data that is not trusted and 255 for data that the<br />system verified. |  | Maximum: 255 <br />Minimum: 0 <br />Required: \{\} <br /> |
| `compartments` _[CompartmentName](#compartmentname) array_ | Compartments are names from the CompartmentDictionary. A name that the<br />dictionary does not have gives the label all compartments. |  | MaxItems: 64 <br />MaxLength: 63 <br />MinLength: 1 <br />Pattern: `^[A-Za-z0-9]([A-Za-z0-9_.-]*[A-Za-z0-9])?$` <br />Optional: \{\} <br /> |


#### MCPServer

_Underlying type:_ _string_

MCPServer is the URL of an MCP server: mcp://<host>[:<port>].

_Validation:_
- MaxLength: 265
- Pattern: `^mcp://([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(:[1-9][0-9]{0,4})?$`

_Appears in:_
- [Destination](#destination)



#### MCPToolPattern

_Underlying type:_ _string_

MCPToolPattern is the name of an MCP tool, with the wildcards * and ?.

_Validation:_
- MaxLength: 128
- Pattern: `^[A-Za-z0-9_./*?-]+$`

_Appears in:_
- [Destination](#destination)



#### NodeCapabilities



NodeCapabilities are the results of the feature probes on a node.



_Appears in:_
- [FlowNodeStatus](#flownodestatus)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `kernel` _string_ | Kernel is the kernel release. |  | Optional: \{\} <br /> |
| `architecture` _string_ | Architecture is the CPU architecture. |  | Optional: \{\} <br /> |
| `hooks` _[ProcessHooks](#processhooks)_ | Hooks is the type of the process hooks. If it is None, a Secret taints a pod at its<br />start and TaskScope is not available. |  | Enum: [None FmodRet LSM] <br />Required: \{\} <br /> |
| `taskScope` _boolean_ | TaskScope is true if the node supports TaskScope. |  | Required: \{\} <br /> |
| `geneve` _boolean_ | Geneve is true if the node adds the Geneve option. |  | Required: \{\} <br /> |
| `sandboxes` _boolean_ | Sandboxes is true if the guards apply to a pod that starts in a sandbox, such as<br />gVisor or Kata Containers. |  | Optional: \{\} <br /> |


#### NodeKey



NodeKey is a public key of the wire proxy on a node.



_Appears in:_
- [FlowNodeStatus](#flownodestatus)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `usage` _[KeyUsage](#keyusage)_ | Usage is Live or Stored. |  | Enum: [Live Stored] <br />Required: \{\} <br /> |
| `epoch` _integer_ | Epoch identifies the key. |  | Maximum: 4.294967295e+09 <br />Minimum: 0 <br />Required: \{\} <br /> |
| `publicKey` _integer array_ | PublicKey is an Ed25519 public key. |  | MaxLength: 44 <br />Required: \{\} <br /> |
| `notBefore` _[Time](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#time-v1-meta)_ | NotBefore is the time of the registration. |  | Required: \{\} <br /> |
| `notAfter` _[Time](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#time-v1-meta)_ | NotAfter is the end of verification. For the key that the node uses now, it<br />includes the emergency validity. For a key after rotation, it is the end of the<br />overlap or of the message retention. |  | Required: \{\} <br /> |
| `retired` _boolean_ | Retired is true if the node does not sign with this key now. |  | Optional: \{\} <br /> |


#### ProcessHooks

_Underlying type:_ _string_

ProcessHooks is the type of the process hooks on a node.

_Validation:_
- Enum: [None FmodRet LSM]

_Appears in:_
- [NodeCapabilities](#nodecapabilities)

| Field | Description |
| --- | --- |
| `None` |  |
| `FmodRet` |  |
| `LSM` |  |


#### Protocol

_Underlying type:_ _string_

Protocol is a message protocol that the wire proxy cannot detect.

_Validation:_
- Enum: [Kafka NATS]

_Appears in:_
- [Destination](#destination)

| Field | Description |
| --- | --- |
| `Kafka` |  |
| `NATS` |  |


#### SecretKeyReference



SecretKeyReference selects a value in a Secret.



_Appears in:_
- [Credential](#credential)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `name` _string_ | Name is the name of the Secret. |  | MaxLength: 253 <br />MinLength: 1 <br />Required: \{\} <br /> |
| `key` _string_ | Key is the name of the value in the Secret. The value must have only printable<br />ASCII characters, without a space or a new line at its ends. |  | MaxLength: 253 <br />Pattern: `^[-._a-zA-Z0-9]+$` <br />Required: \{\} <br /> |


#### ServiceReference



ServiceReference identifies a Service.



_Appears in:_
- [Destination](#destination)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `name` _string_ | Name is the name of the Service. |  | MaxLength: 63 <br />MinLength: 1 <br />Required: \{\} <br /> |
| `namespace` _string_ | Namespace is the namespace of the Service. The default is the namespace of the<br />policy. |  | MaxLength: 63 <br />MinLength: 1 <br />Optional: \{\} <br /> |


#### SinkGuard



SinkGuard limits the labels that can flow to a set of destinations.



_Appears in:_
- [FlowLatticePolicySpec](#flowlatticepolicyspec)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `name` _[ItemName](#itemname)_ | Name is unique in the policy. |  | MaxLength: 63 <br />MinLength: 1 <br />Pattern: `^[a-z0-9]([a-z0-9-]*[a-z0-9])?$` <br />Required: \{\} <br /> |
| `target` _[Destination](#destination)_ | Target selects the destinations and the requests. |  | Required: \{\} <br /> |
| `bounds` _[LatticeBounds](#latticebounds)_ | Bounds is the highest label that the target accepts. |  | Required: \{\} <br /> |
| `onViolation` _[ViolationResponse](#violationresponse)_ | OnViolation selects the action for a flow that is not in the bounds. | \{ action:Deny \} | Optional: \{\} <br /> |
| `failureMode` _[FailureMode](#failuremode)_ | FailureMode selects the behavior while the wire proxy does not operate. | FailClosed | Enum: [FailClosed FailOpenWithAlert] <br />Optional: \{\} <br /> |
| `credential` _[Credential](#credential)_ | Credential is a secret that the wire proxy sets in each request to the target. The<br />proxy removes the credentials that the application sends. Only HTTP requests to the<br />names in dnsPatterns, or to the DNS names of the Service, get to the target. |  | Optional: \{\} <br /> |


#### Source



Source gives a label to the data from a set of peers.



_Appears in:_
- [FlowLatticePolicySpec](#flowlatticepolicyspec)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `name` _[ItemName](#itemname)_ | Name is unique in the policy. |  | MaxLength: 63 <br />MinLength: 1 <br />Pattern: `^[a-z0-9]([a-z0-9-]*[a-z0-9])?$` <br />Required: \{\} <br /> |
| `match` _[Destination](#destination)_ | Match selects the peers. |  | Required: \{\} <br /> |
| `applyLabel` _[LatticeLabel](#latticelabel)_ | ApplyLabel is joined into the label of the subject before it receives data. |  | Required: \{\} <br /> |


#### TLSMode

_Underlying type:_ _string_

TLSMode selects how the wire proxy handles TLS.

_Validation:_
- Enum: [Passthrough Originate Intercept]

_Appears in:_
- [TLSOptions](#tlsoptions)

| Field | Description |
| --- | --- |
| `Passthrough` | TLSPassthrough does not read TLS. All guards apply, also those with an L7 condition.<br /> |
| `Originate` | TLSOriginate adds TLS to plain HTTP from the application.<br /> |
| `Intercept` | TLSIntercept ends the TLS connection with a certificate from the interception CA.<br /> |


#### TLSOptions



TLSOptions selects how the wire proxy handles TLS.



_Appears in:_
- [Destination](#destination)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `mode` _[TLSMode](#tlsmode)_ | Mode is Passthrough, Originate, or Intercept. | Passthrough | Enum: [Passthrough Originate Intercept] <br />Optional: \{\} <br /> |


#### Transform



Transform is a limit on declassification.



_Appears in:_
- [DeclassifierBindingSpec](#declassifierbindingspec)
- [DeclassifierBindingStatus](#declassifierbindingstatus)
- [DeclassifierGrant](#declassifiergrant)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `maxIntegrityUpgradeTo` _integer_ | MaxIntegrityUpgradeTo is the highest integrity that the output can have, if the<br />input was lower. |  | Maximum: 255 <br />Minimum: 0 <br />Required: \{\} <br /> |
| `minSecrecyFloor` _integer_ | MinSecrecyFloor is the lowest secrecy that the output can have, if the input was<br />higher. |  | Maximum: 255 <br />Minimum: 0 <br />Required: \{\} <br /> |
| `removableCompartments` _[CompartmentName](#compartmentname) array_ | RemovableCompartments are the compartments that the output can lose. |  | MaxItems: 64 <br />MaxLength: 63 <br />MinLength: 1 <br />Pattern: `^[A-Za-z0-9]([A-Za-z0-9_.-]*[A-Za-z0-9])?$` <br />Optional: \{\} <br /> |


#### ViolationAction

_Underlying type:_ _string_

ViolationAction is the result of a flow that is not in the bounds.

_Validation:_
- Enum: [Deny RedirectToDeclassifier]

_Appears in:_
- [ViolationResponse](#violationresponse)

| Field | Description |
| --- | --- |
| `Deny` | Deny blocks the flow.<br /> |
| `RedirectToDeclassifier` | RedirectToDeclassifier sends the request to a declassifier.<br /> |


#### ViolationResponse



ViolationResponse selects the action for a violation.



_Appears in:_
- [SinkGuard](#sinkguard)

| Field | Description | Default | Validation |
| --- | --- | --- | --- |
| `action` _[ViolationAction](#violationaction)_ | Action is Deny or RedirectToDeclassifier. | Deny | Enum: [Deny RedirectToDeclassifier] <br />Optional: \{\} <br /> |
| `declassifierBindingRef` _string_ | DeclassifierBindingRef is the name of a DeclassifierBinding in the namespace of<br />the policy. |  | MaxLength: 253 <br />MinLength: 1 <br />Optional: \{\} <br /> |


