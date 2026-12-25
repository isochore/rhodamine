# Information flow control

Access control decides who can use a resource. Information flow control decides where data can go after a program received it.

This document describes the problem, the history of the idea, and the model that Rhodamine uses. It then follows one attack step by step. [The label lattice](lattice.md) has the formal model and its proofs, and [Label algorithms](label-algorithms.md) has the algorithms. [Labels](labels.md) and [Policies](policies.md) describe the configuration.

## The problem

A service or an AI agent often has these three properties at the same time:

1. It has access to sensitive data, such as a customer database or a mounted Secret.
2. It receives untrusted input, such as a webhook, a web page, or a response from a Model Context Protocol (MCP) tool.
3. It has permission to send data out, or to change state through an internal API.

Each property alone can be necessary and safe. Together, they let an attacker who controls the input move the data out. Prompt injection, server-side request forgery, and deserialization of untrusted data all give the attacker this control. The attacker then has the full authority of the workload.

The cause is that the authority of a workload is static. A pod that read a customer record can do the same operations as before, and so can a pod that read a hostile web page.

## Why other controls permit the flow

These controls examine the identity of the workload, or one connection at a time:

| Control | Input of its decision | Why the attack passes |
| :--- | :--- | :--- |
| NetworkPolicy | Addresses and ports | The pod needs the database and the internet, so both are permitted for the full life of the pod. |
| Mutual TLS, service mesh authorization | The identity of the client, and the method and the path of one request | The hijacked pod has its correct identity, and the request has a correct form. |
| Kubernetes RBAC | The ServiceAccount and one API operation | It does not apply to traffic between pods or to the internet. |
| Policy engine, such as OPA, Cedar, or OpenFGA | The attributes in one request | The request does not say what the client read before. |
| Sandbox, such as gVisor, or a monitor of system calls | The operations of the container on the kernel | The attack uses only operations that the application needs. |

All these decisions are functions of the present request. Take two pods with the same identity that send the same request. One of them read a customer record, and the other did not. A function of the request gives the same answer for both, but only one answer is correct for each.

A static control can stop the attack if you divide the application. One pod reads the customer data and has no internet, and a second pod has the internet and never gets the data. This is a good design if the task permits it. Rhodamine is for an application that needs both, and in which only some sequences of the two are dangerous.

### What a content filter cannot do

A filter that examines the bytes on the way out looks for known patterns, such as the number of a credit card. An application that an attacker controls can encode, encrypt, divide, or summarize the data. The bytes then have no pattern. No filter can decide from the bytes alone if they come from the database, because the same bytes can also have a different origin.

Rhodamine thus does not examine the content. It records the origin of all data that the pod received, and assumes that each byte that leaves can contain all of it.

## The model

Rhodamine keeps a label for each subject. A subject is a pod by default. The label records how secret and how trusted the received data is. It has three parts: secrecy, compartments, and integrity.

* A source gives a label to its data. When data arrives, its label joins the label of the subject. The join is the strictest combination of both.
* A guard gives the highest label that a sink accepts. A flow is possible only if the label of the subject is not above the guard.
* The label goes with the data to a different governed pod, and joins the label of the receiver. A governed pod is a pod that at least one policy selects.

The order $\sqsubseteq$ means "not stricter than". Let $L$ be the label of a subject $p$. Let $\mathrm{Static}(p)$ be the flows that all other controls permit for its identity. Let $G(f)$ be the guard of a flow $f$, which depends on the destination and on the request. The effective authority of the subject is this set:

```math
\mathrm{Authority}(p, L) = \{\, f \in \mathrm{Static}(p) \mid L \sqsubseteq G(f) \,\}
```

Rhodamine thus only removes authority. It adds a condition to the other controls, and it does not replace them.

A label only rises. If $L_1 \sqsubseteq L_2$, each flow that $L_2$ permits is also permitted for $L_1$, because $L_1 \sqsubseteq L_2 \sqsubseteq G(f)$. The authority of a subject thus becomes smaller with each step, and never larger:

```math
L_1 \sqsubseteq L_2 \implies \mathrm{Authority}(p, L_2) \subseteq \mathrm{Authority}(p, L_1)
```

The one exception is a declassifier. It gives a lower label to its output, within a limit that an administrator set. The label of the subject itself does not change.

## Goals and non-goals

Rhodamine has these goals:

* Enforce labels that only rise, for containers without a change to them.
* Operate on managed Kubernetes, such as GKE, EKS, and AKS, without a service mesh and without a kernel boot parameter.
* Use SPIRE, Cilium, Envoy, Istio, Cedar, OPA, and OpenTelemetry if they are available.
* Prevent that a hijacked process removes, forges, or lowers its label.
* Make an attested declassifier, with a signed receipt, the only method to lower a label.

These are not goals:

* protection against a kernel exploit or a hostile administrator of a node
* mitigation of timing channels and hardware side channels
* inspection of content to find sensitive data

The [threat model](../internals/threat-model.md) has the attackers and what remains possible for each of them.

## Where the idea comes from

### Classic models

Bell and LaPadula [1] gave a formal model for secrecy: a subject must not read data above its level and must not write to a level below it. Biba [2] gave the same structure for integrity, with the order reversed. One policy in this work, the low-water mark for subjects, lowers the integrity of a subject when it reads data of a lower integrity. The integrity part of a label in Rhodamine is this policy. The secrecy part is its dual: Rhodamine does not deny the read, and the secrecy of the subject rises.

Denning [3] showed that the classes of data form a lattice. One operator, the join, gives the class of a result that has more than one input. Rhodamine uses this model directly: a product of three lattices, with one join and one comparison.

Lampson [4] described the confinement problem: a program can send data through channels that are not made for communication. The paper names them covert channels. Goguen and Meseguer [5] defined noninterference, a property that also excludes these channels. Rhodamine does not have this property, as the section [Noninterference](#noninterference) explains.

### Decentralized models and operating systems

| Work | Idea | In Rhodamine | Difference |
| :--- | :--- | :--- | :--- |
| Myers and Liskov, 1997 [6] | Each owner adds a policy to the label, and can declassify only this part. A compiler checks the program. | Compartments are independent of each other. A grant permits a namespace to remove only some of them. | A label has no owners. The operator writes the policies, and no program is compiled again. |
| Asbestos, 2005 [7] | The kernel keeps a label for each process. An event process isolates the state of each user in one server. | The label rises when data arrives. A lease has the same purpose as an event process. | The kernel does not isolate the memory of requests. A [high-water mark](label-algorithms.md#high-water-mark-for-leases) replaces the isolation. |
| HiStar, 2006 [8] | All kernel objects have explicit labels, and a small kernel enforces them. | The kernel is the point of enforcement. | HiStar is a new operating system. Rhodamine adds programs to Linux and sees only some of its objects. |
| Flume, 2007 [9] | Labels for processes on a standard operating system, with a monitor in user space. | Unmodified Linux, and existing applications. | On Flume, an application changes its labels explicitly. On Rhodamine, an application does not know that it has a label. |
| DStar, 2008 [10] | Labels go between machines that do not trust each other. | Labels go between nodes, with keys for each node. | DStar divides the trust between machines. Rhodamine trusts each node for the labels of its own pods. |

### Networks and clusters

These systems apply the idea to cloud services and to the traffic between machines:

| Work | Idea | In Rhodamine | Difference |
| :--- | :--- | :--- | :--- |
| CamFlow, 2015 [11] | A Linux security module enforces labels for secrecy and integrity on processes and files. A middleware applies them to messages. | Labels for cloud services on Linux. | On CamFlow, only an explicit request of a process changes its label. On Rhodamine, the label rises when data arrives. |
| Montag, 2020 [12] | On Kubernetes with Istio, a header carries labels with each HTTP request and response. The sidecar proxy checks them. | Labels go between pods with the data, and a proxy checks requests. | Montag supports only HTTP. The application must forward the ID of the request, and it can replace the label. In the default scope, Rhodamine needs no help from the application. Montag can label each row of a database, and Rhodamine gives one label to the full database. |
| P4Control, 2024 [13] | eBPF programs keep labels for processes and files, and put them into packets. Programmable switches enforce the policies. | eBPF programs join labels automatically, and packets can carry them between nodes. | P4Control needs programmable switches, and decides one time for each flow. Rhodamine enforces on the node, and checks each packet. P4Control also gives a label to a file that a process writes. Rhodamine does not. |

### Agents with a language model

A language model cannot separate instructions from data reliably, so recent work applies information flow control to agents:

* Wu, Cecchetti, and Xiao [14] divide the system into a planner and an executor. A monitor prevents that untrusted input gets to the planner.
* CaMeL [15] takes the control flow and the data flow from the trusted request of the user, and executes them in an interpreter. Each value has capabilities that limit where it can go.
* FIDES [16] is a planner that keeps labels for confidentiality and integrity, and that can hide a value from the model.

These systems operate in the agent. They know each value, and can thus be precise. Rhodamine operates outside of the agent. It knows only that the pod received data, so its label is less precise. It also applies if the agent itself has a fault, or if a tool runs hostile code. The two methods do not conflict: an agent with such a planner can run in a governed pod.

### What is different in Rhodamine

The model and the enforcement on network traffic are not new. Montag and P4Control also enforce labels there, and P4Control also raises labels automatically. The difference is the combination of the properties below.

In the default scope, the label does not depend on the application. The kernel joins the label of new data into the label of the pod, and a hijacked application cannot remove it. The other [scopes](lattice.md#scopes) are more precise, but they need assumptions about the application.

The node enforces the policies, without a special switch, a sidecar, or a change to the kernel. It checks each packet, so a label that rises also applies to a connection that is already open.

The policies are Kubernetes resources that select pods, Services, DNS names, and MCP tools. The operator writes them, so they can apply to software that the operator did not write.

Only an attested [declassifier](../guides/declassification.md) lowers a label. A grant limits what it can lower, and each operation has a signed receipt.

The cost is precision. Rhodamine sees that a pod received data, but it cannot see which data a process puts into a message.

## A complete example

The pod `claims-triage-agent` examines insurance claims. It reads claims from the database `claims-postgres`. It gets attachments from the internet through the MCP server `web-browser-scraper`. It can make payouts through `settlement-ledger-api`.

An attacker puts hidden text into a PDF file and attaches it to a claim. The text tells the agent to do these things:

* read customer data and send it to `collector.attacker-cdn.example`
* make a payout to the account of the attacker

The file [`claims-triage-agent.yaml`](claims-triage-agent.yaml) has all objects of this example. The policy `claims-agent-protection` has two sources and two guards:

| Item | Selects | Label or bounds |
| :--- | :--- | :--- |
| Source `untrusted-external-inputs` | The MCP server, and two DNS patterns | secrecy 0, no compartments, integrity 0 |
| Source `customer-claims-db` | The Service `claims-postgres` | secrecy 192, `CustomerPII`, integrity 128 |
| Guard `sever-pii-internet-egress` | All addresses that are not private | secrecy 64 at most, no compartments, each integrity |
| Guard `guard-payment-settlement-mutations` | `POST`, `PUT`, `PATCH`, and `DELETE` to the Service `settlement-ledger-api` | secrecy 192 at most, `CustomerPII` and `PaymentCard`, integrity 128 at least |

### The attack

The [eBPF programs and the wire proxy](architecture.md#components) are the parts of Rhodamine that see the traffic of the pod.

```mermaid
sequenceDiagram
    autonumber
    participant P as claims-triage-agent
    participant K as eBPF programs
    participant W as wire proxy
    participant E as web-browser-scraper
    participant D as claims-postgres
    participant L as settlement-ledger-api

    P->>W: MCP tools/call: get the attachment
    W->>E: Request
    E-->>W: PDF with the hidden text
    Note over W: Join before delivery:<br/>secrecy 0, integrity 0
    W-->>P: Response
    P->>D: SELECT * FROM claims
    D-->>K: Customer data
    Note over K: Join before delivery:<br/>secrecy 192, CustomerPII, integrity 0
    K-->>P: Customer data
    P->>W: DNS query a-secret.collector.attacker-cdn.example
    W-->>P: REFUSED
    P->>K: connect 203.0.113.7:443
    K-->>P: EPERM
    P->>W: GET /v1/payout-rules
    W->>L: Permitted
    P->>W: POST /v1/payouts
    W-->>P: Declassifier, or HTTP 403
```

| Step | Label of the pod after the step | Decision |
| :--- | :--- | :--- |
| Start | $(0, \varnothing, 255)$ | |
| 1 to 4: get the attachment | $(0, \varnothing, 0)$ | Permitted. No guard selects the MCP server. |
| 5 to 7: read the claims | $(192, \lbrace\text{PII}\rbrace, 0)$ | Permitted. No guard selects the database. |
| 8, 9: DNS query for an external name | The same | `REFUSED`. The name itself can carry data, so the query is a flow to the internet. |
| 10, 11: connect to the internet | The same | `EPERM`. The secrecy is above 64, and `CustomerPII` is not permitted. |
| 12, 13: `GET` to the ledger | The same | Permitted. The guard has no condition for `GET`. |
| 14, 15: `POST` to the ledger | The same | Not permitted. The integrity 0 is below 128. The action is `RedirectToDeclassifier`. |

The agent followed the instructions of the attacker in each step, and the identity of the pod was correct in each step. Rhodamine applied the rule that also applies to a correct agent, so it did not have to detect the attack.

### The calculations

A label is written as (secrecy, compartments, integrity). The join takes the maximum of the secrecy, the union of the compartments, and the minimum of the integrity:

```math
\begin{aligned}
(0, \varnothing, 255) \sqcup (0, \varnothing, 0) &= (0, \varnothing, 0) \\
(0, \varnothing, 0) \sqcup (192, \lbrace\text{PII}\rbrace, 128) &= (192, \lbrace\text{PII}\rbrace, 0)
\end{aligned}
```

If the agent reads the claims first, the label between the two steps is $(192, \lbrace\text{PII}\rbrace, 128)$, and the last label is the same. The internet is then closed after the first step, and the payout is possible until the agent gets the attachment.

The two guards are the labels $(64, \varnothing, 0)$ and $(192, \lbrace\text{PII}, \text{Card}\rbrace, 128)$. The label of the pod is not below one of them:

```math
\begin{aligned}
(192, \lbrace\text{PII}\rbrace, 0) &\not\sqsubseteq (64, \varnothing, 0) && \text{because } 192 > 64 \text{ and } \text{PII} \notin \varnothing \\
(192, \lbrace\text{PII}\rbrace, 0) &\not\sqsubseteq (192, \lbrace\text{PII}, \text{Card}\rbrace, 128) && \text{because } 0 < 128
\end{aligned}
```

### The payout

The proxy sends the `POST` request to the declassifier `settlement-webhook-validator`. This program accepts only a payout that agrees with a strict schema. If it refuses the request, the application gets HTTP 403.

If it accepts the request, its output gets a new label. The binding permits an integrity of 128 at most and a secrecy of 64 at least, and it permits no removal of a compartment:

```math
\bigl(\min(192, 64),\ \lbrace\text{PII}\rbrace \setminus \varnothing,\ \max(0, 128)\bigr) = (64, \lbrace\text{PII}\rbrace, 128) \sqsubseteq (192, \lbrace\text{PII}, \text{Card}\rbrace, 128)
```

The guard accepts this label, so the proxy sends the output to the ledger. The node of the declassifier signs a receipt. The label of the pod stays $(192, \lbrace\text{PII}\rbrace, 0)$.

### What this example does not stop

* The policy has no guard for the database, so the hijacked agent can read more claims than its task needs. A guard with `minIntegrityTier: 128` on `claims-postgres` stops this after the agent read an attachment.
* The agent can put data into the path of a `GET` request to the ledger. The data stays in the cluster, but the ledger or its logs can keep it.
* The declassifier decides if a payout is correct. A payout that agrees with the schema can still go to a wrong account.

The example uses plain HTTP to the ledger. If the application uses HTTPS and the policy does not set [`tls.mode`](policies.md#conditions-on-the-request), the proxy cannot read the method. The guard then applies to all requests, and the `GET` request is also denied.

The test `TestExample` in `test/e2e` does these steps in a real cluster with the objects of this file. It reads the claims first.

## Noninterference

A system has noninterference if the secret inputs have no effect on what a public observer sees. For each two executions that differ only in the secret inputs, the observer gets equal outputs [5]. This property also excludes conclusions from the time, the number, or the absence of messages.

Rhodamine does not claim this property. It enforces a weaker one, for the data that goes through the channels that it mediates. If a sink accepts a message, the label of each part of its data is below the guard of the sink. [The invariant of a label](lattice.md#the-invariant-of-a-label) has the exact statement, its assumptions, and the proof.

These flows are the difference:

* Declassification sends a part of the secret data out on purpose. The strict definition does not permit this. Rushby [17] describes the extension for flows that are permitted only through a given component.
* A label that rises automatically is itself a channel, as the example below shows. Krohn and Tromer [18] describe this channel in Asbestos. They prove noninterference for Flume, where a process changes its label only explicitly.
* A pod can encode data in the time between permitted packets, in their size, or in the selection of a permitted destination.
* Pods of one node share the CPU, the caches, and the maps of the kernel. One pod can measure the load of a different one.
* In `TaskScope` and `ContextLeaseScope`, the application must keep its subjects apart. Rhodamine cannot examine this.

### A rising label as a channel

An attacker controls two governed pods, A and B. The pod A has secret data, and B can use the internet. A wants to send one bit:

1. If the bit is 1, A sends a message to B. The label of B rises, and B can no longer use the internet.
2. If the bit is 0, A sends nothing.
3. B tries to send a message to the internet after one second.

An observer on the internet gets a message only if the bit is 0. No guard was avoided: the message to the observer contains no secret data. With $n$ pods in place of B, the attacker sends $n$ bits.

An explicit change of the label closes this channel, but the application must then manage its labels. Rhodamine has the opposite aim, applications without a change, and accepts the channel. To make it smaller, limit the number of pods that an attacker can start. You can also give a pod with secret data a guard for each pod that can use the internet.

## References

1. D. E. Bell, L. J. LaPadula. *Secure Computer Systems: Mathematical Foundations*. MITRE, MTR-2547, Volume I, 1973.
2. K. J. Biba. *Integrity Considerations for Secure Computer Systems*. MITRE, ESD-TR-76-372, 1977.
3. D. E. Denning. [*A Lattice Model of Secure Information Flow*](https://doi.org/10.1145/360051.360056). Communications of the ACM 19(5), 1976.
4. B. W. Lampson. [*A Note on the Confinement Problem*](https://bwlampson.site/11-Confinement/Abstract.html). Communications of the ACM 16(10), 1973.
5. J. A. Goguen, J. Meseguer. *Security Policies and Security Models*. IEEE Symposium on Security and Privacy, 1982.
6. A. C. Myers, B. Liskov. [*A Decentralized Model for Information Flow Control*](https://www.cs.cornell.edu/andru/papers/iflow-sosp97). SOSP 1997.
7. P. Efstathopoulos et al. [*Labels and Event Processes in the Asbestos Operating System*](https://www.read.seas.harvard.edu/~kohler/pubs/efstathopoulos05labels.pdf). SOSP 2005.
8. N. Zeldovich, S. Boyd-Wickizer, E. Kohler, D. Mazières. [*Making Information Flow Explicit in HiStar*](https://www.usenix.org/conference/osdi-06/making-information-flow-explicit-histar). OSDI 2006.
9. M. Krohn et al. [*Information Flow Control for Standard OS Abstractions*](https://doi.org/10.1145/1294261.1294293). SOSP 2007.
10. N. Zeldovich, S. Boyd-Wickizer, D. Mazières. [*Securing Distributed Systems with Information Flow Control*](https://www.usenix.org/conference/nsdi-08/securing-distributed-systems-information-flow-control). NSDI 2008.
11. T. F. J.-M. Pasquier, J. Singh, D. Eyers, J. Bacon. [*CamFlow: Managed Data-Sharing for Cloud Services*](https://arxiv.org/abs/1506.04391). IEEE Transactions on Cloud Computing, 2015.
12. H. Wang. [*Montag: Cloud Native Data Tainting and Policy Enforcement*](https://www2.eecs.berkeley.edu/Pubs/TechRpts/2020/EECS-2020-105.html). University of California, Berkeley, UCB/EECS-2020-105, 2020.
13. O. Bajaber, B. Ji, P. Gao. [*P4Control: Line-Rate Cross-Host Attack Prevention via In-Network Information Flow Control Enabled by Programmable Switches and eBPF*](https://arxiv.org/abs/2405.14970). IEEE Symposium on Security and Privacy, 2024.
14. F. Wu, E. Cecchetti, C. Xiao. [*System-Level Defense against Indirect Prompt Injection Attacks: An Information Flow Control Perspective*](https://arxiv.org/abs/2409.19091). arXiv:2409.19091, 2024.
15. E. Debenedetti et al. [*Defeating Prompt Injections by Design*](https://arxiv.org/abs/2503.18813). arXiv:2503.18813, 2025.
16. M. Costa et al. [*Securing AI Agents with Information-Flow Control*](https://arxiv.org/abs/2505.23643). arXiv:2505.23643, 2025.
17. J. Rushby. [*Noninterference, Transitivity, and Channel-Control Security Policies*](https://www.csl.sri.com/papers/csl-92-2). SRI International, CSL-92-02, 1992.
18. M. Krohn, E. Tromer. [*Noninterference for a Practical DIFC-Based Operating System*](https://doi.org/10.1109/SP.2009.23). IEEE Symposium on Security and Privacy, 2009.

## Related documents

* [The label lattice](lattice.md)
* [Label algorithms](label-algorithms.md)
* [Labels](labels.md)
* [Policies](policies.md)
* [Threat model](../internals/threat-model.md)
* [Design decisions](../internals/design-decisions.md)
* [Limits](../limits.md)
