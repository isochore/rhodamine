# The label lattice

This document has the formal model of a label: its order, its join, and its guards. It states the invariant that Rhodamine keeps, what the proof assumes, and what the model gives an implementation. [Label algorithms](label-algorithms.md) has the algorithms for leases, declassification, lineage, and a change of the dictionary.

You do not need it to write a policy. [Labels](labels.md) has the description for a policy author. [Information flow control](information-flow-control.md) has the history of the model and a complete example.

## Labels as a lattice

A label is a triple $(s, C, i)$:

* The secrecy $s$ is a number from 0 to 255. A higher number is more secret.
* The compartments $C$ are a subset of 64 positions. The dictionary gives a name to each position.
* The integrity $i$ is a number from 0 to 255. A lower number is less trusted.

To compare two labels, ask which one is stricter. A label is stricter if its data is more secret, is in more compartments, or is less trusted. The order $\sqsubseteq$ means "not stricter than" and compares each part:

```math
(s_1, C_1, i_1) \sqsubseteq (s_2, C_2, i_2) \iff s_1 \le s_2 \;\land\; C_1 \subseteq C_2 \;\land\; i_1 \ge i_2
```

The direction of the integrity is reversed, because low integrity is the property that a guard limits. The set of labels is thus a product of three lattices:

```math
\mathcal{L} = \underbrace{(\{0..255\}, \le)}_{\text{secrecy}} \times \underbrace{(\mathcal{P}(\{0..63\}), \subseteq)}_{\text{compartments}} \times \underbrace{(\{0..255\}, \ge)}_{\text{integrity}}
```

The order is partial. The labels $(192, \varnothing, 255)$ and $(0, \lbrace\text{PII}\rbrace, 255)$ are not comparable: each one has a part that is stricter.

| Element | Value | Meaning |
| :--- | :--- | :--- |
| Bottom, $\bot$ | $(0, \varnothing, 255)$ | A subject that received no data |
| Top, $\top$ | $(255, \lbrace 0..63 \rbrace, 0)$ | Data about which nothing is known |

### Join

The join of two labels is the least label that is not below one of them:

```math
(s_1, C_1, i_1) \sqcup (s_2, C_2, i_2) = \bigl(\max(s_1, s_2),\ C_1 \cup C_2,\ \min(i_1, i_2)\bigr)
```

One property defines the join. A label $U$ is an upper bound of the join exactly if it is an upper bound of both parts:

```math
L_1 \sqcup L_2 \sqsubseteq U \iff L_1 \sqsubseteq U \;\land\; L_2 \sqsubseteq U \qquad (1)
```

Proof: for the secrecy, $\max(s_1, s_2) \le u$ if and only if $s_1 \le u$ and $s_2 \le u$. The same is true for the union with $\subseteq$, and for the minimum with $\ge$. ∎

The laws of a semilattice follow from (1). If two labels have the same upper bounds, each one is an upper bound of the other, so they are equal.

| Law | Statement | Proof idea |
| :--- | :--- | :--- |
| Commutative | $L_1 \sqcup L_2 = L_2 \sqcup L_1$ | The right side of (1) does not depend on the order. |
| Associative | $(L_1 \sqcup L_2) \sqcup L_3 = L_1 \sqcup (L_2 \sqcup L_3)$ | Both have the upper bounds that are above all three. |
| Idempotent | $L \sqcup L = L$ | $L \sqsubseteq U \land L \sqsubseteq U$ is the same as $L \sqsubseteq U$. |
| Identity | $L \sqcup \bot = L$ | Each label is above $\bot$. |
| Rises | $L_1 \sqsubseteq L_1 \sqcup L_2$ | Use (1) with $U = L_1 \sqcup L_2$. |
| Monotonic | $L_1 \sqsubseteq L_2 \implies L_1 \sqcup L_3 \sqsubseteq L_2 \sqcup L_3$ | $L_2 \sqcup L_3$ is above $L_1$ and above $L_3$. |

Property tests in Go and in Rust check these laws, and shared test vectors keep C, Go, and Rust equal.

### Example

This diagram has only two values for each part: secrecy 0 or 192, one compartment, and integrity 255 or 0. A line goes from a label to a stricter one. The join of two labels is the first label that you can get to from both.

```mermaid
flowchart BT
    A["⊥ = (0, ∅, 255)"]
    B["(192, ∅, 255)"]
    C["(0, {PII}, 255)"]
    D["(0, ∅, 0)"]
    E["(192, {PII}, 255)"]
    F["(192, ∅, 0)"]
    G["(0, {PII}, 0)"]
    H["(192, {PII}, 0)"]
    A --- B
    A --- C
    A --- D
    B --- E
    C --- E
    B --- F
    D --- F
    C --- G
    D --- G
    E --- H
    F --- H
    G --- H
```

The full lattice has $2^{80}$ elements, but no chain in it is long. The secrecy can rise 255 times, the compartments 64 times, and the integrity can decrease 255 times. The label of a subject thus changes 574 times at most.

## Guards

A guard is also an element of $\mathcal{L}$. It has the maximum secrecy, the permitted compartments, and the minimum integrity: $G = (s_{max}, C_{allow}, i_{min})$. A sink with this guard accepts a subject with the label $L$ if and only if $L \sqsubseteq G$.

The accepted labels are thus the set $\downarrow G$ of all labels below $G$. In the theory of orders, this set is a principal ideal. It has two properties:

* It is closed downward. If a sink accepts a label, it accepts each label below it. Thus, if a sink rejects a label, it rejects each label above it. A subject that is denied stays denied, because its label only rises.
* It is closed under the join. By (1), a sink accepts $L_1 \sqcup L_2$ if and only if it accepts $L_1$ and $L_2$. A decision for the label of a subject is thus the same as one decision for each item of data that it received.

The second property is also a limit. A guard cannot say "customer data or card data, but not both", because the set for this rule is not closed under the join. To keep two types of data apart, use two sinks.

### More than one guard

If more than one guard applies to a flow, the subject must satisfy all of them. This is the same as one guard, the meet:

```math
\downarrow G_1 \,\cap \downarrow G_2 = \;\downarrow (G_1 \sqcap G_2), \qquad G_1 \sqcap G_2 = \bigl(\min s_{max},\ \textstyle\bigcap C_{allow},\ \max i_{min}\bigr)
```

The proof is the same as for (1), with the order reversed. Guards from different policies thus have no order and no priority, and a second policy can only make the result stricter. A destination without a guard has the guard $\top$, which accepts each label and is the identity of the meet.

Example: the guards $(192, \lbrace\text{PII}\rbrace, 0)$ and $(255, \lbrace\text{PII}, \text{Card}\rbrace, 128)$ give $(192, \lbrace\text{PII}\rbrace, 128)$.

Each guard in $\mathcal{L}$ accepts $\bot$. To stop all data, Rhodamine adds the closed guard, whose set of accepted labels is empty. The empty set is also closed downward and closed under the join, so both properties apply. The meet of a closed guard and a different guard is closed.

### Folding of rules

A policy selects destinations with address blocks, and blocks can contain each other. Take a guard on `0.0.0.0/0` and a source on `10.1.2.3/32`. For the address `10.1.2.3`, both must apply. But the kernel finds a rule with the longest prefix that matches, and returns only this one. The rule of the source would hide the guard.

The compiler thus folds the rules. The entry for a prefix $P$ contains the effect of each rule whose prefix contains $P$:

```math
\mathrm{source}'(P) = \bigsqcup_{Q \supseteq P} \mathrm{source}(Q), \qquad \mathrm{guard}'(P) = \mathop{\sqcap}_{Q \supseteq P} \mathrm{guard}(Q)
```

The result is complete for a lookup of one prefix. Two prefixes are either disjoint or one contains the other. All prefixes that contain an address $a$ thus form a chain, and the longest one, $P$, is in all others. The rules that contain $a$ are then exactly the rules that contain $P$.

The compiler sorts the prefixes by address and length, and keeps the chain of the present prefix on a stack:

```text
sort the prefixes by address, then by length
stack = []
for each prefix P:
    while the top of the stack does not contain P: pop
    entry(P) = fold(entry(top of the stack), rules of P)
    push P
```

An excluded block (`excludeCIDRs`) is a prefix of its own. Its entry is the entry of its parent without the rule that excludes it. The sort needs $O(n \log n)$ steps, and the loop adds and removes each prefix one time.

The wildcards of DNS names are folded in the same way, because `*.b.example` contains `*.a.b.example`. A property test compares the folded rules with a direct evaluation of the policy.

At run time, a lookup can still find more than one entry: for the exact port and for all ports, and for an address block and a DNS name. The source labels then join, and the guards meet.

## The invariant of a label

Let $\lambda(d)$ be the true label of an item of data $d$. If $d$ comes from more than one source, $\lambda(d)$ is the join of their labels. Let $R_x(t)$ be all data that the subject $x$ received until the time $t$, and $L_x(t)$ its label. Rhodamine keeps this invariant:

```math
\bigsqcup_{d \,\in\, R_x(t)} \lambda(d) \;\sqsubseteq\; L_x(t) \qquad (2)
```

In words: the label of a subject is an upper bound of the labels of all data that it received.

### Assumptions

| | Assumption | Where the system does not fulfil it |
| :--- | :--- | :--- |
| A1 | Data enters and leaves a subject only on paths that Rhodamine sees. | Logs, `kubectl exec`, volumes, and pods without a policy. See [Data that Rhodamine does not see](../limits.md#data-that-rhodamine-does-not-see). |
| A2 | The policy gives each source a label that is not below its data. | A store with more than one type of data. A wildcard name whose address the proxy did not see. |
| A3 | The join is complete before the application gets the data. | UDP to a pod that the node of the sender does not know. See [Traffic between governed pods](../limits.md#traffic-between-governed-pods). |
| A4 | The label for a decision is not older than the data in the message. | See [Reads that are too old](#reads-that-are-too-old), which closes this. |
| A5 | A subject starts with $\bot$ only if it has no data. | A restart of the machine deletes the labels but not the volumes. See [Labels and scopes](../limits.md#labels-and-scopes). |
| A6 | The kernel and the components of Rhodamine are correct. | See the [threat model](../internals/threat-model.md). |

### Proof

The proof is an induction over the events of a subject:

* Start. The label is the join of the labels of all annotated Secrets and volumes of the pod. This is all data that it has (A5), so (2) is true.
* Receive $d$. By A3, the label is now at least $L_x \sqcup \lambda(d)$. This is above the join for the old data, and above $\lambda(d)$. By (1), it is above the join for the new set.
* All other events. No operation lowers a label, and the set $R_x$ does not change.

Now let $x$ send a message $m$ at the time $t$. The application can calculate $m$ only from data that it received, so $\lambda(m)$ is at most the join in (2). With A4:

```math
\lambda(m) \;\sqsubseteq\; \bigsqcup_{d \,\in\, R_x(t)} \lambda(d) \;\sqsubseteq\; L_x(t)
```

If a sink with the guard $G$ accepts the message, then $\lambda(m) \sqsubseteq L_x(t) \sqsubseteq G$. No data whose label is above the guard gets to the sink. ∎

The invariant is an upper bound and not an equality. A pod that read a customer record and then sends the time of day has the label of the customer record. This loss of precision has no effect on safety. It is the reason for [scopes](#scopes) and for [declassification](label-algorithms.md#declassification).

The statement is about data in messages. It does not include information in the time or in the absence of a message. See [Noninterference](information-flow-control.md#noninterference).

## What the laws give an implementation

### No order and no counting

The label after a set of joins depends only on the set. It does not depend on the order (commutative and associative), and it does not depend on repetitions (idempotent). An implementation thus needs no sequence numbers and no coordination:

* Packets can arrive in a different order or two times.
* A retry can join a label again.
* Two CPUs, the kernel and the wire proxy, or two nodes can join at the same time.

A value with these properties is the simplest form of a [conflict-free replicated data type](https://doi.org/10.1007/978-3-642-24550-3_29) (Shapiro, Preguiça, Baquero, and Zawirski, SSS 2011).

### Atomic join

A label has 16 bytes, and a CPU changes 8 bytes in one atomic step. The compartments are one word. The secrecy, the integrity, and the lineage are in the other word. A simple read and write can lose a join:

| CPU 1 | CPU 2 | Label in memory |
| :--- | :--- | :--- |
| Reads secrecy 0, integrity 255 | | secrecy 0, integrity 255 |
| | Reads secrecy 0, integrity 255 | secrecy 0, integrity 255 |
| Writes secrecy 192, integrity 255 | | secrecy 192, integrity 255 |
| | Writes secrecy 0, integrity 0 | secrecy 0, integrity 0. The secrecy is lost. |

The union of the compartments is one atomic OR. The other word needs a loop with a compare-and-swap operation:

```text
join(dst, src):
    atomic_or(dst.compartments, src.compartments)
    repeat 8 times:
        old = dst.tiers
        new = (max secrecy, min integrity, OR of lineage and flags)
        if new = old:
            return done
        if compare_and_swap(dst.tiers, old, new) succeeds:
            return done
    return failed        # the caller drops the packet or returns an error
```

Each successful step replaces a word by its join with the source. The last value is thus the join of all sources, in each sequence of the CPUs. The number of attempts has a limit, because the kernel accepts only a program that ends. If all attempts fail, the data is not delivered, so (2) stays true.

A reader can see one new word and one old word. This is safe, because the data of this join is not delivered until both words are complete. The value that the reader sees is above the label before the join.

### Reads that are too old

A component can read a label, and the label can rise before the component uses the value. Labels only rise, so an old value is never too high. The two possible decisions are then different:

* A decision "deny" from an old value is correct. If the lower label is above the guard, the present label is also above it.
* A decision "accept" from an old value can be wrong. This is the only case to close.

The rule is to read the label after the data:

1. Take the bytes from the application.
2. Read the label.
3. Compare the label with the guard.
4. Send the bytes.

The application made the bytes before step 1, from data that it had at that time. The label contained this data before the application got it (A3). The value of step 2 is thus above $\lambda$ of the bytes, which is A4. A join after step 2 is for data that is not in these bytes.

No lock and no clock is necessary for this argument. The kernel does the check for each packet, when the packet already contains the data. The wire proxy does it for each part of a body. If a message already left with a label in its header, and the label then rises, the new label must also go to the receiver. A tunnel sends the new label before the next data. Without a tunnel, the proxy stops the message.

### Labels between nodes

The label of a pod is in the kernel of its node, and no component has all labels. When data goes to a different governed pod, the label goes with it:

```mermaid
sequenceDiagram
    participant S as Sender, label Ls
    participant A as Node A
    participant B as Node B
    participant R as Receiver, label Lr
    S->>A: Data
    Note over A: Reads Ls after the data<br/>Compares Ls with the guards for this destination
    A->>B: Data and Ls, authenticated
    Note over B: Lr := Lr ⊔ Ls ⊔ source label of the sender
    B->>R: Data
```

The join is complete before the data arrives, so the step "receive" of the proof applies to the receiver. By transitivity, the invariant holds for a chain of any length: if A sends to B, and B sends to C, then $L_A \sqsubseteq L_B \sqsubseteq L_C$ for the labels at the time of each message. A guard at the end of the chain thus applies to the data of the first pod.

A receiver can only join a label that it knows. If the path to a governed pod cannot carry a label, the receiver treats the data as $\bot$. Such a path has the guard $\bot$: Rhodamine permits it only for a sender with the label $\bot$.

## Scopes

A scope selects what a subject is. Formally, it divides the activity of a pod into parts, and each part has its own label. The division is correct only if no data goes from one part to a different part without a join. This is assumption A1 for the border of the part.

| Scope | One subject is | Assumption about the border |
| :--- | :--- | :--- |
| `SandboxScope` | The pod | Containers of different pods share no memory and no file. |
| `TaskScope` | A process, with all its threads | Processes of the pod do not exchange sensitive data through files, shared memory, keys of the kernel, Unix sockets, or loopback connections. |
| `ContextLeaseScope` | An HTTP request | Requests can share memory while both are active, but not after that. The [high-water mark](label-algorithms.md#high-water-mark-for-leases) includes the shared memory. |

Smaller subjects give lower labels, and need stronger assumptions. A larger subject is always safe, because its label is the join of the labels of its parts. Two rules follow:

* If policies select different scopes for a pod, the scope with the weakest assumptions applies.
* If a node cannot support `TaskScope`, the pod uses `SandboxScope`.

Two pods can share memory through a packet: `sendfile` sends a reference to the memory of a file, and the receiver reads this memory later. The kernel thus copies such data before the last check of the guards. The receiver gets the data from the time of this check. See [Memory that a packet shares with its sender](../internals/datapath-flows.md#memory-that-a-packet-shares-with-its-sender).

A container is not a scope. The containers of a pod share the loopback interface, IPC, and `emptyDir` volumes, so the assumption about the border would be false. A thread is also not a scope, because all threads of a process share its memory. A child process has a copy of the memory of its parent, so it starts with the label of its parent.

Some data goes to the pod and not to one of its parts, for example the files of a Secret. In `TaskScope`, the label that applies to a process is the join of its own label and the label of the pod.

## Fail closed

An unknown label must not be a low label. When a component does not know the label of data, it uses the highest value that is possible, or it does not deliver the data:

| Condition | Result |
| :--- | :--- |
| A source or an annotation has a compartment name that is not in the dictionary | The label gets all 64 compartments |
| A guard has a compartment name that is not in the dictionary | The guard does not permit it |
| A join is not complete after all attempts | The packet is dropped, or the system call returns an error |
| A map in the kernel has no space for a label | The operation fails |
| The label of data in `TaskScope` is lost | The connection is denied. If there is no space to record this, the pod gets $\top$. |
| A path to a governed pod cannot carry a label | The path has the guard $\bot$ |
| A pod has no entry yet | All its packets are dropped |

The label $\top$ satisfies only the guard $\top$. A subject with this label can still send data to a destination without a guard. A missing guard is thus a decision of the policy author. See [Data that Rhodamine does not see](../limits.md#data-that-rhodamine-does-not-see).

## Related documents

* [Label algorithms](label-algorithms.md)
* [Information flow control](information-flow-control.md)
* [Labels](labels.md)
* [Threat model](../internals/threat-model.md)
* [Design decisions](../internals/design-decisions.md)
* [Kernel datapath](../internals/datapath.md)
* [Wire formats](../internals/wire-formats.md)
* [Limits](../limits.md)
