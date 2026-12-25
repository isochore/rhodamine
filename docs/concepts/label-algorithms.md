# Label algorithms

This document describes four algorithms that depend on [the label lattice](lattice.md): the high-water mark for leases, declassification, the lineage, and the translation of a label after a change of the dictionary. For each of them, it states the assumptions and the reason why it is safe.

The symbols are the same as in [the label lattice](lattice.md): $\sqsubseteq$ is the order, $\sqcup$ is the join, and $\bot$ is the label of a subject that received no data. A label is written as (secrecy, compartments, integrity). $\lambda(d)$ is the true label of the data $d$.

## High-water mark for leases

A server processes many requests in one process. A lease gives each request its own label. But the requests share memory: a fault in the application can put data of one request into the response of a different one. Rhodamine does not see this, so it must assume that it occurs when it is possible.

### Definitions

Two leases overlap if there is a time when both are active. For a pod with the lease $k$:

* $L_k$ is the join of the labels of all data that arrived with this lease.
* $H_k$ is the high-water mark: the join of the labels of all leases that overlap with $k$, each with its last value during the overlap.
* $D$ is the direct label: the join of all input of the pod that belongs to no lease, for example the files of a Secret or data from PostgreSQL.

A message in the lease $k$ carries $L_k \sqcup H_k \sqcup D$. A message without a lease carries the label of the pod. This label is the join of $D$ and of all $L_k$ since the start of the pod.

### Algorithm

```text
start(k):
    L[k] = bottom
    H[k] = join of L[j] for each active lease j
    make k active

raise(k, label):                      # data with this label arrives in lease k
    L[k] = L[k] join label
    for each other active lease j:
        H[j] = H[j] join label

label(k):
    return L[k] join H[k] join D

end(k):
    remove k                          # H of the other leases does not change
```

One lock for each pod protects the four operations. The application can use a lease until its response ends. The lease stays active in this table until its last outbound request is also complete. The label of an inbound request arrives with `raise` directly after `start`.

### Why no flow escapes

The mark needs one assumption about the application:

> S1: A request $k$ can get data that the request $j$ received only while the lease $j$ is active.

Claim: if the request $k$ got data $d$ that $j$ received, then $\lambda(d) \sqsubseteq H_k$ from this time until the end of $k$.

Proof: let $k$ get $d$ at the time $t$. By S1, $j$ is active at $t$, and so is $k$. The request $j$ received $d$ before $t$, so $\lambda(d) \sqsubseteq L_j(t)$. The mark $H_k$ contains $L_j(t)$: the lease that started later saw the other one in `start`, and each later change of $L_j$ until $t$ was a `raise` that changed $H_k$. The mark never decreases, so the claim is true for all later times. ∎

The last step is the reason why the mark stays after $j$ ends. The request $k$ can keep its copy of $d$ and send it later. A mark that contains only the leases that are active now would forget this.

### Example

The leases A and B overlap, and so do B and C. The lease A ends before C starts.

| Time | Event | $L_A$ | $H_A$ | $L_B$ | $H_B$ | $L_C$ | $H_C$ |
| ---: | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 0 | A starts | $\bot$ | $\bot$ | | | | |
| 1 | B starts | $\bot$ | $\bot$ | $\bot$ | $\bot$ | | |
| 2 | A reads a customer record, $a$ | $a$ | $\bot$ | $\bot$ | $a$ | | |
| 3 | A ends | | | $\bot$ | $a$ | | |
| 4 | C starts | | | $\bot$ | $a$ | $\bot$ | $\bot$ |
| 5 | B reads a web page, $b$ | | | $b$ | $a$ | $\bot$ | $b$ |
| 6 | B sends its response | | | $b$ | $a$ | $\bot$ | $b$ |
| 7 | B ends, C sends a request | | | | | $\bot$ | $b$ |

The response of B has the label $a \sqcup b$, because A was active at the same time. The request of C has the label $b$. It does not have $a$, although $a$ is in the mark of B.

This is where S1 is used. B can keep a copy of the record of A, and C can read this copy from memory at the time 5. C then gets data of A after the end of A, and the claim does not include this. A global cache in the application has the same effect. For code that can do this on purpose, use `SandboxScope`. See [Attacks on the process](../guides/context-leases.md#attacks-on-the-process).

Alternative: `start` could also join $H_j$ of the active leases. The two-step copy would then be included. But on a server that always has at least one active request, no mark would ever go down again. All requests would soon have the same label, and leases would have no function.

### Cost

* `start` and `raise` need one step for each active lease of the pod. The other operations need a constant time.
* Each active lease needs memory for two labels.
* A request loses precision if it overlaps with a sensitive one.

A simple model shows the size of the last effect. Let requests arrive at random times with the rate $r$, let each take the time $T$, and let a part $p$ of them be sensitive. A request overlaps with each sensitive request that starts less than $T$ before or after it. The probability that there is none is $e^{-2prT}$.

| Requests each second | Duration | Sensitive part | Requests without a sensitive overlap |
| ---: | ---: | ---: | ---: |
| 100 | 20 ms | 1 % | 96 % |
| 100 | 20 ms | 10 % | 67 % |
| 1000 | 20 ms | 1 % | 67 % |
| 100 | 1 s | 1 % | 14 % |

Leases are thus useful for short requests, or if few requests are sensitive. If the runtime isolates the memory of each request, set `strictHeapIsolation: false`. A message then carries $L_k \sqcup D$ without the mark.

## Declassification

A declassifier is a program that removes the sensitive part of data, or that validates it. Its output can have a lower label than its input. This is the only operation of Rhodamine that goes down in the lattice.

### Transform and clamp

A transform $T = (f, R, c)$ has a floor for the secrecy, a set of removable compartments, and a ceiling for the integrity. Applied to a label, it gives:

```math
\tau_T(s, C, i) = \bigl(\min(s, f),\ C \setminus R,\ \max(i, c)\bigr)
```

Three parties limit the transform: the administrator with the grant for a namespace, the team with the binding, and the declassifier with its response header. The effective transform is the weakest one in each part:

```math
T = \bigl(\max(f_{grant}, f_{binding}, f_{request}),\ R_{grant} \cap R_{binding} \cap R_{request},\ \min(c_{grant}, c_{binding}, c_{request})\bigr)
```

If the declassifier asks for no value, the request is $(0, \text{all}, 255)$ and has no effect.

The output has these properties:

* $\tau_T(L) \sqsubseteq L$. A transform never makes a label stricter, so a floor above the secrecy of the input has no effect.
* $\tau_{grant}(L) \sqsubseteq \tau_T(L)$. No binding and no response header can make the output lower than the grant permits.
* $\tau_T(\tau_T(L)) = \tau_T(L)$. A second pass through the same declassifier gives nothing more.

Proof of the second property: $f \ge f_{grant}$ gives $\min(s, f) \ge \min(s, f_{grant})$. $R \subseteq R_{grant}$ gives $C \setminus R \supseteq C \setminus R_{grant}$. $c \le c_{grant}$ gives $\max(i, c) \le \max(i, c_{grant})$. ∎

Two different declassifiers in sequence can lower more than each of them alone. An administrator must thus examine all grants together.

Example: the input is $(192, \lbrace\text{PII}\rbrace, 0)$. The grant and the binding are $(64, \varnothing, 128)$, and the declassifier asks for `secrecy=128`. The output is $(128, \lbrace\text{PII}\rbrace, 128)$.

The clamp limits the label and not the content. Rhodamine cannot check that the program removed the correct data.

### Who calculates the label

The node of the declassifier calculates the label of the output and signs it. The node that receives the output has its own copy of the binding. It calculates the lowest permitted label again, and joins it with the signed label. A false label from the node of the declassifier can thus not be below the clamp of the receiver.

### Attestation

The clamp applies to a program that the administrator examined. Before the proxy lowers a label, the agent checks that the pod runs this program:

* The ServiceAccount agrees with the binding, and also the SPIFFE ID if the binding has one.
* Each image that ran in the pod has a digest in the binding.
* The pod specification changes neither the program of the image nor its settings.

If one condition is false, the transform is the identity, and the output keeps the label of the input. The same applies if the node cannot queue the receipt. [Declassification](../guides/declassification.md) has all conditions, the receipts, and the configuration.

## Lineage

A label tells how strict the data is, but not where it comes from. The lineage helps an operator to find the cause. It has 32 bits and no function in enforcement.

A list of sources does not fit into a label of a fixed size, and a hash of the list depends on the order. The lineage is thus a [Bloom filter](https://doi.org/10.1145/362686.362692) (Bloom, 1970). Each source sets two different bits, which the SHA-256 digest $h$ of its name selects:

```math
b_1 = h_0 \bmod 32, \qquad b_2 = (b_1 + 1 + (h_1 \bmod 31)) \bmod 32
```

Here, $h_0$ and $h_1$ are the first two bytes of the digest. The join of two lineages is the bitwise OR. This is also a join in a lattice, so it is commutative, associative, and idempotent, and it uses the same atomic operation as the label.

To test a source, compare its two bits with the lineage. If one bit is absent, the source did not cause the label. If both bits are set, the source is possible, but other sources could have set the bits.

The probability of such a false positive with $n$ other sources follows from the number of pairs. One source leaves a given bit clear with the probability $15/16$, and two given bits clear with $\binom{30}{2} / \binom{32}{2} = 435/496$. By inclusion and exclusion, both bits are set with this probability:

```math
P(n) = 1 - 2 \left(\frac{15}{16}\right)^n + \left(\frac{435}{496}\right)^n
```

| Sources in the label | Calculated | Simulation with the real function |
| ---: | ---: | ---: |
| 1 | 0.2 % | 0.2 % |
| 2 | 1.1 % | 1.1 % |
| 4 | 4.7 % | 4.7 % |
| 8 | 15.7 % | 15.7 % |
| 16 | 41.0 % | 41.0 % |

The simulation used 2,000,000 tests for each row, with random names. The lineage is thus useful for a label with few sources. For more, use the [events](../reference/events.md).

## Change of the dictionary

A label contains bits and not names. The dictionary gives a name to each bit, and each version of the dictionary has an epoch. If a new version moves a compartment to a different bit, each label with an old bit has a wrong meaning.

Let $M$ be the moved compartments, with $\mathrm{old}(n)$ and $\mathrm{new}(n)$ for the bit of a name. Rhodamine uses two different translations.

A label in use belongs to a pod, a process, a lease, or a connection. It gets the new bits, and keeps the old ones:

```math
B' = B \cup \{\, \mathrm{new}(n) \mid n \in M,\ \mathrm{old}(n) \in B \,\}
```

This is safe, because each name that was in the label is also in the new label. The label can become stricter than necessary: the old bit can now belong to a different name, or to none.

A removed compartment has no new bit, so its last bit is the only sign of it in a label. This bit thus never gets a different name. If it did, a guard that permits the new name would accept the data of the removed compartment. The controller [refuses](../internals/control-plane.md#epochs-of-the-dictionary) such a dictionary. If a policy still names the removed compartment, its guards do not permit the bit.

A node can miss a version of the dictionary. The dictionary for the nodes thus also has each removed name with its last bit, so the translation finds each name of an older version.

Example: the dictionary exchanges the bits of `CustomerPII` (0) and `PaymentCard` (1). A pod with `CustomerPII` has the bits $\lbrace 0 \rbrace$, and then $\lbrace 0, 1 \rbrace$. It now has both compartments. A new pod does not have this effect.

It is not safe to remove the old bit of a label in use:

* The components do not change at the same moment. The label can already contain a bit with its new meaning, from data that arrived after the change. If a component removes this bit, the label loses a compartment.
* A second translation of the same label would exchange the bits again. A translation that only adds bits can occur more than one time, because it never removes a name.

An envelope is different. It has the epoch of its label, its bits have one meaning, and nobody joins into it. The receiver thus replaces the old bits by the new ones, and the result is exact. It accepts only the present and the previous epoch. Only the low 8 bits of the epoch are in a label. If both epochs have the same 8 bits, the receiver uses the bits of both.

For a guard, the safe direction is reversed. A guard of an old policy set permits after the change only the new bits of the compartments that it permitted. It permits no old bit.

## Related documents

* [The label lattice](lattice.md)
* [Labels](labels.md)
* [Context leases](../guides/context-leases.md)
* [Declassification](../guides/declassification.md)
* [Design decisions](../internals/design-decisions.md)
* [Wire formats](../internals/wire-formats.md)
* [Limits](../limits.md)
