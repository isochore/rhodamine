# Kernel datapath

This document is for contributors who change the eBPF programs, and for security reviewers. It describes the state in the kernel, the rules, and the decision for a packet. [Kernel datapath: programs and flows](datapath-flows.md) continues with the hooks, the redirection to the wire proxy, `TaskScope`, Geneve, and the life of the programs.

[Architecture](../concepts/architecture.md) has the overview and the sequence diagrams. [The label lattice](../concepts/lattice.md) has the definitions of the join and of the guard, and the proofs.

The programs are in `bpf/`. The Go package `pkg/datapath` loads them and writes the maps. The wire proxy has its own access to the maps in `crates/wire/src/maps.rs`. The file `bpf/abi.h` has the memory layouts that these three share.

## Invariants

A change of the datapath must keep these invariants:

1. A label in the kernel only rises. No program and no component writes a lower label over a higher one.
2. The label of data is complete in the label of its receiver before the receiver can read the data.
3. A program reads the label of a sender after the data is in the packet or in the system call. After the last check, the sender cannot change the data. See [Memory that a packet shares with its sender](datapath-flows.md#memory-that-a-packet-shares-with-its-sender) and [Calls that send data](datapath-flows.md#calls-that-send-data).
4. If a program does not know a label or a rule, it denies the operation.
5. A packet gets the rules of exactly one policy set.

## Subject of a packet

A pod has one cgroup below the cgroup `kubepods`. The programs find the subject from the cgroup of the socket or of the process, and never from an address.

```text
/sys/fs/cgroup
  kubepods.slice                              kubepods level
    kubepods-pod<uid>.slice                   pod, QoS class Guaranteed: one level below
    kubepods-burstable.slice
      kubepods-burstable-pod<uid>.slice       pod, other QoS classes: two levels below
        cri-containerd-<id>.scope             container
          a cgroup that the application made
```

A program asks the kernel for the ancestor of the cgroup at the two levels, and looks for each ID in the map `pods`. A process that makes a child cgroup thus stays in its pod. A cgroup that is not below `kubepods` is not a pod, and its packets pass.

Alternative: find the pod from the source address. Reason against it: a process with `CAP_NET_RAW` can write each source address into a packet, but it cannot change the cgroup of its socket.

The packets of a [sandbox](datapath-flows.md#border-of-a-sandbox) have no socket. For them, the subject is the pod of the network namespace.

## Maps

All maps are pinned in `/sys/fs/bpf/rhodamine`. Addresses in keys have 16 bytes, and IPv4 has the mapped form `::ffff:a.b.c.d`.

| Map | Type, entries | Key | Value |
| :--- | :--- | :--- | :--- |
| `pods` | Hash, 4,096 | Cgroup ID of the pod | Slot, policy set, flags |
| `labels` | Array, memory-mapped, 4,096 | Slot | Label of the pod, direct label |
| `limits` | Array, memory-mapped, 4,096 | Slot | [Limits](#limits-of-a-pod) for the data that the pod gets |
| `rules` | LPM trie, 262,144 | Policy set, port, protocol, prefix | Source label, four guards, flags |
| `fqdn_rules` | LPM trie, 131,072 | The same with a full address | Rule, end of the validity |
| `peers` | Hash, 262,144 | Address of a governed pod or of its Service | Label that arrived, slot if the pod is on this node, flags, time of the last option |
| `socks` | Socket storage | Socket | Original destination, DNS rules of the connection |
| `flows` | Hash, 262,144 | Network namespace, source address and port, destination port, protocol | Original destination, pod, socket cookie, rule numbers |
| `proxied` | Socket storage | Socket of the wire proxy | Mark of a listener, or a copy of the entry in `flows` |
| `listeners` | Socket hash, 4,096 | Address of a pod | Inbound listener of the wire proxy |
| `heartbeat` | Array, memory-mapped, 1 | | Last time that the wire proxy was active |
| `volumes` | Hash, 16,384 | Cgroup ID, device number | Label |
| `volume_limits` | Hash, 16,384 | Cgroup ID, device number of a volume with a guard. The number 0 is for all volumes whose files the programs do not see. | Bounds of the guards |
| `writers` | Hash, 65,536 | Cgroup ID of a pod that can write to a volume with a guard | Slot, number of entries in `files`, if the limits always apply, if a guard can refuse data. ID of the map `limits` that has all bounds. |
| `files` | Hash, 131,072 | Address of an open file of a volume with a guard in the kernel | Cgroup ID of the pod |
| `tasks` | Hash, 131,072 | Process ID and start time of the process. A process that starts has no ID yet, and the key is the address of its thread in the kernel. | Label of the process, and the number of reasons why a new label also joins the pod |
| `task_socks` | Hash, 262,144 | Socket cookie | Labels of the sent and of the received data, reader, process with open calls, flags |
| `flow_labels` | Hash, 262,144 | Socket cookie, direction | Label of the data between a process and the wire proxy |
| `moves` | Array, 1 | | Number of times that compartments moved to different bits |
| `clients` | LRU hash, 16,384 | Socket cookie | Type of the client: process of the node, or other |
| `unix_socks` | Hash, 65,536 | Socket cookie | The pod that uses a Unix socket, and the pod at the other end |
| `keys` | Hash, 65,536 | Address of a key in the kernel | The pod that made the key, and the [state of the key](datapath-flows.md#keys-of-the-kernel) |
| `sends` | Task storage | Thread | The open call of the thread that sends data in `TaskScope` |
| `datagrams` | Task storage | Thread | Address of the message that the thread sends to a Unix socket now |
| `geneve_keys` | Hash, 2 | Key epoch modulo 2 | Key, end of the validity |
| `borders` | Hash, 8,192 | Cookie of the network namespace, and an address or an interface of a sandbox | Cgroup ID of the pod, interface, MAC address, type of the device |
| `guest_listeners` | Socket hash, 8,192 | Address of a sandbox, port of the wire proxy, protocol | Socket of the wire proxy for the flows of the sandbox |
| `held` | Hash, 4,096 | Process ID, start time, and thread ID of a stopped runtime | Reason of the stop, network namespace, interface or socket, mark of the agent |
| `open_borders` | Hash, 4,096 | Cookie of the network namespace | Mark: the border ended, or the sandbox never had one |
| `holds` | Ring buffer, 64 KiB | | Tells the agent to read `held` |
| `events` | Ring buffer, 1 MiB | | Events for the agent |
| `lost_events` | Array, 1 | | Number of events without space |
| `throttle` | LRU hash, 4,096 | Pod, destination, rule, kind | Time of the last equal event |

This table shows who changes a map, and what occurs if it has no space:

| Map | Writer | If the map is full |
| :--- | :--- | :--- |
| `pods`, `labels` | Agent. The programs and the wire proxy join into `labels`. | The agent does not register the pod, and the pod has no network. |
| `rules` | Agent | The new policy set does not become active. A pod that runs keeps its old set. |
| `fqdn_rules` | Wire proxy. The agent copies and deletes entries. | The wire proxy does not answer the DNS query. |
| `peers` | Agent. The programs join labels into existing entries. | The agent reports an error and tries again. |
| `flows`, `flow_labels` | Programs, wire proxy | The new connection fails. |
| `listeners` | Wire proxy | The wire proxy does not confirm the pod, and the agent does not register it. |
| `volumes` | Agent | The agent does not register the pod. |
| `volume_limits` | Agent | The agent does not register the pod. If the pod runs already, the bounds apply to all its data. |
| `writers` | Agent | The agent does not register the pod. The map has more entries than there are slots. |
| `files` | Programs | The open for write fails. If the guard only audits, the open succeeds, and the limits stay until the end of the pod. |
| `tasks` | Programs | The label joins the pod in place of the process. A process without an entry cannot send data or start a process. |
| `task_socks` | Programs | The system call fails. For an accepted connection from the proxy, the pod gets the label. |
| `unix_socks` | Programs | `connect` to a Unix socket of a different pod fails if one of the two pods is governed. |
| `keys` | Programs | A governed pod cannot make a key. A pod without a policy can, but no governed pod can use this key. |
| `geneve_keys`, `moves`, `heartbeat`, `limits` | Agent, the wire proxy for `heartbeat`, and the programs for `limits` | These maps have a fixed number of entries. |
| `borders`, `open_borders` | Agent | The runtime of the new sandbox waits, and the agent tries again each second. |
| `guest_listeners` | Wire proxy | The wire proxy does not confirm the pod, and the agent does not register it. |
| `held` | Programs. The agent deletes the entries. | The runtime gets `EPERM`, and the pod does not start. |
| `clients`, `throttle` | Programs | The kernel removes the oldest entry. |
| `events` | Programs | The event is lost, and `lost_events` counts it. |

If an operation fails for this reason, the program also sends the event `MAP_FULL`. If `tasks` is full and a process receives data, no operation fails, and the program sends no event.

A map that contains a label is never an LRU map. An LRU map removes an old entry to get space for a new one. For a label, this is a silent change to $\bot$. The two LRU maps have no labels. After a removal from `throttle`, an event occurs two times. After a removal from `clients`, the guards apply to a connection that did not need them.

## Memory of a label

Each registered pod has a slot, which is an index in the array `labels`. The value has two labels of 16 bytes:

```text
labels[slot]
+-------------------------------+-------------------------------+
| all                           | direct                        |
| the join of all input         | only the input without lease  |
+---------------+---------------+---------------+---------------+
| tiers (8)     | compartm. (8) | tiers (8)     | compartm. (8) |
+---------------+---------------+---------------+---------------+
```

The scope decides which part a component uses. [Labels](../concepts/labels.md#direct-label) describes the direct label.

The value is in an array and not in the entry of `pods` for one reason: the kernel can map an array into the memory of a process. The wire proxy thus reads a label without a system call, and joins with the same atomic operations as the programs. It reads the label for each part of each message. A system call at this place would need more CPU time than the check itself.

| Alternative | Reason against it |
| :--- | :--- |
| Label in the hash map `pods` | A process can change a hash map only with a system call that replaces the full value. This is not a join, and it can lose the join of a different CPU. |
| LRU hash map | It removes labels. |
| Storage of a cgroup | A process cannot map it into memory. It also has a separate value for each child cgroup. |
| Label in `skb->mark` | `kube-proxy`, CNIs, and service meshes use the mark. Its 32 bits are not sufficient, and it does not leave the node. |

Slot 0 belongs to no pod. Its first word tells a process that the agent replaced the map. See [Change of a memory layout](datapath-flows.md#change-of-a-memory-layout).

The agent uses a slot again only after the pod ended and the wire proxy released it. Before the next pod gets the slot, the agent writes $\bot$ into it. This is the only operation that lowers a slot, and no subject has the slot at that time.

### Limits of a pod

The array `limits` has the same slots as `labels`. The value has two limits of 16 bytes, one for the guards with `Enforce` and one for the guards with `Audit`. A limit has the bounds for the data that the pod gets while it can write to a [volume with a guard](datapath-flows.md#guards-of-volumes). The programs and the wire proxy examine it after each join.

The limits are not in the value of `labels`, because the version 0.4.0-beta.1 has this map with two labels. With a longer value, this version [could not start after a rollback](../operations/upgrade.md#roll-back).

A limit with only zeros accepts each label, so an empty map has no limits. For this reason, the field for the secrecy has the difference from 255. The field for the compartments has the ones that are not permitted.

## Atomic join

Two CPUs and the wire proxy can join into one label at the same time. A CPU changes 8 bytes in one atomic step, but a label has 16. The join is thus two steps, one for each word:

```text
join(dst, src):
    if src.compartments has bits that dst.compartments does not have:
        atomic_or(dst.compartments, src.compartments)
    repeat 8 times:
        old = dst.tiers
        new.secrecy   = max(old.secrecy, src.secrecy)
        new.integrity = min(old.integrity, src.integrity)
        new.lineage   = old.lineage | src.lineage
        new.flags     = (old.flags | src.flags) & HWM_CLAMPED
        if new == old:
            return changed if the first step added a bit, else no change
        if compare_and_swap(dst.tiers, old, new) succeeds:
            return changed
    return failed
```

Each word can change alone. The label is a product of lattices, and each of its parts has its own order. Let $a$ be one word and $b$ the other. Each step replaces one of them by a value that is above it, and does not change the other. The pair $(a, b)$ is thus never below the label before the join. When both steps are complete, it is above `src`.

A reader can see the new compartments together with the old tiers. This is a label between the old one and the new one. It is safe, because the data of this join is not delivered at that time (invariant 2). A decision for older data needs only the old label.

For a slot, a join writes `direct` first and then `all`. A reader that finds a label in `all` thus never misses it in `direct`.

The number of attempts has a limit, because the verifier of the kernel accepts only a program that ends. An attempt fails only if a different CPU changed the word in between. After the eighth attempt, the program denies the operation:

| Place | Result of a failed join |
| :--- | :--- |
| A packet arrives | The packet is dropped. TCP sends it again. |
| `recvmsg`, `sendmsg`, `open` | The system call returns `EPERM`. |

The agent and the wire proxy have no limit for the attempts, because a process can wait.

Example: a slot has the secrecy 0 and the compartments $\varnothing$. CPU 1 joins (192, {PII}) and CPU 2 joins (64, {Card}). Let CPU 2 change the tier word between the read and the write of CPU 1. The first attempt of CPU 1 fails, and it reads 64. The second attempt writes $\max(64, 192) = 192$. The result is (192, {PII, Card}) for each sequence of the steps.

## Replacement of an entry

A program must not lose a rule or a pod while the agent replaces its entry. A hash map of the kernel does not give this guarantee. An update of an existing key has two steps:

1. The kernel adds the new element at the start of the list of the bucket.
2. It removes the old element from the list.

A lookup that already passed the start of the list before step 1, and gets to the old element after step 2, finds nothing. Three problems follow:

| Problem | Effect without a measure |
| :--- | :--- |
| A lookup finds nothing, although the key always exists. | A packet passes without its rule, or a pod looks unregistered. |
| A second lookup is sufficient on amd64, but not on arm64. The kernel has no memory barrier between the two steps. A different CPU can see the removal before the addition. | The same, but less frequently. |
| The kernel gives the memory of the old element to the next new entry immediately. A program that still reads it can see the value of a different key. | A program uses the rule or the label of a different address. |

An entry that a program must always find is thus not in a hash map that somebody replaces:

| Method | Maps | Reason |
| :--- | :--- | :--- |
| LPM trie | `rules`, `fqdn_rules` | An update changes one pointer from the old node to the new one. A program finds one of them. The kernel keeps the old node until all programs that can see it end. |
| Change in place | `pods`, the flags in `peers`, all labels, `limits`, `volume_limits` | A small eBPF program, which the agent starts, writes each word of the entry one time. The programs change `limits` with the spin lock in the entry of `writers`. The agent changes an entry of `volume_limits` with the spin lock in it. |
| No replacement | `volumes`, `writers`, `files`, `tasks`, `task_socks`, `unix_socks`, `keys` | An entry keeps its key. If a volume gets a different label, this label joins the pod directly. |
| Safe absence | `clients`, `flow_labels`, `flows` | If two lookups find nothing, the program denies the traffic or applies the guards. |
| Safe absence | `geneve_keys` | The receiver drops the packet. The sender uses the other key or drops the packet. |
| Safe absence | `listeners` | The connection goes to the application, as before the start of the wire proxy. See [Inbound connections](datapath-flows.md#inbound-connections). |

`fqdn_rules` is a trie for this reason only. Each of its keys has the full length of 128 bits for the address, so no entry covers a different one. A hash map needs the same time for each number of rules. In the trie, the number of steps increases with the logarithm of this number. [Rules from DNS answers](../performance.md#rules-from-dns-answers) has the times.

One replacement remains. If an address goes from a pod of this node to a different node, the agent replaces its entry in `peers`. The same applies in the other direction. The old owner of the address does not exist at that time.

The entry of `pods` has two words. The first word has the slot and the policy set. The second word has the flags and the network namespace of the node. A new policy set thus becomes active with one write.

A program can read the first word before a change and the second word after it. This is a problem for one flag only: `PENDING`, which denies all traffic of a pod until its label is complete. A program must not see the end of `PENDING` together with the old policy set. The agent thus writes the policy set, waits until all running programs end, and then removes the flag.

A program that reads `clients`, `flow_labels`, or `flows` uses this algorithm, which also closes the third problem:

```text
read(map, key):
    repeat 3 times:
        entry = lookup(map, key)
        if entry is absent:
            barrier
            entry = lookup(map, key)
            if entry is absent: return absent
        copy = words of entry
        barrier
        again = lookup(map, key)
        if again == entry and words of entry == copy:
            return copy
    return failed
```

The copy is correct if the element belonged to the key during the full read. For a wrong result, the CPU must stop at three places of one attempt. In the same time, the memory must change to a different key and back.

The agent writes `geneve_keys` and adds to `peers`. It waits for a grace period of RCU (read-copy-update) between two such updates. Thus no program still reads the memory that the next update uses.

## Policy sets

A policy set is the combination of all policies that select a pod. The controller makes it, and [Control plane](control-plane.md#policy-compiler) describes the compiler. In the kernel, a policy set is a number, and each key in `rules` and `fqdn_rules` starts with it.

A policy set never changes. The name of a set is a hash of its content. A changed policy thus gives a new name, and the agent gives it a new number. The agent does these steps:

```text
apply(pod, new_set):
    id = a number that is not in use
    write all rules of new_set with the policy id       # no program uses them
    send new_set to the wire proxy, wait for the answer  # 3 seconds at most if the pod runs
    copy the DNS rules of the old set to the policy id
    pods[pod].policy = id                                # one write
    mark the old set for deletion, if no pod uses it
```

A program reads the number one time for a decision, so all its lookups use the same set. The programs never see a set that is not complete, because the number becomes visible last.

The agent deletes the rules of an old set 30 seconds after its last use. A program or a request of the wire proxy that started with the old number can thus complete. The agent uses a number again only after the rules of the set are deleted.

Alternative: change the rules in place, one after the other. Reason against it: a packet between two writes gets a mixture. If a policy moves an address from a strict guard to a different strict guard, the packet can get no guard.

### Rules from DNS answers

The wire proxy answers the DNS queries of the pods, and writes a rule into `fqdn_rules` for each address in an answer. [DNS](wire-proxy.md#dns) describes this. The kernel uses these rules in addition to `rules`: the source labels join, and the guards meet. A DNS answer can thus only make a policy stricter.

An open connection keeps its DNS rules in the storage of its socket. If the entry in the map ends because the answer is old, the connection still has its guard.

A policy set that follows an old set needs the addresses of the names at once. The agent copies the entries of `fqdn_rules` two times: before the wire proxy gets the new set, and directly before the pod gets it. If compartments moved to different bits, it translates the labels and the guards in the copies.

## Folded prefixes

A policy selects destinations with address blocks, and one block can contain a different one. For the address `10.1.2.3`, a guard on `0.0.0.0/0` and a source on `10.1.2.3/32` must both apply. The kernel has a map for address blocks, the LPM trie, but a lookup returns only the entry with the longest prefix. With one entry for each rule, the source would hide the guard, and data could go to `10.1.2.3` without a check.

The compiler thus folds the rules: the entry for a prefix has the effect of all rules whose blocks contain this prefix. [Folding of rules](../concepts/lattice.md#folding-of-rules) has the formula and the reason why one lookup is then complete.

The compiler does these steps for each port space, which is one port of TCP or UDP, or all ports:

```text
fold(prefixes):
    sort the prefixes by address, then by length
    stack = [::/0 without rules]
    for each prefix P:
        while the top of the stack does not contain P:
            remove the top of the stack
        parent       = top of the stack
        blocks(P)    = blocks(parent)    + the rules that name P
        excluded(P)  = excluded(parent)  + the rules that exclude P
        addresses(P) = addresses(parent) + the rules with P from a Service or a URL
        effect(P)    = (blocks(P) - excluded(P)) + addresses(P)
        if effect(P) is not equal to effect(parent):
            emit the entry (P, join of the sources, meet of the guards)
        put P on the stack
```

The sets of rules are bit sets, with one bit for each source and each guard. Three details have a reason:

* `excludeCIDRs` is a separate set, because it applies only to the blocks of the same rule. An exclusion does not remove the address of a Service.
* An entry without rules is also emitted if its parent has rules. It stops the wider prefix.
* IPv4 addresses are inside of `::/0` in the mapped form. The prefix `0.0.0.0/0` does not take the rules of `::/0`, because a rule for IPv6 must not match IPv4.

The default external label is a source for all addresses that are not internal. The compiler removes it from an entry if a different source for all ports is in the entry.

### Example

A policy has one source and two guards:

| Rule | Blocks | Excluded | Effect |
| :--- | :--- | :--- | :--- |
| source `db` | `10.1.2.3/32` | | Label (192, {PII}, 255) |
| guard `all` | `0.0.0.0/0` | `10.1.9.0/24` | Secrecy 192 at most, PII permitted |
| guard `office` | `10.1.0.0/16` | | Secrecy 64 at most, PII permitted |

The cluster has the internal block `10.0.0.0/8`. The compiler gives these entries:

| Prefix in the map | Block | Rules in effect | Source label | Maximum secrecy |
| :--- | :--- | :--- | :--- | ---: |
| `::ffff:0.0.0.0/96` | `0.0.0.0/0` | external, `all` | (0, ∅, 0) | 192 |
| `::ffff:10.0.0.0/104` | `10.0.0.0/8` | `all` | none | 192 |
| `::ffff:10.1.0.0/112` | `10.1.0.0/16` | `all`, `office` | none | 64 |
| `::ffff:10.1.2.3/128` | `10.1.2.3/32` | `all`, `office`, `db` | (192, {PII}, 255) | 64 |
| `::ffff:10.1.9.0/120` | `10.1.9.0/24` | `office` | none | 64 |

A lookup for `10.1.2.3` finds the fourth entry, which has the source and both guards. Without folding, it would find only the source `db`, and a pod with customer data could send it there.

### Cost

Each prefix that a policy names gives one entry at most in each port space. The number of entries thus increases with the sum of the blocks, and not with the product of the policies. A rule for three ports gives six entries for each block, because it applies to TCP and to UDP. The compiler has a [limit](../limits.md#policies-and-services-of-one-namespace) for the entries of one namespace.

Different entries with the same set of rules refer to the same rule number, so the wire proxy keeps each rule one time.

### Lookup

The compiler does not fold the exact ports into the entries for all ports. A program does two lookups in each of the two maps:

| | `rules` | `fqdn_rules` |
| :--- | :--- | :--- |
| Exact port and protocol | first | second |
| All ports | third | fourth |

The source label of an address is the join of all results. A subject must satisfy the guard of each result. If a lookup finds nothing, it adds no source and no guard.

Alternative: each CPU keeps the source and the guard that it calculated for an address, until a counter shows a change of the rules. Reason against it: if a writer changes a rule and does not increase the counter, the programs continue to use the old guard. Without rules from DNS answers, the time of a request decreases by 3 % at most.

## Decision

### Guards of a rule

A rule has four guards, because a policy can enforce or only report, and because a program cannot read the content of a request:

| Guard | Contains the guards of | Used if |
| :--- | :--- | :--- |
| enforce | Policies with `Enforce`, without a condition on the request | The wire proxy checks the other guards. |
| audit | The same for policies with `Audit` | |
| opaque enforce | Policies with `Enforce`, all guards | Nobody reads the request. |
| opaque audit | The same for policies with `Audit` | |

A condition on the request is `httpMethods`, `mcpTools`, `jsonFields`, or the action `RedirectToDeclassifier`. For opaque data, each condition could match, so each guard applies. In `ContextLeaseScope`, all guards are only in the opaque pair, because only the wire proxy knows the label of a lease.

A guard can be closed, and it then [accepts no label](../concepts/lattice.md#more-than-one-guard). If the guards of the opaque pair are closed, the data can go to the destination only through the wire proxy. This also applies to a pod with the lowest label. For such a pod, the egress program usually looks for no rule. The agent thus gives the flag `POD_CLOSED` to each pod with a closed guard in its policy set.

The path of the data selects the pair:

| Path | Guards |
| :--- | :--- |
| Through the wire proxy | enforce, audit |
| Direct, and the wire proxy could have received it (TCP and DNS to an address that is not a governed pod). The rule is `FailOpenWithAlert`, and the wire proxy did not write its heartbeat for 3 seconds. | enforce, audit |
| All other direct data | opaque enforce, opaque audit |

The second line is the only place where a failure makes a decision less strict. [Failure mode](../concepts/policies.md#failure-mode) describes this value.

### Data that leaves a pod

The egress program does these checks for each packet. The first line that matches ends the decision:

| Step | Condition | Result |
| ---: | :--- | :--- |
| 1 | The socket is not in a pod. | Send |
| 2 | The pod is not registered. | See [Pods that are not registered](datapath-flows.md#pods-that-are-not-registered) |
| 3 | The pod has no policy set. | Send |
| 4 | The packet is on the loopback interface. | Check the [stamp](datapath-flows.md#stamp-of-a-packet). If the source is the address of a different host, do the steps 6 to 10 for this [source](datapath-flows.md#answers-of-the-kernel). |
| 5 | The program cannot parse the packet. | Drop |
| 6 | The label of the subject is $\bot$, and the policy set has no closed guard. | Send |
| 7 | The label is not $\bot$, the destination is a governed pod, and the path does not carry the label. | Drop |
| 8 | An enforce guard of the selected pair does not accept the label. | Drop |
| 9 | An audit guard of the selected pair does not accept the label. | Report and send |
| 10 | All guards accept the label, or no rule exists. | Send |

A packet that steps 7 to 9 would drop or report still passes if it is a [reply to a process of the node](datapath-flows.md#replies-to-the-node).

The hooks for `connect` and `sendmsg` do the steps 6 to 10 before the packet exists, so that the application gets `EPERM`. The egress program is the check that decides. It also sees raw sockets, and packets of connections that were open before the label increased. A packet can refer to memory that the pod can change. The program `copy_pages` then copies the data and does the steps 5 to 10 again.

Example: a pod has the label (192, {PII}, 0) and sends to a destination with one guard, which permits the secrecy 64. The guard has `httpMethods: [POST]`.

| Mode of the policy | Data | Wire proxy | Result |
| :--- | :--- | :--- | :--- |
| `Enforce` | HTTP, `GET` | active | The kernel redirects. The proxy sends the request, because the condition does not match. |
| `Enforce` | HTTP, `POST` | active | The kernel redirects. The proxy answers with 403. |
| `Enforce` | UDP | active | The packet is dropped, because it is opaque. |
| `Enforce`, `FailClosed` | HTTP | stopped | The kernel redirects, and the connection fails. |
| `Enforce`, `FailOpenWithAlert` | HTTP | stopped | The packet goes directly to the destination, and the kernel reports `FAIL_OPEN`. |
| `Audit` | HTTP, `POST` | active | The proxy sends the request and reports a violation. |

### Data that arrives

For a packet with data, the ingress program joins these labels, and then lets the socket have the packet:

1. The source labels of the rules for the sender, from the two maps.
2. If the packet is not TCP and the sender is a governed pod on this node, the present label of that pod.
3. If the packet is not TCP and the sender is a governed pod on a different node, the label that arrived in the Geneve option.
4. If the source is a Service or an unknown address, the label that arrived for the address of this pod. See [Services](datapath-flows.md#services-and-replies).

For TCP between governed pods, the wire proxy joins the label. A direct TCP packet from a governed pod has a sender with the label $\bot$. The node of the sender permits no other.

The program uses the present label of a pod on the same node, and not the label at the time of the packet. The present label is higher or equal, so this is safe.

A TCP packet without data, for example an acknowledgment, joins nothing. A connection that a pod opens or accepts thus gives no label before the first data. The headers of such a packet can also have text from the sender, in TCP options and in options of the IP header. The packet counts as data if a process can read this text:

* The socket that gets the packet is a raw socket.
* The packet has IPv4 options or IPv6 extension headers.
* The packet goes to a listener with the socket option `TCP_SAVE_SYN`, which keeps all headers of the first packet.

A process can also read some numbers from the headers, for example the TCP window. These numbers, and the times and the sizes of the packets, are a [covert channel](threat-model.md#covert-and-side-channels).

## Related documents

* [Kernel datapath: programs and flows](datapath-flows.md)
* [Wire proxy](wire-proxy.md)
* [Wire formats](wire-formats.md)
* [Control plane](control-plane.md)
* [The label lattice](../concepts/lattice.md)
* [Design decisions](design-decisions.md)
* [Limits](../limits.md)
