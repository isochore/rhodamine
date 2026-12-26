# rhodaminectl

`rhodaminectl` examines a Rhodamine installation, checks policies and receipts, and removes the programs of Rhodamine from the nodes. It uses the API server with your kubeconfig, and has no server of its own.

| Command | Function |
| :--- | :--- |
| [`check`](#rhodaminectl-check) | Find the capability tier of each node pool |
| [`status`](#rhodaminectl-status) | Show components, nodes, and policies |
| [`flows`](#rhodaminectl-flows) | Show events and labels of governed pods |
| [`policy lint`](#rhodaminectl-policy-lint) | Validate policies and report guards that cannot match |
| [`receipt verify`](#rhodaminectl-receipt-verify) | Verify a declassification receipt |
| [`cleanup`](#rhodaminectl-cleanup) | Remove the pinned programs from each node |
| [`version`](#rhodaminectl-version) | Show the version of `rhodaminectl` |

## Flags of all commands

| Flag | Default | Meaning |
| :--- | :--- | :--- |
| `--kubeconfig` | `KUBECONFIG`, then `~/.kube/config` | Path of the kubeconfig file |
| `--context` | The current context | Context in the kubeconfig file |
| `--system-namespace` | `rhodamine-system` | Namespace of the Rhodamine components |
| `-o`, `--output` | `table` | Output format: `table` or `json` |

The columns of a table can change in a new release. Use `--output json` in a script.

The exit status is 0 if the command completed and found no problem, and 1 in all other cases. The results go to the standard output. The errors and the progress of `cleanup` go to the standard error.

A file, a pod, a node, or the cluster can supply text that controls a terminal. The command writes each character that is not printable in its JSON form, for example `\u001b`, in tables, JSON results, and errors. The meaning of a JSON result does not change.

## rhodaminectl check

Find the capability tier of each node pool. Use this command before the installation.

The command runs one pod without privileges for each group of nodes that have the same pool, kernel, and architecture. It always deletes the pods. A node that is not ready is not in the result, and the command fails if no node is ready. The result comes from the type information and the command line of the kernel. If only the configuration of the kernel activates the BPF LSM, as on Container-Optimized OS, the command shows `FmodRet` for `LSM`. If the kernel can change its [preemption mode](../limits.md#preemption-in-the-kernel), the command cannot read the mode, and it shows the result for the mode `full`. The agent does a full probe when it starts, and `rhodaminectl status` shows that result.

| Flag | Default | Meaning |
| :--- | :--- | :--- |
| `--image` | `ghcr.io/isochore/rhodamine/agent` with the version of `rhodaminectl` | Image of the agent |
| `-n`, `--namespace` | `default` | Namespace for the pods of the check |
| `--timeout` | `3m0s` | Time limit for all pods |

```console
$ rhodaminectl check
NODE POOL                 NODES   TIER      HOOKS     TASKSCOPE   UNIXSTREAMS   TCX    KERNEL              ARCH    PROBLEMS
6.8.0-147-generic/arm64   3       Minimum   FmodRet   false       false         true   6.8.0-147-generic   arm64   -
```

| Column | Meaning |
| :--- | :--- |
| `NODE POOL` | Name of the node pool from the labels of the nodes, or the kernel and the architecture if they have no such label |
| `TIER` | `Full`; `Minimum`, which has no process hooks or can skip them; or `Unsupported` |
| `HOOKS` | Type of the process hooks: `LSM`, `FmodRet`, or `None` |
| `TASKSCOPE` | A policy can use `TaskScope` |
| `UNIXSTREAMS` | Two governed pods can [connect their Unix sockets](../limits.md#unix-sockets-of-two-pods) |
| `TCX` | The node can add labels to Geneve packets |
| `PROBLEMS` | What prevents the use of Rhodamine on these nodes |

[Capabilities of a node](../concepts/architecture.md#capabilities-of-a-node) describes the effect of each capability. The exit status is 1 if a node pool has the tier `Unsupported`.

## rhodaminectl status

Show components, nodes, and policies. The command has no other flags.

```console
$ rhodaminectl status
COMPONENT    READY   IMAGE
node         3/3     ghcr.io/isochore/rhodamine/agent:0.4.0-beta.1
controller   2/2     ghcr.io/isochore/rhodamine/controller:0.4.0-beta.1

NODE                     CONNECTED   HOOKS     TASKSCOPE   GENEVE   SANDBOXES   KERNEL              VERSION        MESSAGE
platform-control-plane   true        FmodRet   true        false    false       6.8.0-163-generic   0.4.0-beta.1   -
platform-worker          true        FmodRet   true        false    false       6.8.0-163-generic   0.4.0-beta.1   -
platform-worker2         true        FmodRet   true        false    false       6.8.0-163-generic   0.4.0-beta.1   -

POLICY                                ACCEPTED   CONFINED   MODE      GRANULARITY    PODS   MESSAGE
claims-prod/claims-agent-protection   true       true       Enforce   SandboxScope   1      -
claims-prod/validator                 true       true       Enforce   SandboxScope   1      -

DICTIONARY OR BINDING                      ACCEPTED   MESSAGE
default                                    true       -
claims-prod/settlement-webhook-validator   true       -
```

| Column | Meaning |
| :--- | :--- |
| `READY` | Pods that are ready, and all pods of the component |
| `CONNECTED` | The agent has a stream to the controller. After a machine stops, the value can stay `true` for 40 seconds. |
| `HOOKS`, `TASKSCOPE`, `GENEVE`, `SANDBOXES` | [Capabilities](../concepts/architecture.md#capabilities-of-a-node) that the agent found |
| `MESSAGE` | The message of the [conditions](events.md#conditions) of the object. For a connected node, this is the condition `FunctionsAvailable`, if a function is off. |
| `ACCEPTED` | The [condition `Accepted`](../concepts/policies.md#status-conditions) of the object |
| `CONFINED` | `false` if the policy selects a pod that can avoid the guards, because of a [privilege](../concepts/policies.md#pods-with-privileges) or a [node without enforcement](../concepts/policies.md#pods-without-enforcement) |
| `PODS` | Selected pods that did not end |

The output does not contain nodes that you deleted from the cluster. The exit status is 1 if a component, a node, or an object is not ready. The column `CONFINED` has no effect on the exit status.

## rhodaminectl flows

Show the [events](events.md) of governed pods, or their labels. The command starts `/agent observe` in the pods `node` of Rhodamine, so it needs the permission `create` for `pods/exec` in that namespace. [Security](../operations/security.md) describes the effect of this permission.

| Flag | Default | Meaning |
| :--- | :--- | :--- |
| `-n`, `--namespace` | All namespaces | Show only this namespace |
| `--pod` | All pods | Show only this pod. `--namespace` is then necessary. |
| `--node` | All nodes, or the node of `--pod` | Show only this node |
| `--history` | `100` | Number of recent events of each node to show first |
| `-f`, `--follow` | `false` | Continue with new events |
| `--labels` | `false` | Show the current label of each governed pod in place of the events |

```console
$ rhodaminectl flows -n claims-prod
TIME           NODE              POD                               EVENT          DESTINATION                 REQUEST   LABEL                         RULES                                                           REASON
06:10:20.909   platform-worker   claims-prod/claims-triage-agent   LABEL_CHANGE   10.96.135.253:9000          -         S=192 C={CustomerPII} I=128   claims-prod/claims-agent-protection/customer-claims-db          -
06:10:21.240   platform-worker   claims-prod/claims-triage-agent   LABEL_CHANGE   web-browser-scraper.tools   POST      S=192 C={CustomerPII} I=0     claims-prod/claims-agent-protection/untrusted-external-inputs   -
06:10:21.518   platform-worker   claims-prod/claims-triage-agent   VIOLATION      *.attacker-cdn.example      -         S=192 C={CustomerPII} I=0     claims-prod/claims-agent-protection/sever-pii-internet-egress   -
06:10:21.680   platform-worker   claims-prod/claims-triage-agent   VIOLATION      203.0.113.7:443             -         S=192 C={CustomerPII} I=0     claims-prod/claims-agent-protection/sever-pii-internet-egress   -
```

| Column | Meaning |
| :--- | :--- |
| `EVENT` | [Kind of the event](events.md#kinds). A `VIOLATION` that was not blocked appears as `AUDIT`. The cause is a policy in the mode `Audit`, or a write to a volume that [the kernel cannot refuse](../guides/secrets-and-volumes.md#limit-the-data-in-a-volume). |
| `DESTINATION` | Address or host name. An external host name appears without the labels before its registered domain, because a pod can put data into them. |
| `LABEL` | Secrecy `S`, compartments `C`, and integrity `I` |
| `RULES` | Guards that stopped the flow, or sources that changed the label |

The events of a node are in the memory of its agent, and are lost when the agent stops. [Observability](../operations/observability.md) describes how to export them. With `--output json`, each line is one event in the form that [Events](events.md#fields) describes.

`--labels` shows the label that a new connection of the pod has now:

```console
$ rhodaminectl flows -n claims-prod --labels
NAMESPACE     POD                    LABEL                       POLICIES
claims-prod   claims-triage-agent    S=192 C={CustomerPII} I=0   claims-prod/claims-agent-protection
claims-prod   settlement-validator   S=0 C={} I=255              claims-prod/validator
```

## rhodaminectl policy lint

Validate policies, and report guards that cannot match.

Without `--filename`, the command reads the policies from the cluster. With `--filename`, it reads `FlowLatticePolicy` and `CompartmentDictionary` objects from files and does not need a cluster. A policy without compartments needs no dictionary.

| Flag | Default | Meaning |
| :--- | :--- | :--- |
| `-f`, `--filename` | None | File with policies and a dictionary. `-` is the standard input. You can use the flag more than one time. |
| `--from-cluster` | `false` | With `--filename`, use the dictionary, the Services, and the labels of the PersistentVolumeClaims of the cluster, and let the API server validate the files |
| `-n`, `--namespace` | All namespaces | Read only the policies of this namespace from the cluster |
| `--cluster-domain` | `cluster.local` | DNS domain of the cluster |
| `--internal-cidrs` | The private and link-local blocks | Address blocks that do not get the default external label. Use the value of `internalCIDRs` in the chart. |

In this example, the policy has an error in the name of a compartment:

```console
$ rhodaminectl policy lint -f policy.yaml -f dictionary.yaml
POLICY                      ITEM                FINDING              MESSAGE
claims-prod/claims-triage   outbound-external   UnknownCompartment   the dictionary does not have the compartment "CustomerPI"
```

`ITEM` is the name of the source or the guard. [Policy lint](../concepts/policies.md#policy-lint) has all values of `FINDING` and their corrections. The exit status is 1 if there is a finding.

## rhodaminectl receipt verify

Verify the signature and the content of a [declassification receipt](../guides/declassification.md#receipts). The argument is the file with the receipt. Without an argument, the command reads the standard input.

| Flag | Default | Meaning |
| :--- | :--- | :--- |
| `--key-file` | None | File with the `FlowNode` object that has the public key, in YAML or JSON. Without it, the command reads the object from the cluster. |
| `--input` | None | File with the request body, to compare its digest |
| `--result` | None | File with the body that the declassifier returned, to compare its digest |

```console
$ rhodaminectl receipt verify receipt.json --key-file node.yaml --input input --result output
Result:    valid
Time:      2026-01-02T03:04:05Z
Node:      node-a
Source:    spiffe://cluster.local/ns/claims-prod/sa/claims-triage-agent
Binding:   claims-prod/settlement-webhook-validator
Image:     sha256:8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e8e
Input:     sha256:4dbfcd917f548a1670b71b995b27ded621d3c441c8cc99e1a447f9b412d6c54a  S=192 C={bit0,bit63} I=0
Output:    sha256:b702f5d85a6b8dd2222d8b38de512c8889ff22ba9000f4dfe8084ad165894294  S=64 C={bit63} I=128
```

A compartment has its bit number, because its name can change after the operation. The exit status is 1 if a check fails.

## rhodaminectl cleanup

Remove the pinned programs and maps of Rhodamine from each node.

> [!WARNING]
> This command stops all enforcement of Rhodamine in the cluster. The pods keep their network, but they have no labels and no guards.

Without this step, the kernel continues to enforce the last rules after the removal of Rhodamine. `helm uninstall` runs this command, so you need it only after a [removal that failed](../operations/upgrade.md#a-node-that-is-not-clean).

| Flag | Default | Meaning |
| :--- | :--- | :--- |
| `--timeout` | `4m0s` | Maximum time for all nodes |

```console
$ rhodaminectl cleanup
node platform-control-plane is clean
node platform-worker is clean
node platform-worker2 is clean
```

The command replaces each pod `node` with a pod that only removes the programs. When all nodes are clean, it deletes the DaemonSet. If a node is not clean in time, the exit status is 1, the error has the names of these nodes, and the DaemonSet stays. Run the command again to continue.

To start Rhodamine again after a removal that failed, restore the last revision with `helm rollback`. `helm upgrade` is not possible in this condition. See [A node that is not clean](../operations/upgrade.md#a-node-that-is-not-clean). If you ran the command yourself and not through `helm uninstall`, `helm upgrade` makes the DaemonSet again.

## rhodaminectl version

Show the version of `rhodaminectl`. The command has no other flags and needs no cluster.

```console
$ rhodaminectl version
0.4.0-beta.1
```

The version of each component is in the output of `rhodaminectl status`.

## Completion for a shell

`rhodaminectl completion bash`, `zsh`, `fish`, and `powershell` write a script that completes the commands and the flags in that shell. For example, add this line to `~/.zshrc`:

```sh
source <(rhodaminectl completion zsh)
```

## Flags of the enforcer

The Helm chart sets the flags of all components from its [values](helm-values.md). The enforcer can also run outside of the chart, for example next to a [gateway](../guides/gateways.md) in a different namespace, and `enforcer.extraArgs` gives it more flags.

| Flag | Default | Meaning |
| :--- | :--- | :--- |
| `-listen-address` | `:9191` | Address of the `ext_authz` gRPC server |
| `-bundle-listen-address` | `:9192` | Address of the HTTP server for the Envoy filter |
| `-bundle-token-file` | None | File with the bearer token of the Envoy filter. Without it, this server is off. |
| `-metrics-listen-address` | `:9467` | Address of `/metrics`, `/healthz`, and `/readyz` |
| `-tls-cert-file`, `-tls-key-file` | None | Certificate and private key of the `ext_authz` server and of the server for the filter. Without them, the servers use plain text, which is safe only in a mesh with mutual TLS. |
| `-controller-address` | `controller.rhodamine-system.svc:9443` | Address of the controller |
| `-controller-ca-file` | `/etc/rhodamine/ca/ca.crt` | CA certificate of the controller |
| `-token-file` | `/var/run/secrets/rhodamine/token` | ServiceAccount token for the audience `rhodamine-controller` |
| `-spiffe-socket` | None | Path of the socket of the SPIFFE Workload API. It replaces the CA certificate and the token. |
| `-controller-spiffe-id` | None | SPIFFE ID of the controller. It is necessary with `-spiffe-socket`. |
| `-policy-dir` | None | Directory with Cedar (`*.cedar`) and Rego v1 (`*.rego`) policies |
| `-external-secrecy-tier` | `0` | Secrecy of a request without an envelope, if the mode of the route is optional or ingress |
| `-external-integrity-tier` | `0` | Integrity of such a request |
| `-forward-label` | `false` | Send the verified label to the upstream in `x-rhodamine-label-*` headers |
| `-max-nonces` | `1048576` | Maximum number of live envelopes in 20 seconds. The enforcer denies more. |

## Related documents

* [Installation](../installation.md)
* [Troubleshooting](../operations/troubleshooting.md)
* [Upgrade](../operations/upgrade.md)
* [Events](events.md)
