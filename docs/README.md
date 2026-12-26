# Rhodamine documentation

Start with [Getting started](getting-started.md) if you want to see Rhodamine stop a flow. Read [Architecture](concepts/architecture.md) and [Labels](concepts/labels.md) before you write a policy for your own workloads. If information flow control is new to you, start with [Information flow control](concepts/information-flow-control.md).

## Install and operate

| Document | Content |
| :--- | :--- |
| [Getting started](getting-started.md) | A local cluster in which a guard stops a data leak |
| [Installation](installation.md) | Requirements, Helm chart, and settings for each platform and CNI |
| [Upgrade](operations/upgrade.md) | Order of the components, changes of the maps, and removal |
| [Observability](operations/observability.md) | Events, metrics, alerts, and export to OpenTelemetry |
| [Troubleshooting](operations/troubleshooting.md) | Symptoms, causes, and corrections |
| [Security](operations/security.md) | Privileges of each component, keys, and the steps after an attack on a node |

## Concepts

| Document | Content |
| :--- | :--- |
| [Information flow control](concepts/information-flow-control.md) | The problem, the model and its history, and an attack step by step |
| [Architecture](concepts/architecture.md) | Components, the start of a pod, and the path of a packet and a request |
| [Labels](concepts/labels.md) | Secrecy, integrity, compartments, and the scope of a label |
| [Policies](concepts/policies.md) | Sources, guards, modes, and the combination of policies |
| [Lattice](concepts/lattice.md) | The formal model of labels and guards, and why a label is safe |
| [Label algorithms](concepts/label-algorithms.md) | High-water mark of leases, declassification, lineage, and change of the dictionary |
| [Limits](limits.md) | What Rhodamine does not see and does not stop |

## Guides

| Document | Task |
| :--- | :--- |
| [APIs of language models](guides/model-apis.md) | Let an agent send sensitive data only to your account at Anthropic or OpenAI |
| [Secrets and volumes](guides/secrets-and-volumes.md) | Give a label to a Secret or a PersistentVolumeClaim, and limit the data that a pod writes to a volume |
| [Agent Sandbox](guides/agent-sandbox.md) | Give each task of an agent its own pod in gVisor, with guards from its start |
| [Context leases](guides/context-leases.md) | Keep the labels of parallel requests in one server apart |
| [Declassification](guides/declassification.md) | Lower a label with a declassifier, and verify its receipts |
| [Events and storage](guides/events-and-storage.md) | Keep labels in Kafka, NATS, and CloudEvents |
| [Gateways](guides/gateways.md) | Apply guards in Envoy or Istio, with Cedar or OPA |
| [TLS interception](guides/tls-interception.md) | Read HTTPS requests, or add TLS to HTTP requests |

## Reference

| Document | Content |
| :--- | :--- |
| [Kubernetes API](reference/api.md) | Fields, types, and limits of each resource |
| [`rhodaminectl`](reference/cli.md) | Commands and flags |
| [Helm values](reference/helm-values.md) | Values of the chart |
| [Metrics](reference/metrics.md) | Metrics of each component |
| [Events](reference/events.md) | Types and fields of the events |
| [Performance](performance.md) | Measured latency, throughput, CPU, and memory |

## Internals

These documents are for contributors and for persons who review the security of Rhodamine.

| Document | Content |
| :--- | :--- |
| [Threat model](internals/threat-model.md) | Assets, attackers, borders, and what remains possible |
| [Design decisions](internals/design-decisions.md) | The reason for each part of the design, and the alternatives |
| [Kernel datapath](internals/datapath.md) | Programs and maps in the kernel, and their algorithms |
| [Kernel datapath: programs and flows](internals/datapath-flows.md) | Hooks, redirection to the wire proxy, TaskScope, and the Geneve option |
| [Wire proxy](internals/wire-proxy.md) | Connections, protocols, and labels in the proxy |
| [Wire proxy: protocols and declassifiers](internals/wire-proxy-protocols.md) | TLS modes, adapters for each protocol, and the exchange with a declassifier |
| [Wire formats](internals/wire-formats.md) | Layout of labels, envelopes, frames, and the Geneve option |
| [Envelope](internals/envelope.md) | Fields, signature, bindings, checks, and an example with all bytes |
| [Control plane](internals/control-plane.md) | Compiler, stream of the configuration, identities, and keys |
| [Gateways](internals/gateways.md) | Checks of the enforcer and of the Envoy filter |

## Contribute

| Document | Content |
| :--- | :--- |
| [Development](contributing/development.md) | Layout of the repository and work on each part |
| [Testing](contributing/testing.md) | Unit tests, kernel tests, and tests in a cluster |
| [Release](contributing/release.md) | Steps for a release |
