# Laminar documentation

Start with [Getting started](getting-started.md) if you want to see Laminar stop a flow. Read [Architecture](concepts/architecture.md) and [Labels](concepts/labels.md) before you write a policy for your own workloads.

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
| [Architecture](concepts/architecture.md) | Components, the start of a pod, and the path of a packet and a request |
| [Labels](concepts/labels.md) | Secrecy, integrity, compartments, and the scope of a label |
| [Policies](concepts/policies.md) | Sources, guards, modes, and the combination of policies |
| [Limits](limits.md) | What Laminar does not see and does not stop |

## Guides

| Document | Task |
| :--- | :--- |
| [Secrets and volumes](guides/secrets-and-volumes.md) | Give a label to a Secret or a PersistentVolumeClaim |
| [Context leases](guides/context-leases.md) | Keep the labels of parallel requests in one server apart |
| [Declassification](guides/declassification.md) | Lower a label with a declassifier, and verify its receipts |
| [Events and storage](guides/events-and-storage.md) | Keep labels in Kafka, NATS, and CloudEvents |
| [Gateways](guides/gateways.md) | Apply guards in Envoy or Istio, with Cedar or OPA |
| [TLS interception](guides/tls-interception.md) | Read HTTPS requests, or add TLS to HTTP requests |

## Reference

| Document | Content |
| :--- | :--- |
| [Kubernetes API](reference/api.md) | Fields, types, and limits of each resource |
| [`laminarctl`](reference/cli.md) | Commands and flags |
| [Helm values](reference/helm-values.md) | Values of the chart |
| [Metrics](reference/metrics.md) | Metrics of each component |
| [Events](reference/events.md) | Types and fields of the events |
| [Performance](performance.md) | Measured latency, throughput, CPU, and memory |
| [RFC](../RFC.md) | Design, threat model, memory layouts, and wire formats |

## Contribute

| Document | Content |
| :--- | :--- |
| [Development](contributing/development.md) | Layout of the repository and work on each part |
| [Testing](contributing/testing.md) | Unit tests, kernel tests, and tests in a cluster |
| [Release](contributing/release.md) | Steps for a release |
