# Rhodamine

[![CI](https://github.com/isochore/rhodamine/actions/workflows/ci.yaml/badge.svg?branch=main)](https://github.com/isochore/rhodamine/actions/workflows/ci.yaml?query=branch%3Amain)

Rhodamine is information flow control for Kubernetes. It keeps a label for each pod that records how secret and how trusted the data is that the pod received. If the pod sends data to a destination that doesn't accept this label, Rhodamine stops the flow.

Your containers don't change. eBPF programs and a node proxy do the work outside the application.

> [!NOTE]
> Rhodamine is beta software with a `v1alpha1` API. [Getting started](docs/getting-started.md) runs it in a local cluster, and [Installation](docs/installation.md) uses the images of a release.

## The problem

An AI agent or a service often has these three things at the same time:

1. access to sensitive data, such as a customer database
2. untrusted input, such as a web page, an email, or the output of a Model Context Protocol (MCP) tool
3. permission to send data out or to change something through an internal API

A prompt injection or a server-side request forgery (SSRF) attack uses the full authority of such a pod. NetworkPolicy, mTLS, and OPA permit the attack, because the identity of the pod is correct. They don't know what the pod read before.

## What Rhodamine does

With Rhodamine, the authority of a pod decreases when it reads sensitive or untrusted data:

```yaml
apiVersion: rhodamine.isochore.github.io/v1alpha1
kind: FlowLatticePolicy
metadata:
  name: support-agent
  namespace: support
spec:
  enforcementMode: Enforce
  workloadSelector:
    matchLabels:
      app: support-agent
  sources:
    - name: customer-database
      match:
        kubernetesService:
          name: customers
          namespace: data
      applyLabel:
        secrecyTier: 192
        integrityTier: 255
  sinkGuards:
    - name: internet
      target:
        cidrBlocks: ["0.0.0.0/0", "::/0"]
        excludeCIDRs: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
      bounds:
        maxSecrecyTier: 64
        minIntegrityTier: 0
    - name: refunds
      target:
        kubernetesService:
          name: payments
          namespace: finance
        httpMethods: [POST]
      bounds:
        maxSecrecyTier: 192
        minIntegrityTier: 128
```

* Before the pod reads customer data, it can use the internet. After it reads customer data, it can't.
* Data from the internet has integrity 0 by default. After the pod reads a web page, it can't send a `POST` request to `payments`. A `GET` request still works.
* If the pod sends data to a different governed pod, the label goes with the data. A governed pod is a pod that at least one policy selects. The second pod then has the same limits.

A label only becomes stricter. The one way to make it less strict is a declassifier that you trust: a service that removes the sensitive part and gets a signed receipt for it.

## How it works

```mermaid
flowchart LR
    C["controller"] -->|policies| A["agent"]
    subgraph N["Each node"]
        A -->|rules| K["eBPF programs"]
        P["pod"] --> K
        K -->|"HTTP, DNS, Kafka, NATS"| W["wire proxy"]
    end
    K -->|"other permitted traffic"| D["destination"]
    W -->|"request with a label"| D
```

A label has a secrecy, an integrity, and a set of compartments. New data can only make it stricter, so the order and the number of the reads don't matter. The pod can send to a destination only if your other policies permit it and the guard accepts the label. [Information flow control](docs/concepts/information-flow-control.md) explains the model with an attack as the example.

The eBPF programs join the label of new data into the label of the pod before the application receives the data. They check each packet that the pod sends. The wire proxy reads the protocols for which a guard needs the content, and carries labels between pods in a TLS 1.3 tunnel.

| Function | More information |
| :--- | :--- |
| Labels for data from Services, addresses, DNS names, MCP servers, Secrets, and volumes | [Labels](docs/concepts/labels.md), [Secrets and volumes](docs/guides/secrets-and-volumes.md) |
| Guards for addresses, DNS names, HTTP methods, MCP tools, and fields of a JSON body | [Policies](docs/concepts/policies.md) |
| Guards for the data that a pod writes to a volume | [Limit the data in a volume](docs/guides/secrets-and-volumes.md#limit-the-data-in-a-volume) |
| Guards for pods in gVisor and Kata Containers | [Sandboxes](docs/installation.md#sandboxes), [Agent Sandbox](docs/guides/agent-sandbox.md) |
| API keys that the proxy sets, so that a pod can't use a different account | [APIs of language models](docs/guides/model-apis.md) |
| Labels for one pod, one process, or one request | [Context leases](docs/guides/context-leases.md) |
| Labels in CloudEvents, Kafka, and NATS JetStream | [Events and storage](docs/guides/events-and-storage.md) |
| Declassifiers with signed receipts | [Declassification](docs/guides/declassification.md) |
| Guards at an Envoy or Istio gateway, with Cedar or OPA | [Gateways](docs/guides/gateways.md) |
| Lease SDKs for Go, Rust, and Python | [Go](sdk/go), [Rust](sdk/rust), [Python](sdk/python) |

Rhodamine doesn't examine the content of data, and it doesn't protect against a person who has root on a node. Read the [limits](docs/limits.md) before you use it for a security boundary.

## Requirements

* Kubernetes 1.29 or later
* cgroup v2
* Linux 5.15 or later on amd64, or Linux 5.18 or later on arm64. Labels for one process need Linux 6.6.

You don't need a service mesh, a kernel module, or a kernel boot parameter. [Installation](docs/installation.md) has the details for each platform.

## Documentation

The [website](https://isochore.github.io/rhodamine/) has all documents with a search.

* [Getting started](docs/getting-started.md): stop a data leak in a local cluster
* [Information flow control](docs/concepts/information-flow-control.md): the model, its history, and an attack step by step
* [Threat model](docs/internals/threat-model.md): what Rhodamine trusts, what it stops, and what remains
* [Design decisions](docs/internals/design-decisions.md): the reasons for the design
* [All documents](docs/README.md)

## Contribute

[CONTRIBUTING.md](CONTRIBUTING.md) describes the setup and the checks. Report a vulnerability as [SECURITY.md](SECURITY.md) tells you, and not in an issue.

## License

The programs in `bpf` are [GPL-2.0](bpf/LICENSES/GPL-2.0-only.txt) or [BSD-2-Clause](bpf/LICENSES/BSD-2-Clause.txt), as you prefer. All other files are [Apache-2.0](LICENSE).
