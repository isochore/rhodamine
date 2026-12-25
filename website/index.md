# Information flow control for Kubernetes

Rhodamine keeps a label for each pod that records how secret and how trusted the data is that the pod received. If the pod sends data to a destination that does not accept this label, Rhodamine stops the flow. The containers do not change: eBPF programs and a node proxy do the work outside the application.

For example, an AI agent can use the internet before it reads customer data, and not after it. If a web page or a tool gives the agent a false instruction, the agent does not have the authority to follow it.

Rhodamine is beta software with a `v1alpha1` API.

- To see it stop a data leak in a local cluster, follow [Getting started](../docs/getting-started.md).
- To learn the model, read [Information flow control](../docs/concepts/information-flow-control.md).
- To examine what it stops and what it does not stop, read the [threat model](../docs/internals/threat-model.md) and the [limits](../docs/limits.md).
- To find all other pages, use the [list of documents](../docs/README.md).
- To read the source or to open an issue, go to [GitHub](https://github.com/isochore/rhodamine).
