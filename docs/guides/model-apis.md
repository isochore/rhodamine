# APIs of language models

An agent often sends sensitive data to the API of a language model, for example the API of Anthropic or OpenAI. A guard that permits the API can still let data go out in two ways:

* An attacker puts instructions into a web page, and the instructions contain an API key of the attacker. The agent sends the data to the permitted API with this key. The data is then in the account of the attacker.
* The API has functions that connect to other servers, for example a web search or a remote MCP server. The agent sends the data to the permitted API, and the provider sends it to the server of the attacker.

This guide closes both. The wire proxy sets your API key in each request and removes each other key, so the data can only go to your account. A second guard stops the functions of the provider for data with a label.

## Before you start

You need these items:

* a [dictionary](../concepts/labels.md#compartments) with the compartments of your data
* an application that permits a different URL for the API, because the wire proxy must read the requests
* a [source](../concepts/policies.md#sources) for the sensitive data, so that the pod gets a label
* a version after 0.4.0-beta.1 on each node and in each gateway, because an older one [does not apply these guards correctly](../operations/upgrade.md#different-versions-at-the-same-time)

Then make an API key only for this application:

| Provider | Key |
| :--- | :--- |
| Anthropic | A key of a [service account](https://platform.claude.com/docs/en/manage-claude/api-keys) for one workspace. With a key for the full organization, the application can select the workspace with a header. |
| OpenAI | A key of a service account in one project, with [restricted permissions](https://developers.openai.com/api/docs/guides/api-keys). Permit only the API that the application uses, for example Responses. |

The application does not know the key, but it can use each function that the key permits.

## Step 1: Store the key

Write the key to a Secret in the namespace of the pods. The annotation `rhodamine.isochore.github.io/credential-for` has the hosts that can get the key, with commas between them. Without the annotation, no policy can use the Secret.

Remove the key from the pods. If a pod has the Secret as a volume or an environment variable, the application can read the key. It can then send the key to each server that its guards permit.

## Step 2: Apply the policy

The two policies have the same guards:

| Guard | Function |
| :--- | :--- |
| `model-api` | It permits the data of the application at the API, and only for requests to the API with your key. |
| `model-api-functions` | It stops the functions that connect to other servers, for data with a label. |
| `internet` | It stops data with a label on the way to all other external addresses. |

Change the source, the bounds, and the selector to those of your application.

### Anthropic

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: anthropic
  namespace: claims-prod
  annotations:
    rhodamine.isochore.github.io/credential-for: api.anthropic.com
type: Opaque
stringData:
  token: replace-this-value
---
apiVersion: rhodamine.isochore.github.io/v1alpha1
kind: FlowLatticePolicy
metadata:
  name: anthropic
  namespace: claims-prod
spec:
  workloadSelector:
    matchLabels:
      app: claims-agent
  sources:
    - name: claims-database
      match:
        kubernetesService:
          name: claims-postgres
          namespace: data-prod
      applyLabel:
        secrecyTier: 192
        integrityTier: 128
        compartments: [CustomerPII]
  sinkGuards:
    - name: model-api
      target:
        dnsPatterns: [api.anthropic.com]
        cidrBlocks: ["160.79.104.0/23", "153.61.224.0/22", "2607:6bc0::/48"]
        tls:
          mode: Originate
      credential:
        header: x-api-key
        secretKeyRef:
          name: anthropic
          key: token
      bounds:
        maxSecrecyTier: 192
        allowedCompartments: [CustomerPII]
        minIntegrityTier: 0
    - name: model-api-functions
      target:
        dnsPatterns: [api.anthropic.com]
        cidrBlocks: ["160.79.104.0/23", "153.61.224.0/22", "2607:6bc0::/48"]
        jsonFields:
          - name: mcp_servers
          - name: environment_id
          - name: type
            values: ["url", "*_20??????", "user.*"]
        tls:
          mode: Originate
      bounds:
        maxSecrecyTier: 0
        minIntegrityTier: 0
    - name: internet
      target:
        cidrBlocks: ["0.0.0.0/0", "::/0"]
        excludeCIDRs:
          - 10.0.0.0/8
          - 172.16.0.0/12
          - 192.168.0.0/16
          - fc00::/7
          - 160.79.104.0/23
          - 153.61.224.0/22
          - 2607:6bc0::/48
      bounds:
        maxSecrecyTier: 0
        minIntegrityTier: 0
```

The blocks are the [inbound addresses of Anthropic](https://platform.claude.com/docs/en/api/ip-addresses#inbound-ip-addresses).

### OpenAI

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: openai
  namespace: claims-prod
  annotations:
    rhodamine.isochore.github.io/credential-for: api.openai.com
type: Opaque
stringData:
  token: replace-this-value
---
apiVersion: rhodamine.isochore.github.io/v1alpha1
kind: FlowLatticePolicy
metadata:
  name: openai
  namespace: claims-prod
spec:
  workloadSelector:
    matchLabels:
      app: claims-agent
  sources:
    - name: claims-database
      match:
        kubernetesService:
          name: claims-postgres
          namespace: data-prod
      applyLabel:
        secrecyTier: 192
        integrityTier: 128
        compartments: [CustomerPII]
  sinkGuards:
    - name: model-api
      target:
        dnsPatterns: [api.openai.com]
        cidrBlocks: ["162.158.0.0/15", "172.64.0.0/13", "2606:4700::/32", "2a06:98c0::/29"]
        tls:
          mode: Originate
      credential:
        header: authorization
        prefix: "Bearer "
        secretKeyRef:
          name: openai
          key: token
      bounds:
        maxSecrecyTier: 192
        allowedCompartments: [CustomerPII]
        minIntegrityTier: 0
    - name: model-api-functions
      target:
        dnsPatterns: [api.openai.com]
        cidrBlocks: ["162.158.0.0/15", "172.64.0.0/13", "2606:4700::/32", "2a06:98c0::/29"]
        jsonFields:
          - name: server_url
          - name: connector_id
          - name: tunnel_id
          - name: network_policy
          - name: container_id
          - name: container
            values: ["cntr*"]
          - name: web_search_options
          - name: file_url
          - name: image_url
            values: ["http*"]
          - name: url
            values: ["http*"]
          - name: type
            values: ["mcp", "web_search*"]
          - name: model
            values: ["*search*"]
        tls:
          mode: Originate
      bounds:
        maxSecrecyTier: 0
        minIntegrityTier: 0
    - name: internet
      target:
        cidrBlocks: ["0.0.0.0/0", "::/0"]
        excludeCIDRs:
          - 10.0.0.0/8
          - 172.16.0.0/12
          - 192.168.0.0/16
          - fc00::/7
          - 162.158.0.0/15
          - 172.64.0.0/13
          - 2606:4700::/32
          - 2a06:98c0::/29
      bounds:
        maxSecrecyTier: 0
        minIntegrityTier: 0
```

OpenAI does not publish the addresses of its API. In December 2026, `api.openai.com` had addresses in these [blocks of Cloudflare](https://www.cloudflare.com/ips/). If the API gets an address outside the blocks, the guard `internet` also applies there and stops data with a label. Add the block to the three guards then.

Many other websites use the same blocks. A pod with this policy cannot connect to them, also without a label. If the pod must read websites, use smaller blocks around the addresses that your DNS server gives for `api.openai.com`.

### Notes for both policies

All guards of all policies apply to a pod. These rules follow:

* If a different policy of the pod has a guard for `0.0.0.0/0`, exclude the blocks there too.
* If one pod uses both APIs, put all guards into one policy. Use one guard `internet` that excludes the blocks of both.
* If your guard for the internet already permits the label of the data, you do not need the exclusions.

The guards have no `ports`. The blocks are not in the guard `internet`, so a guard with `ports: [443]` would leave the other ports of the provider open for each label. The pod can thus also not answer a client with an address in these blocks.

A new policy can start with `enforcementMode: Audit`. The wire proxy then sets the key, and only reports the requests that a guard does not accept. Such a request keeps the key of the application, so change the mode to `Enforce` before you use sensitive data.

## Step 3: Change the application

The application must use plain HTTP to port 443. The wire proxy on the same node adds TLS and verifies the certificate of the API. A request thus leaves the proxy only with TLS, and a process in the pod cannot read the key from the network.

Many client libraries do not start without a key, so give them a text that is not a key:

```yaml
env:
  - name: ANTHROPIC_BASE_URL
    value: http://api.anthropic.com:443
  - name: ANTHROPIC_API_KEY
    value: set-by-the-wire-proxy
  - name: OPENAI_BASE_URL
    value: http://api.openai.com:443/v1
  - name: OPENAI_API_KEY
    value: set-by-the-wire-proxy
```

If the application starts TLS itself, the guard `model-api` refuses the connection for each label, because the proxy cannot read the key in it. For an application that cannot use `http://`, set `tls.mode: Intercept` in the two guards. The application must then trust the [interception CA](tls-interception.md#intercept).

## Step 4: Examine the result

Examine the policy first. `ResolvedRefs` is false if the Secret does not exist, or if its annotation does not have the host:

```sh
kubectl describe flowlatticepolicy anthropic --namespace claims-prod
```

Then send a request without a key from the container of the application. The API accepts it, because the proxy sets the key:

```sh
curl http://api.anthropic.com:443/v1/models --header 'anthropic-version: 2023-06-01'
```

After the pod reads the sensitive data, a request with a function of the provider gets the status 403 with the guard `model-api-functions`:

```sh
curl http://api.anthropic.com:443/v1/messages --header 'anthropic-version: 2023-06-01' --json '{"mcp_servers": []}'
```

## Functions of the providers

`jsonFields` is a list of known functions of a provider. It is not a content filter, and it does not know a function that the provider adds later. Compare the lists with the documentation of the provider before you use a new version of the API.

### Fields of Anthropic

| Item | Function |
| :--- | :--- |
| `mcp_servers` | Anthropic connects to the [MCP servers](https://platform.claude.com/docs/en/agents-and-tools/mcp-connector) in the request. |
| `type`: `url` | Anthropic reads an image or a document from the [URL](https://platform.claude.com/docs/en/api/messages/create) in the request. The URL can contain data. |
| `type`: `*_20??????` | [Tools with a date in the name](https://platform.claude.com/docs/en/agents-and-tools/tool-use/tool-reference), for example `web_search_20260318`, `web_fetch_20260318`, and `agent_toolset_20260401` |
| `environment_id` | A new [session of a managed agent](https://platform.claude.com/docs/en/managed-agents/sessions), whose environment can have a network |
| `type`: `user.*` | A message to a session that already exists |

The pattern with the date also selects tools that send nothing to other servers. The application itself runs `bash_20250124`, and the container of `code_execution_20260521` has [no access to the internet](https://platform.claude.com/docs/en/agents-and-tools/tool-use/code-execution-tool). If your agent uses them with sensitive data, replace the pattern with `web_search_*`, `web_fetch_*`, and `agent_toolset_*`.

### Fields of OpenAI

| Item | Function |
| :--- | :--- |
| `server_url`, `connector_id`, `tunnel_id`, and `type`: `mcp` | OpenAI connects to a [remote MCP server or a connector](https://developers.openai.com/api/docs/guides/tools-connectors-mcp). |
| `type`: `web_search*`, `web_search_options`, and `model`: `*search*` | [Web search](https://developers.openai.com/api/docs/guides/tools-web-search) as a tool, in Chat Completions, and in the models that always search |
| `file_url`, `image_url`, and `url` with `http` | OpenAI reads a [file](https://developers.openai.com/api/docs/guides/file-inputs) or an [image](https://developers.openai.com/api/docs/guides/images-vision) from a URL. An image in the request itself starts with `data:` and is permitted. |
| `network_policy` | A container of the [shell](https://developers.openai.com/api/docs/guides/tools-shell) or the [code interpreter](https://developers.openai.com/api/docs/guides/tools-code-interpreter) gets access to a network. |
| `container_id` and `container`: `cntr*` | A container that an earlier request made, possibly with a network |

Some of these fields are also in the history of a conversation. `url` selects the citations of an earlier web search, and `container_id` selects the earlier results of the code interpreter. If your application sends only `image_url` as in the Responses API, you can remove `url`. If no container of your project can have a network, you can remove `container_id` and `container`.

### Requests that the guard always stops

The guard also stops a request with a label if the proxy cannot read its body as one JSON document. Two functions are of this type:

* the upload of a file as a form (`multipart/form-data`). Put the content into the JSON body instead.
* a WebSocket, for example the [Realtime API](https://developers.openai.com/api/docs/guides/voice-websockets?voice-api=realtime) of OpenAI

[Fields of a JSON body](../concepts/policies.md#fields-of-a-json-body) has the exact comparison.

## Turn the functions off at the provider

Turn off each function that you do not use at the provider too. This setting also applies to a function that the guard does not know:

* **Anthropic:** The page [Capabilities](https://platform.claude.com/settings/capabilities) of the Console has the settings for web fetch and for the MCP connector. The MCP connector is on by default. A change can need one hour.
* **OpenAI:** Do not add domains to the list for the network of containers in the settings of the organization. A request with `network_policy` then fails.

## Change the key

1. Make a second key at the provider.
2. Write it to the Secret. The nodes get it without a restart of the pods or the proxy.
3. Make sure that the provider reports requests with the new key.
4. Revoke the first key.

## What stays possible

| Limit | Effect | What to do |
| :--- | :--- | :--- |
| The provider keeps files, conversations, and containers. | A different pod with the same key can read data from them. It gets only the default external label. | Use one project or workspace for each type of data. For a pod that only reads, add a source with the secrecy of the data. |
| The answer of the API gets the default external label. | The pod has the integrity 0 after the first answer. | This is correct, because a model can obey instructions of an attacker. Limit the internal sinks with `minIntegrityTier`. |
| The key goes to the nodes that have a selected pod. | Root on such a node can read it. | See [Security](../operations/security.md#root-on-a-node). |
| A person can write policies in the namespace. | The person can use each Secret with the annotation, for the hosts in it. | Limit write access to policies and Secrets with RBAC. |

[Limits](../limits.md#credentials) has the limits of a credential for each server.

## Related documents

* [Credential of a destination](../concepts/policies.md#credential-of-a-destination) has the rules for the field `credential`.
* [TLS interception](tls-interception.md) has the modes `Originate` and `Intercept`.
* [Troubleshooting](../operations/troubleshooting.md#status-403) has the causes of the status 403 and 503.
