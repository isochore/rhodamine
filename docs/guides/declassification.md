# Declassification

The label of a pod does not go down. Declassification is the only method to send data of a governed pod with a lower label. A declassifier is a service that changes the data. For example, it removes customer data from a request, or it validates a payment against a schema. Rhodamine checks which program does this, limits the change of the label, and signs a receipt for each operation.

Two persons usually do this work:

* The administrator of the cluster gives a namespace a grant in the `CompartmentDictionary`.
* The team of the namespace makes the declassifier and its `DeclassifierBinding`. The binding has an effect only within the grant.

> [!WARNING]
> Rhodamine limits what a declassifier can lower. It cannot check that the transform is correct. Examine the code of a declassifier with the same care as an access control list.

## Sequence

1. An application sends a request. The label of the pod violates a guard with the action `RedirectToDeclassifier`.
2. The wire proxy of the application sends the request to the declassifier. No guard applies to this transmission, because the binding is the permission.
3. The declassifier returns the new body, or refuses the request.
4. The wire proxy of the declassifier calculates the label of the output, signs a receipt, and adds an envelope with this label to the response.
5. The proxy of the application compares the new label with the guards again. It sends the original request with the new body to the destination.

The application sees only the response of the destination. It needs no change, but its request must be plain HTTP or TLS that the proxy [can read](tls-interception.md).

## Configure a declassifier

In this example, the agent in `claims-prod` makes payouts through the Service `ledger`. The ledger does not accept data with integrity 0. The declassifier `payout-validator` accepts only payouts that agree with a strict schema.

### Step 1. Add the grant

The grant is the largest change that the bindings of a namespace can make. Only an administrator must be able to change the dictionary.

```yaml
apiVersion: rhodamine.isochore.github.io/v1alpha1
kind: CompartmentDictionary
metadata:
  name: default
spec:
  epoch: 1
  compartments:
    - name: CustomerPII
      bitIndex: 0
    - name: PaymentCard
      bitIndex: 1
  declassifierGrants:
    - namespace: claims-prod
      maxIntegrityUpgradeTo: 128
      minSecrecyFloor: 64
      removableCompartments: [CustomerPII]
```

| Field | Meaning |
| :--- | :--- |
| `maxIntegrityUpgradeTo` | The highest integrity that an output can get |
| `minSecrecyFloor` | The lowest secrecy that an output can get |
| `removableCompartments` | The compartments that an output can lose. If the field is absent, it can lose none. |

A namespace has one grant. The dictionary has 1024 grants at most.

### Step 2. Deploy the declassifier

A policy must select the pods of the declassifier. Without a policy, Rhodamine does not know the source of a response, and the proxy of the application does not use the declassifier. This policy also prevents that the declassifier sends its input to the internet:

```yaml
apiVersion: rhodamine.isochore.github.io/v1alpha1
kind: FlowLatticePolicy
metadata:
  name: payout-validator
  namespace: claims-prod
spec:
  workloadSelector:
    matchLabels:
      app: payout-validator
  sinkGuards:
    - name: internet
      target:
        cidrBlocks: ["0.0.0.0/0", "::/0"]
        excludeCIDRs: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
      bounds:
        maxSecrecyTier: 0
        minIntegrityTier: 0
```

The pods have these conditions:

* They use a ServiceAccount that no other workload uses.
* No container or init container changes the program or its settings, see below.
* They have no ephemeral container. `kubectl debug` on such a pod stops the declassification.
* Each image that ran in the pod has a digest in the binding. This includes init containers and containers that stopped.

A receipt states that the digest of the image identifies the program. The image must thus contain the full command and all settings of the declassifier. Rhodamine refuses the declassification if a container or an init container has one of these fields:

* `command`, `args`, or `workingDir`
* `env` or `envFrom`
* a probe or a lifecycle hook with `exec`
* `volumeDevices`
* a volume mount. The exceptions are an `emptyDir`, and the ServiceAccount token at its usual path. An exception cannot have `subPath` or `subPathExpr`.

The last condition applies until you delete the pod. An `emptyDir` stays when a container starts again, and a container with a different image can leave a program in it. If you change the image of a pod in place, the binding must have the old and the new digest.

Rhodamine does not examine three inputs of the program:

* Kubernetes adds environment variables with the addresses of the Services in the namespace, unless `enableServiceLinks` is `false`.
* A user can mount a different volume at the path of the ServiceAccount token, `/var/run/secrets/kubernetes.io/serviceaccount`.
* A user can hide a file or a directory of the image with an empty one. An `emptyDir` can have each path, and also the field `terminationMessagePath`.

Do not let the program read a setting from these variables, or from a file at the path of the token. The program must stop if a file that it needs is empty or does not exist.

To change a setting, build a new image and add its digest to the binding.

### Step 3. Add the binding

```yaml
apiVersion: rhodamine.isochore.github.io/v1alpha1
kind: DeclassifierBinding
metadata:
  name: payout-validator
  namespace: claims-prod
spec:
  workloadSelector:
    serviceAccountName: payout-validator
    requiredImageDigests:
      - sha256:8e2a9c4d1f3b5a7c9e0d2f4a6b8c0e1d3f5a7b9c1d3e5f7a9b0c2d4e6f8a0b1c
  endpoint:
    serviceName: payout-validator
    port: 8080
    path: /validate
  permittedTransforms:
    maxIntegrityUpgradeTo: 128
    minSecrecyFloor: 192
    removableCompartments: []
```

`requiredImageDigests` has 1 to 64 digests. The status of a pod that runs has the digest of each image:

```sh
kubectl get pods --namespace claims-prod --selector app=payout-validator \
  --output jsonpath='{.items[*].status.containerStatuses[*].imageID}'
```

If you set `spiffeID`, the SPIFFE ID of the pod must also be equal to it. The ID has the form `spiffe://<trust domain>/ns/<namespace>/sa/<ServiceAccount>`.

The agent checks these conditions with the data of the container runtime. If one is false, the output of the pod is not declassified, and the agent logs the reason. The output is also not declassified during these times:

* after the start of a new container, until the agent has the digest of each image again
* while the pod has no valid configuration, for example because a policy that selects it does not compile
* while the agent does not operate

The agent keeps a record of the images of the pod. It also refuses a pod in which the kubelet made more containers than the record has, because one of them can have a different image. The reason in the log is then `the kubelet made <number> containers in the pod, and the agent knows <number>`. Delete the pod if this reason stays. The kubelet keeps only the last container that stopped, so these conditions can cause it:

* A container started again two or more times before the binding existed, or while the agent did not operate.
* A container started again, and then the machine restarted. The record is in the memory of the machine.
* The container runtime could not make a container.

Examine the result:

```sh
kubectl get declassifierbinding payout-validator --namespace claims-prod --output yaml
```

`status.effective` is the intersection of the binding and the grant: the higher floor, the lower integrity limit, and the compartments that are in both. The condition `Accepted` has one of these reasons:

| Reason | Meaning |
| :--- | :--- |
| `Granted` | The binding is in effect. |
| `NoGrant` | The dictionary has no grant for the namespace. |
| `ServiceAccountConflict` | A different binding has the same `serviceAccountName`. The first one in the order of the names is in effect. |

### Step 4. Add the action to the guard

```yaml
apiVersion: rhodamine.isochore.github.io/v1alpha1
kind: FlowLatticePolicy
metadata:
  name: claims-agent-payouts
  namespace: claims-prod
spec:
  workloadSelector:
    matchLabels:
      app: claims-agent
  sinkGuards:
    - name: payouts
      target:
        kubernetesService:
          name: ledger
          namespace: finance-prod
        httpMethods: [POST]
      bounds:
        maxSecrecyTier: 192
        allowedCompartments: [CustomerPII]
        minIntegrityTier: 128
      onViolation:
        action: RedirectToDeclassifier
        declassifierBindingRef: payout-validator
```

The binding must be in the namespace of the policy. If the label violates more than one guard, each of these guards must have the action `RedirectToDeclassifier`. Otherwise the result is `Deny`. Use the same binding in all guards of a destination, because one request goes to one declassifier.

## Label of the output

The label of the output comes from the label of the request, the effective limits, and the change that the declassifier asks for:

| Part | Result |
| :--- | :--- |
| Secrecy | The requested secrecy, but not lower than the floor. It is never higher than the secrecy of the request. |
| Integrity | The requested integrity, but not higher than the limit. It is never lower than the integrity of the request. |
| Compartments | The compartments of the request, without those that are requested and removable |

In the example, the request has secrecy 192, `CustomerPII`, and integrity 0. The floor is 192, the integrity limit is 128, and no compartment is removable. The output has secrecy 192, `CustomerPII`, and integrity 128. The guard accepts it.

The label of the application does not change. The next request with the original label also goes to the declassifier.

> [!IMPORTANT]
> The label of the output does not include other data that the declassifier has. If the declassifier keeps data of one request and returns it for a later request, the label of that data is lost. A declassifier must not keep data between requests, and must not add data from a database or a file.
>
> This rule applies to each HTTP response of the declassifier to a governed pod, on each path and port. Do not add other functions to the same pod.

## HTTP interface of a declassifier

### Request

The proxy sends `POST` to `http://<serviceName>.<namespace>.svc.<cluster domain>:<port><path>`. The default for `path` is `/`. The body is the original body. The original headers stay, and the proxy adds these:

| Header | Value |
| :--- | :--- |
| `x-forwarded-method` | The method of the original request |
| `x-forwarded-host` | The host of the original request, with the port if the request has one |
| `x-forwarded-uri` | The path and the query of the original request |

If the application sends one of these three headers or the header `ce-rhodamineflow`, the proxy removes it. It also removes the spaces and tabs around the value of each header. The declassifier and the destination do not get these parts.

The destination gets the headers in the order of their names, because many HTTP libraries do not show the original order to the declassifier. Headers with the same name keep their order.

The method, the host, the path, the query, and the other headers of the original request go to the destination. An application can thus put data into them. The declassifier must examine them also, and must refuse a request that has unexpected values.

If the target of a request has a host, the proxy sets the `Host` header to this host. The destination thus gets the same host as the declassifier. The proxy answers with HTTP 400 if the target or the `Host` header has user information, such as `name@host`. It gives the same answer if the scheme of the target is not `http` or `https`.

The destination can see two properties of the request that the declassifier does not see:

* the HTTP version
* the form of the target in HTTP/1.1: a path, a URI with `http://`, or a URI with `https://`

An application can thus send about two bits of data with each request, and the declassifier cannot examine them. If this is too much for your data, use a guard with the action `Deny`.

### Response

| Response | Effect |
| :--- | :--- |
| 2xx | The body replaces the body of the request, and `content-type` and `content-encoding` replace the headers of the request. The other headers have no effect. |
| All other statuses | The declassifier refuses the request. The application gets HTTP 403. |

The application also gets HTTP 403 in these conditions:

* The declassifier does not answer in 30 seconds.
* The body of the request or of the response has more than 4 MiB, or it has trailers.
* The agent did not attest the declassifier.

A declassifier can ask for a smaller change with a response header:

```text
x-rhodamine-declassify: secrecy=128, integrity=64, compartments=CustomerPII PaymentCard
```

All three parts are optional, and a part that is absent asks for the full change. A space separates two compartments. If a value is not valid or a compartment is not in the dictionary, the output is not declassified.

This Go program is a declassifier for the example. It rejects unknown fields, unexpected paths, and values outside the limits:

```go
package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"regexp"
)

var account = regexp.MustCompile(`^[0-9]{8}$`)

type payout struct {
	Account string `json:"account"`
	Amount  uint32 `json:"amount"`
}

func validate(w http.ResponseWriter, r *http.Request) {
	var p payout
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil || d.Decode(new(any)) != io.EOF ||
		r.Header.Get("x-forwarded-uri") != "/v1/payouts" || !account.MatchString(p.Account) || p.Amount > 100000 {
		http.Error(w, "the payout is not valid", http.StatusUnprocessableEntity)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(p); err != nil {
		log.Print(err)
	}
}

func main() {
	http.HandleFunc("POST /validate", validate)
	log.Fatal(http.ListenAndServe(":8080", nil))
}
```

The program writes the output from its own structure and does not copy the input. The headers of the original request still go to the destination. If the destination uses a header, check that header also.

## Approval by a person

If the binding has no `endpoint`, the proxy does not send the request to a declassifier. The application gets this response, and a person or a separate process continues the work:

* the status 428 (Precondition Required)
* the header `x-rhodamine-declassifier-uri` with the API path of the binding, for example `/apis/rhodamine.isochore.github.io/v1alpha1/namespaces/claims-prod/declassifierbindings/payout-validator`
* a problem document with the names of the guards

A process that has the approval can send the data to an attested declassifier in an HTTP request. The response has the label of the output, and this label joins the label of the pod that receives the response.

A [gateway](gateways.md) answers with 428 also if the binding has an endpoint, because it does not send requests to a declassifier.

## Receipts

The node of the declassifier signs a receipt for each operation with its storage key. If the node cannot queue the receipt for the agent, the output is not declassified.

A receipt is an [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md) in a [DSSE envelope](https://github.com/secure-systems-lab/dsse/blob/master/envelope.md). The predicate type is `https://rhodamine.isochore.github.io/attestation/declassification/v1`. It has this data:

* the SHA-256 digests of the input and of the output, but not the data
* the label of the input and the label of the output
* the time, the node, and the epoch of the key
* the workload ID of the source, the binding, and the image digests of the declassifier

The agent sends each receipt over OTLP as a log record. The event name is `rhodamine.declassification.receipt`, and the body is the DSSE envelope in JSON. This occurs only if the agent has an OTLP endpoint. Rhodamine does not keep receipts in the cluster. See [Observability](../operations/observability.md).

> [!IMPORTANT]
> The queue and the export to the collector are in memory. If the agent or the collector fails, a receipt can be lost after the operation. Compare the metric `rhodamine_declassification_receipts_total` with the number of records in your log storage.

### Verify a receipt

Write the body of the log record to a file, and give it to `rhodaminectl`:

```sh
rhodaminectl receipt verify receipt.json
```

The command reads the public key from the `FlowNode` object of the node. The output has this form:

```text
Result:    valid
Time:      2026-01-02T03:04:05Z
Node:      node-a
Source:    spiffe://cluster.local/ns/claims-prod/sa/claims-agent
Binding:   claims-prod/payout-validator
Image:     sha256:8e2a9c4d1f3b5a7c9e0d2f4a6b8c0e1d3f5a7b9c1d3e5f7a9b0c2d4e6f8a0b1c
Input:     sha256:4dbfcd91...  S=192 C={bit0} I=0
Output:    sha256:b702f5d8...  S=192 C={bit0} I=128
```

A compartment has its bit number, because the names can change after the operation. The exit status is not 0 if a check fails. The command checks these properties:

* The signature is valid for the exact bytes of the statement.
* The node and the epoch in the statement are those of the key.
* The time of the operation is in the validity of the key, with a tolerance of 5 seconds.

To compare the digests with data that you have, add the files:

```sh
rhodaminectl receipt verify receipt.json --input request-body.json --result new-body.json
```

### Keep the keys

The `FlowNode` object has the public key only for a limited time. The default is 7 days after the rotation of the key (`keys.storageRetention`). To verify older receipts, save the objects at regular intervals, at least one time in each retention period:

```sh
kubectl get flownode node-a --output yaml > node-a.yaml
rhodaminectl receipt verify receipt.json --key-file node-a.yaml
```

Protect these files against changes. A person who can change the key file can make a different receipt valid.

## Limits

* The redirect operates only for HTTP requests that the proxy can read. For all other traffic, a violation has the result `Deny`. This includes WebSocket and `CONNECT` requests.
* The full body of the request must be in memory before the proxy sends it. A streaming request thus waits for its end.
* A ServiceAccount can have only one binding.
* A receipt shows which program changed the data. It does not show that the change was correct.

## Related documents

* [Labels](../concepts/labels.md)
* [Policies](../concepts/policies.md)
* [Gateways](gateways.md)
* [Security](../operations/security.md)
* [Command reference](../reference/cli.md)
