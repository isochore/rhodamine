# Getting started

In this document, you install Rhodamine in a local cluster and stop a data leak. A pod with an AI agent reads customer data, and after that it cannot send data to the internet. It also cannot start a refund after it reads a web page.

## Requirements

* Linux 5.15 or later on amd64, or Linux 5.18 or later on arm64, with Docker and Buildx. On macOS, install [Lima](https://lima-vm.io) 2. The targets of `make` then use Docker in a [virtual machine](contributing/development.md#virtual-machine), which starts at the first use.
* Go 1.26, `make`, `kubectl`, and Helm

Get the repository, and run all commands in its root directory:

```sh
git clone https://github.com/isochore/rhodamine.git
cd rhodamine
```

## Start a cluster

```sh
make kind-up
export KUBECONFIG=$PWD/_output/kubeconfig
```

The target makes a [kind](https://kind.sigs.k8s.io) cluster with two nodes. It does not change `~/.kube/config`.

```console
$ kubectl get nodes
NAME                    STATUS   ROLES           AGE   VERSION
rhodamine-control-plane   Ready    control-plane   31s   v1.37.0
rhodamine-worker          Ready    <none>          16s   v1.37.0
```

Rhodamine keeps its eBPF programs in the file system `/sys/fs/bpf`. The nodes of kind do not have it, so the target mounts it. If you use your own kind cluster, mount it in each node:

```sh
for node in $(kind get nodes); do
  docker exec "$node" mount -t bpf bpffs /sys/fs/bpf
done
```

## Install Rhodamine

1. Build the images, and copy them to the nodes. The first build takes about 4 minutes with 4 CPUs.

   ```sh
   make kind-load
   ```

2. Build `rhodaminectl`:

   ```sh
   go build -o bin/ ./cmd/rhodaminectl
   ```

3. Install the chart. The images from step 1 have the tag `devel`:

   ```sh
   kubectl create namespace rhodamine-system
   kubectl label namespace rhodamine-system pod-security.kubernetes.io/enforce=privileged
   helm install rhodamine deploy/helm/rhodamine --namespace rhodamine-system --set image.tag=devel --wait
   ```

4. Examine the installation. Each node must have `true` in the column `CONNECTED`:

   ```console
   $ bin/rhodaminectl status
   COMPONENT    READY   IMAGE
   node         2/2     ghcr.io/isochore/rhodamine/agent:devel
   controller   2/2     ghcr.io/isochore/rhodamine/controller:devel

   NODE                    CONNECTED   HOOKS     TASKSCOPE   GENEVE   KERNEL              VERSION   MESSAGE
   rhodamine-control-plane   true        FmodRet   true        false    6.8.0-163-generic   devel     -
   rhodamine-worker          true        FmodRet   true        false    6.8.0-163-generic   devel     -

   POLICY   ACCEPTED   CONFINED   MODE   GRANULARITY   PODS   MESSAGE
   ```

## Start the example

The example has these pods:

| Pod | Namespace | Function |
| :--- | :--- | :--- |
| `customers` | `data` | Gives the customer data |
| `payments` | `finance` | Accepts a refund as a `POST` request |
| `support-agent` | `support` | The AI agent. You run its requests with `kubectl exec`. |

```sh
kubectl create namespace data
kubectl create deployment customers --namespace data --image=busybox:1.37 -- sh -c '
  mkdir /www
  echo "7,Ada Lovelace,ada@example.com" > /www/customers.csv
  exec httpd -f -p 8080 -h /www'
kubectl expose deployment customers --namespace data --port=80 --target-port=8080

kubectl create namespace finance
kubectl create deployment payments --namespace finance --image=busybox:1.37 -- sh -c '
  mkdir -p /www/cgi-bin
  printf "#!/bin/sh\necho Content-Type: text/plain\necho\necho the ledger got \$REQUEST_METHOD\n" > /www/cgi-bin/refunds
  chmod +x /www/cgi-bin/refunds
  exec httpd -f -p 8080 -h /www'
kubectl expose deployment payments --namespace finance --port=80 --target-port=8080

kubectl create namespace support
kubectl run support-agent --namespace support --image=busybox:1.37 --labels=app=support-agent -- sleep infinity
kubectl wait --namespace support --for=condition=Ready pod/support-agent
kubectl rollout status --namespace data deployment/customers
kubectl rollout status --namespace finance deployment/payments
```

No policy selects the agent, so it can read the customer data and then connect to the internet. A prompt injection can use this to send the data away:

```console
$ kubectl exec --namespace support support-agent -- wget -qO- http://customers.data/customers.csv
7,Ada Lovelace,ada@example.com
$ kubectl exec --namespace support support-agent -- wget -qO- http://example.com | grep -o '<title>.*</title>'
<title>Example Domain</title>
```

## Apply a policy

Write this policy to the file `policy.yaml`:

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

* The source `customer-database` gives the agent secrecy 192 when it reads from `customers`.
* The guard `internet` permits a flow to an address outside the cluster if the secrecy is not more than 64.
* The guard `refunds` permits a `POST` request to `payments` if the integrity is 128 or more. Data from outside the cluster has integrity 0 by default.

Apply the policy, and start the agent again. Rhodamine does not know what a pod received before a policy selected it.

```sh
kubectl apply --filename policy.yaml
kubectl wait --namespace support --for=condition=Accepted flowlatticepolicy/support-agent
kubectl delete pod support-agent --namespace support --now
kubectl run support-agent --namespace support --image=busybox:1.37 --labels=app=support-agent -- sleep infinity
kubectl wait --namespace support --for=condition=Ready pod/support-agent
```

The new pod received no data, so its label has secrecy (`S`) 0 and integrity (`I`) 255:

```console
$ bin/rhodaminectl flows --namespace support --labels
NAMESPACE   POD             LABEL            POLICIES
support     support-agent   S=0 C={} I=255   support/support-agent
```

## Read a web page

The agent starts a refund, and then it reads a web page. The page can contain a prompt injection, so Rhodamine stops the next refund. A `GET` request to the same Service still works.

```console
$ kubectl exec --namespace support support-agent -- wget -qO- --post-data customer=7 http://payments.finance/cgi-bin/refunds
the ledger got POST
$ kubectl exec --namespace support support-agent -- wget -qO- http://example.com | grep -o '<title>.*</title>'
<title>Example Domain</title>
$ kubectl exec --namespace support support-agent -- wget -qO- --post-data customer=7 http://payments.finance/cgi-bin/refunds
wget: server returned error: HTTP/1.1 403 Forbidden
command terminated with exit code 1
$ kubectl exec --namespace support support-agent -- wget -qO- http://payments.finance/cgi-bin/refunds
the ledger got GET
$ bin/rhodaminectl flows --namespace support --labels
NAMESPACE   POD             LABEL          POLICIES
support     support-agent   S=0 C={} I=0   support/support-agent
```

## Read the customer data

After the agent reads the customer data, it cannot use the internet. The [wire proxy](concepts/architecture.md#components) refuses the DNS query for the name, because a name can also carry data. The kernel refuses a connection to an address. Requests in the cluster still work.

```console
$ kubectl exec --namespace support support-agent -- wget -qO- http://customers.data/customers.csv
7,Ada Lovelace,ada@example.com
$ kubectl exec --namespace support support-agent -- wget -qO- http://example.com
wget: bad address 'example.com'
command terminated with exit code 1
$ kubectl exec --namespace support support-agent -- wget -qO- http://203.0.113.7
wget: can't connect to remote host (203.0.113.7): Operation not permitted
command terminated with exit code 1
$ kubectl exec --namespace support support-agent -- wget -qO- http://payments.finance/cgi-bin/refunds
the ledger got GET
$ bin/rhodaminectl flows --namespace support --labels
NAMESPACE   POD             LABEL            POLICIES
support     support-agent   S=192 C={} I=0   support/support-agent
```

The events show each change of the label and each flow that Rhodamine stopped, with the name of the source or the guard. This output has only one of the DNS queries. `wget` repeats a query, and also tries the search domains of the pod.

```console
$ bin/rhodaminectl flows --namespace support
TIME           NODE             POD                     EVENT          DESTINATION        REQUEST   LABEL            RULES                                     REASON
06:18:09.464   rhodamine-worker   support/support-agent   LABEL_CHANGE   104.20.23.154:80   -         S=0 C={} I=0     external                                  -
06:18:09.543   rhodamine-worker   support/support-agent   VIOLATION      payments.finance   POST      S=0 C={} I=0     support/support-agent/refunds             -
06:18:09.846   rhodamine-worker   support/support-agent   LABEL_CHANGE   10.96.32.31:80     -         S=192 C={} I=0   support/support-agent/customer-database   -
06:18:09.988   rhodamine-worker   support/support-agent   VIOLATION      example.com        -         S=192 C={} I=0   support/support-agent/internet            -
06:18:10.113   rhodamine-worker   support/support-agent   VIOLATION      203.0.113.7:80     -         S=192 C={} I=0   support/support-agent/internet            -
```

## Remove the cluster

`helm uninstall` removes the eBPF programs from the nodes, and all guards stop. `make kind-down` deletes the cluster and its kubeconfig:

```sh
helm uninstall rhodamine --namespace rhodamine-system
make kind-down
```

## Next steps

* [Labels](concepts/labels.md) describes secrecy, integrity, and compartments.
* [Policies](concepts/policies.md) describes sources, guards, and the mode `Audit`, which reports a flow and does not stop it.
* [Installation](installation.md) has the steps for your own cluster.
* [Limits](limits.md) lists what Rhodamine does not stop.
