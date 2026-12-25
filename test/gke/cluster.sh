#!/usr/bin/env bash
# Creates and deletes a private GKE environment for the end-to-end tests.
# Nothing gets a public endpoint: the API server is reachable only through an
# IAP tunnel to a bastion VM that has no external IP address.
set -euo pipefail

: "${PROJECT:?set PROJECT to the GCP project ID}"
REGION=${REGION:-asia-northeast1}
ZONE=${ZONE:-${REGION}-b}
NAME=${NAME:-rhodamine-e2e}
CHANNEL=${CHANNEL:-regular}
MASTER_CIDR=${MASTER_CIDR:-172.30.0.0/28}
TUNNEL_PORT=${TUNNEL_PORT:-18443}
STATE=${STATE:-${XDG_STATE_HOME:-$HOME/.local/state}/rhodamine/gke}
export KUBECONFIG=$STATE/kubeconfig
export CLOUDSDK_CORE_PROJECT=$PROJECT CLOUDSDK_CORE_DISABLE_PROMPTS=1

exists() { "$@" >/dev/null 2>&1; }

up() {
  mkdir -p "$STATE"
  exists gcloud compute networks describe "$NAME" ||
    gcloud compute networks create "$NAME" --subnet-mode=custom
  exists gcloud compute networks subnets describe "$NAME" --region="$REGION" ||
    gcloud compute networks subnets create "$NAME" --network="$NAME" --region="$REGION" \
      --range=10.40.0.0/20 --secondary-range=pods=10.44.0.0/16,services=10.45.0.0/20 \
      --enable-private-ip-google-access
  exists gcloud compute firewall-rules describe "$NAME-iap-ssh" ||
    gcloud compute firewall-rules create "$NAME-iap-ssh" --network="$NAME" \
      --source-ranges=35.235.240.0/20 --allow=tcp:22 --target-tags="$NAME-bastion"
  exists gcloud compute routers describe "$NAME" --region="$REGION" ||
    gcloud compute routers create "$NAME" --network="$NAME" --region="$REGION"
  exists gcloud compute routers nats describe "$NAME" --router="$NAME" --region="$REGION" ||
    gcloud compute routers nats create "$NAME" --router="$NAME" --region="$REGION" \
      --auto-allocate-nat-external-ips --nat-all-subnet-ip-ranges
  exists gcloud artifacts repositories describe "$NAME" --location="$REGION" ||
    gcloud artifacts repositories create "$NAME" --location="$REGION" --repository-format=docker
  # The nodes use the default service account, which can have no role in the project.
  gcloud artifacts repositories add-iam-policy-binding "$NAME" --location="$REGION" \
    --member="serviceAccount:$(gcloud projects describe "$PROJECT" --format='value(projectNumber)')-compute@developer.gserviceaccount.com" \
    --role=roles/artifactregistry.reader >/dev/null

  exists gcloud compute instances describe "$NAME-bastion" --zone="$ZONE" ||
    gcloud compute instances create "$NAME-bastion" --zone="$ZONE" --machine-type=e2-micro \
      --subnet="$NAME" --no-address --tags="$NAME-bastion" --no-service-account --no-scopes \
      --image-family=debian-12 --image-project=debian-cloud --shielded-secure-boot \
      --metadata=enable-oslogin=TRUE
  exists gcloud container clusters describe "$NAME" --zone="$ZONE" ||
    gcloud container clusters create "$NAME" --zone="$ZONE" --release-channel="$CHANNEL" \
      --network="$NAME" --subnetwork="$NAME" --enable-ip-alias \
      --cluster-secondary-range-name=pods --services-secondary-range-name=services \
      --enable-private-nodes --enable-private-endpoint --master-ipv4-cidr="$MASTER_CIDR" \
      --enable-master-authorized-networks --master-authorized-networks=10.40.0.0/20 \
      --enable-dataplane-v2 --workload-pool="$PROJECT.svc.id.goog" \
      --machine-type=e2-standard-4 --num-nodes=2 --disk-size=50 --spot
  exists gcloud container node-pools describe arm64 --cluster="$NAME" --zone="$ZONE" ||
    gcloud container node-pools create arm64 --cluster="$NAME" --zone="$ZONE" \
      --machine-type=c4a-standard-4 --num-nodes=1 --disk-size=50 --disk-type=hyperdisk-balanced --spot
  gcloud container clusters get-credentials "$NAME" --zone="$ZONE" --internal-ip
  kubectl config set-cluster "$(kubectl config view --minify -o jsonpath='{.clusters[0].name}')" \
    --server="https://127.0.0.1:$TUNNEL_PORT" --tls-server-name=kubernetes.default >/dev/null
  echo "export KUBECONFIG=$KUBECONFIG"
}

# Runs in the foreground. The SSH session goes through IAP and listens on
# loopback only.
tunnel() {
  local endpoint
  endpoint=$(gcloud container clusters describe "$NAME" --zone="$ZONE" \
    --format='value(privateClusterConfig.privateEndpoint)')
  exec gcloud compute ssh "$NAME-bastion" --zone="$ZONE" --tunnel-through-iap -- \
    -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 \
    -L "127.0.0.1:$TUNNEL_PORT:$endpoint:443"
}

down() {
  local failed=0
  del() { gcloud "$@" --quiet || failed=1; }
  exists gcloud container clusters describe "$NAME" --zone="$ZONE" &&
    del container clusters delete "$NAME" --zone="$ZONE"
  exists gcloud compute instances describe "$NAME-bastion" --zone="$ZONE" &&
    del compute instances delete "$NAME-bastion" --zone="$ZONE"
  exists gcloud artifacts repositories describe "$NAME" --location="$REGION" &&
    del artifacts repositories delete "$NAME" --location="$REGION"
  exists gcloud compute routers describe "$NAME" --region="$REGION" &&
    del compute routers delete "$NAME" --region="$REGION"
  exists gcloud compute firewall-rules describe "$NAME-iap-ssh" &&
    del compute firewall-rules delete "$NAME-iap-ssh"
  exists gcloud compute networks subnets describe "$NAME" --region="$REGION" &&
    del compute networks subnets delete "$NAME" --region="$REGION"
  exists gcloud compute networks describe "$NAME" &&
    del compute networks delete "$NAME"
  rm -rf "$STATE"
  return "$failed"
}

case "${1:-}" in
  up | tunnel | down) "$1" ;;
  *) echo "usage: PROJECT=<id> $0 up|tunnel|down" >&2; exit 2 ;;
esac
