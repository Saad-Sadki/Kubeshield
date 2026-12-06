#!/usr/bin/env bash
# Create the kind cluster, install Cilium, wait for everything. Idempotent.
set -euo pipefail

# shellcheck source=common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
require_tools kind kubectl helm

# 1. Create the cluster only if it does not exist yet (makes a second run a no-op).
#    kind-config.yaml mounts cluster/audit-policy.yaml by a path relative to the current
#    directory, so always run from the repo root.
cd "${REPO_ROOT}"
if kind get clusters | grep -qx "${CLUSTER_NAME}"; then
  echo "Cluster '${CLUSTER_NAME}' already exists, skipping creation."
else
  kind create cluster \
    --name "${CLUSTER_NAME}" \
    --image "${KIND_NODE_IMAGE}" \
    --config "${REPO_ROOT}/cluster/kind-config.yaml"
fi

# 2. Guard: from here on we talk to the cluster, so make sure it is the right one.
kubectl config use-context "${KUBE_CONTEXT}" >/dev/null
guard_context

# 3. Install Cilium. "upgrade --install" is idempotent: install the first time, no-op after.
helm repo add cilium "${CILIUM_HELM_REPO}" --force-update >/dev/null
helm upgrade --install cilium cilium/cilium \
  --version "${CILIUM_VERSION}" \
  --namespace kube-system \
  --values "${REPO_ROOT}/cluster/cilium-values.yaml" \
  --wait --timeout 5m

# 4. Nodes stay NotReady until a CNI is running, so this wait proves Cilium works.
kubectl wait --for=condition=Ready nodes --all --timeout=300s
kubectl rollout status daemonset/cilium -n kube-system --timeout=300s

# 5. The listener outside the cluster (attack 05). Started here because it is infrastructure, like
#    the cluster itself; listener.sh is idempotent and prints the listener's IP on the kind network.
echo "Outside listener ${LISTENER_NAME} at $(bash "${REPO_ROOT}/scripts/listener.sh" up):${LISTENER_PORT}"

# 6. The Kyverno admission controller (Phase 5). Installed with the cluster and kept in both states; only
#    its policies belong to the hardened state.
bash "${REPO_ROOT}/scripts/install-kyverno.sh"

echo
kubectl get nodes
kubectl get pods -n kube-system -l k8s-app=cilium
