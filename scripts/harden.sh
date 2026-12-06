#!/usr/bin/env bash
# Put the cluster in the hardened state: remove the insecure RBAC, apply the hardened overlay,
# then apply every hardening layer in numeric order. Idempotent: safe to run any number of times.
set -euo pipefail

# shellcheck source=common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
require_tools kubectl
guard_context

# 1. Delete the insecure RBAC. Applying new objects does not remove old ones, and cluster-admin
#    bindings left behind would keep attacks 01 and 03 ALLOWED. The insecure overlay labels each of
#    these objects, so one selector finds them all (ignore-not-found makes a second run a no-op).
for kind in clusterrolebindings clusterroles serviceaccounts; do
  kubectl delete "${kind}" --all-namespaces -l "kubeshield.io/insecure=true" --ignore-not-found
done

# 1b. Admission policies BEFORE any workload changes: the gate goes up before anyone walks through it. Every
#     Deployment applied below is then judged by Kyverno in Deny mode (so make harden itself proves the hardened
#     app is admissible), and every new pod gets the default owner label. Applied again, unchanged, by the loop
#     in step 3 with the other layers.
kubectl apply -k "${REPO_ROOT}/hardening/40-admission"
bash "${REPO_ROOT}/scripts/wait-admission.sh"

# 2. Apply the hardened app. kubectl apply compares with what it applied last time, so fields the
#    hardened overlay no longer sets (the shop-admin account, the "privileged" Pod Security label,
#    the state label value "baseline") are removed from the live objects.
kubectl apply -k "${REPO_ROOT}/app/overlays/hardened"

# 3. Hardening layers, in numeric order: hardening/10-rbac, 20-pod-security, ... Only layers that
#    exist yet are applied; each later phase adds a folder and this loop picks it up.
for layer in "${REPO_ROOT}"/hardening/[0-9][0-9]-*/; do
  [[ -f "${layer}kustomization.yaml" ]] || continue
  echo "== applying ${layer#"${REPO_ROOT}"/}"
  kubectl apply -k "${layer}"
done

# 4. The deployments changed ServiceAccount, so new pods are rolling out. Wait for them.
for d in frontend backend database; do
  kubectl -n shop rollout status "deployment/${d}" --timeout=300s
done

# 5. A stored NetworkPolicy is not yet an enforced one: wait until every Cilium agent has rebuilt its pods
#    with the policies of hardening/30-network, so the first attack after make harden meets them.
bash "${REPO_ROOT}/scripts/wait-network.sh"

echo
kubectl -n shop get deployments,pods
