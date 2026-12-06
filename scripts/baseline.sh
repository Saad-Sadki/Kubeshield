#!/usr/bin/env bash
# Put the cluster in the insecure baseline state: remove hardening, apply the insecure overlay.
# Idempotent: safe to run any number of times.
set -euo pipefail

# shellcheck source=common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
require_tools kubectl
guard_context

# 1. Remove hardening. Every hardening resource carries this label (added in Phases 2 to 5),
#    so one label selector removes a whole layer. Nothing matches yet, which is fine:
#    --ignore-not-found makes an empty result a success.
#    Resource kinds are added to this list as each layer is built.
HARDENING_LABEL="kubeshield.io/hardening=true"
for kind in networkpolicies ciliumnetworkpolicies rolebindings roles serviceaccounts; do
  kubectl delete "${kind}" --all-namespaces -l "${HARDENING_LABEL}" --ignore-not-found
done
for kind in clusterrolebindings clusterroles; do
  kubectl delete "${kind}" -l "${HARDENING_LABEL}" --ignore-not-found
done
# Phase 5: the Kyverno policies and the exception. The Kyverno controller itself stays installed (it is not a
# hardening object and has no hardening label); only what it enforces goes.
kubectl delete policyexceptions.policies.kyverno.io --all-namespaces -l "${HARDENING_LABEL}" --ignore-not-found
for kind in validatingpolicies.policies.kyverno.io mutatingpolicies.policies.kyverno.io; do
  kubectl delete "${kind}" -l "${HARDENING_LABEL}" --ignore-not-found
done
# Kyverno must have STOPPED enforcing before the insecure overlay arrives, or its "latest" images are refused.
bash "${REPO_ROOT}/scripts/wait-admission.sh"

# 2. Apply the insecure overlay (base app plus the flaws).
kubectl apply -k "${REPO_ROOT}/app/overlays/insecure"

# 3. Wait until all three workloads are up.
for d in frontend backend database; do
  kubectl -n shop rollout status "deployment/${d}" --timeout=300s
done

# 4. Deleted policies keep being enforced until each Cilium agent catches up; wait for the flat network.
bash "${REPO_ROOT}/scripts/wait-network.sh"

echo
kubectl -n shop get deployments,pods
