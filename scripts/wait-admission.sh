#!/usr/bin/env bash
# Wait until Kyverno's admission behaviour matches the policies stored in the API server.
#
# Why: like a NetworkPolicy (scripts/wait-network.sh), a stored policy is not yet an enforced one. Kyverno's
# admission controller learns about a new or deleted policy through a watch and then updates its webhooks, so
# for a moment after `kubectl apply` or `kubectl delete` requests are still judged by the old rules. make
# baseline would then have its insecure Deployments refused, and an attack run straight after make harden could
# meet no policy at all.
#
# How: ask the API server itself, with two server-side dry-runs in namespace default (they go through the whole
# admission chain, webhooks included, but nothing is stored). Not namespace shop: on a fresh cluster make baseline
# and make harden call this before shop exists. The policies cover default like shop (only system namespaces are
# excluded).
#   good  a pod that passes every policy, pinned image      hardened: accepted AND labelled by the mutation
#                                                           baseline: accepted, no owner label
#   bad   the same pod with the image tag "latest"          hardened: refused by disallow-latest-tag
#                                                           baseline: accepted
# Both pods pass Pod Security "restricted", so only Kyverno can tell the two states apart.
set -euo pipefail

# shellcheck source=common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
require_tools kubectl python3
guard_context

if ! kubectl get crd validatingpolicies.policies.kyverno.io >/dev/null 2>&1; then
  echo "ABORT: Kyverno is not installed (run make up, or scripts/install-kyverno.sh)." >&2
  exit 1
fi

# Enforcing if any policy of the hardening layer is stored; then each must also report ready.
policies="$(kubectl get validatingpolicies,mutatingpolicies -l kubeshield.io/hardening=true -o name)"
if [[ -n "${policies}" ]]; then
  want=enforcing
  # shellcheck disable=SC2086 # one argument per policy
  kubectl wait --for=jsonpath='{.status.conditionStatus.ready}'=true --timeout=120s ${policies} >/dev/null
else
  want=open
fi

probe() { # IMAGE -> prints the server's answer (the created object as JSON, or the error)
  kubectl create --dry-run=server -o json -f - 2>&1 <<EOF || true
apiVersion: v1
kind: Pod
metadata:
  name: kubeshield-admission-probe
  namespace: default
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65534
    runAsGroup: 65534
    seccompProfile: {type: RuntimeDefault}
  containers:
    - name: probe
      image: $1
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: {drop: ["ALL"]}
      resources:
        limits: {cpu: 10m, memory: 16Mi}
EOF
}

# What the two answers say: "<good>|<bad>", each one of labelled, unlabelled, denied-latest, other.
judge() {
  local good bad
  good="$(probe "${IMAGE_PROBE}")"
  bad="$(probe "${IMAGE_PROBE%%:*}:latest")"
  python3 -I -c '
import json, sys
def verdict(answer):
    if "denied the request" in answer and "disallow-latest-tag" in answer:
        return "denied-latest"
    try:
        labels = json.loads(answer)["metadata"].get("labels", {})
    except ValueError:
        return "other"
    return "labelled" if labels.get("kubeshield.io/owner") == "default" else "unlabelled"
print(verdict(sys.argv[1]) + "|" + verdict(sys.argv[2]))
' "${good}" "${bad}"
}

case "${want}" in
  enforcing) expected="labelled|denied-latest" ;;
  open) expected="unlabelled|unlabelled" ;;
esac

got=""
for _ in $(seq 1 60); do
  got="$(judge)"
  if [[ "${got}" == "${expected}" ]]; then
    echo "kyverno: admission ${want} (probe answers: ${got})"
    exit 0
  fi
  sleep 2
done
echo "FAIL: after 2 minutes Kyverno admission is not ${want}: wanted ${expected}, got ${got}" >&2
exit 1
