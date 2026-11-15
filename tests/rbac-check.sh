#!/usr/bin/env bash
# Phase 2 test: the RBAC the cluster actually enforces matches what the current state promises.
# baseline: the sloppy permissions exist (otherwise the attacks prove nothing).
# hardened: dev-user and the workload accounts hold none of the three dangerous powers.
set -euo pipefail

# shellcheck source=../scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../scripts/common.sh"
require_tools kubectl
guard_context

STATE="$(kubectl get namespace shop -o jsonpath='{.metadata.labels.kubeshield\.io/state}')"
fail=0

# expect ANSWER IDENTITY DESCRIPTION CAN-I-ARGS...
expect() {
  local want="$1" sa="$2" what="$3" got
  shift 3
  got="$(kubectl auth can-i "$@" --as="system:serviceaccount:shop:${sa}" 2>/dev/null || true)"
  if [[ "${got}" == "${want}" ]]; then
    echo "ok:   ${STATE}: ${sa} ${what} = ${got}"
  else
    echo "FAIL: ${STATE}: ${sa} ${what}: expected ${want}, got ${got}" >&2
    fail=1
  fi
}

case "${STATE}" in
  baseline)
    expect yes dev-user "exec into pods" create pods --subresource=exec -n shop
    expect yes dev-user "create clusterrolebindings" create clusterrolebindings
    expect yes shop-admin "read Secrets everywhere" get secrets --all-namespaces
    ;;
  hardened)
    for sa in dev-user frontend backend database default; do
      expect no "${sa}" "read Secrets everywhere" get secrets --all-namespaces
      expect no "${sa}" "read Secrets in shop" get secrets -n shop
      expect no "${sa}" "exec into pods" create pods --subresource=exec -n shop
      expect no "${sa}" "create clusterrolebindings" create clusterrolebindings
      expect no "${sa}" "create rolebindings" create rolebindings -n shop
    done
    expect yes dev-user "list pods (read-only role works)" list pods -n shop
    expect yes backend "read its own ConfigMap" get configmaps/backend-config -n shop
    # The old accounts must be gone, not merely unused.
    if kubectl get clusterrolebinding shop-admin-cluster-admin >/dev/null 2>&1; then
      echo "FAIL: hardened: clusterrolebinding shop-admin-cluster-admin still exists" >&2
      fail=1
    fi
    ;;
  *)
    echo "FAIL: unknown state '${STATE}'" >&2
    fail=1
    ;;
esac

exit "${fail}"
