#!/usr/bin/env bash
# Phase 4 acceptance test: the reachability test passes when hardened, and FAILS when any one network
# policy is removed. For each policy of hardening/30-network, in turn:
#   1. delete it, wait until Cilium enforces the removal (scripts/wait-network.sh)
#   2. run tests/reachability.sh: it must FAIL, and the cells it reports are what that policy protects
#   3. restore the layer, wait, run tests/reachability.sh: it must PASS again
# A policy whose removal goes unnoticed is either useless or the test is blind; both fail this script.
# The layer is restored on every exit (trap), so an interrupted run never leaves the cluster weakened.
set -euo pipefail

# shellcheck source=../scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../scripts/common.sh"
require_tools kubectl
guard_context

STATE="$(kubectl get namespace shop -o jsonpath='{.metadata.labels.kubeshield\.io/state}')"
if [[ "${STATE}" != hardened ]]; then
  echo "ABORT: state is '${STATE}'; the drift test needs the hardened state (make harden)." >&2
  exit 1
fi

LAYER="${REPO_ROOT}/hardening/30-network"
restore() {
  kubectl apply -k "${LAYER}" >/dev/null
  bash "${REPO_ROOT}/scripts/wait-network.sh" >/dev/null
}
trap restore EXIT

# One attempt per matrix run: here a mismatch is the expected outcome, not a propagation delay to retry
# (wait-network.sh already made sure the change is enforced before measuring).
reach() { REACH_ATTEMPTS=1 bash "${REPO_ROOT}/tests/reachability.sh" 2>&1; }

echo "== hardened, every policy in place"
restore
if ! out="$(reach)"; then
  echo "${out}" >&2
  echo "FAIL: the matrix does not pass with every policy in place" >&2
  exit 1
fi
tail -1 <<<"${out}"

POLICIES="$(kubectl get networkpolicies,ciliumnetworkpolicies -n shop -l kubeshield.io/hardening=true -o name)"
fail=0
summary=()
for p in ${POLICIES}; do
  echo
  echo "== removing ${p}"
  kubectl -n shop delete "${p}" >/dev/null
  bash "${REPO_ROOT}/scripts/wait-network.sh" >/dev/null
  rc=0
  out="$(reach)" || rc=$?
  cells="$(grep -E '^FAIL: hardened: ' <<<"${out}" | sed -E 's/^FAIL: hardened: //; s/, expected .*//' | sort | paste -sd ';' - || true)"
  if [[ "${rc}" -ne 0 && -n "${cells}" ]]; then
    echo "ok:   reachability FAILS without ${p}: ${cells//;/; }"
    summary+=("${p#*/}|${cells//;/; }")
  else
    echo "FAIL: reachability still passes without ${p}" >&2
    summary+=("${p#*/}|NOTHING CHANGED")
    fail=1
  fi

  restore
  if reach | tail -1 | grep -q '^PASS'; then
    echo "ok:   restored, reachability passes again"
  else
    echo "FAIL: reachability does not pass after restoring ${p}" >&2
    fail=1
  fi
done

echo
echo "Policy removed -> cells that changed (what the policy protects)"
for line in "${summary[@]}"; do
  printf '  %-20s %s\n' "${line%%|*}" "${line#*|}"
done
echo
if [[ "${fail}" -ne 0 ]]; then
  echo "FAIL: network drift test" >&2
  exit 1
fi
echo "PASS: removing any one of the $(wc -w <<<"${POLICIES}") network policies makes the reachability test fail"
