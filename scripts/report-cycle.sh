#!/usr/bin/env bash
# make report: the whole proof from scratch.
#   baseline -> attack -> scan -> harden -> attack -> scan -> docs/report.md
# Each state is scanned while the cluster is in it. Any ERROR, failed switch or failed test stops the cycle.
# The cluster must exist (make up); it is left in the hardened state.
set -euo pipefail

# shellcheck source=common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
require_tools kubectl docker helm python3 kubescape
guard_context
bash "${REPO_ROOT}/scripts/scan.sh" --preflight

RESULTS="${REPO_ROOT}/results"
mkdir -p "${RESULTS}"
# From scratch: remove everything the report is built from, and the report itself, so nothing from an earlier
# run can appear in it. If the cycle fails there is no report, rather than a stale one.
rm -f "${REPO_ROOT}/docs/report.md" \
  "${RESULTS}"/{baseline,hardened}.json "${RESULTS}"/scan-{baseline,hardened}.json \
  "${RESULTS}"/reachability-{baseline,hardened}.txt

step() { printf '\n######## %s\n' "$*"; }

on_failure() {
  local state
  state="$(kubectl get namespace shop -o jsonpath='{.metadata.labels.kubeshield\.io/state}' 2>/dev/null || true)"
  echo "FAIL: make report stopped; the cluster is in state '${state:-unknown}' (make harden hardens it)." >&2
}
trap on_failure ERR

for state in baseline hardened; do
  if [[ "${state}" == baseline ]]; then
    step "1/3 baseline: switch, attack, scan"
    bash "${REPO_ROOT}/scripts/baseline.sh"
  else
    step "2/3 hardened: switch, attack, scan"
    bash "${REPO_ROOT}/scripts/harden.sh"
  fi
  bash "${REPO_ROOT}/attacks/run-all.sh"
  # The reachability test leaves a "stray" pod in shop. It is not part of the app, so it must not be scored.
  kubectl -n shop delete pod stray --ignore-not-found --wait=true
  bash "${REPO_ROOT}/scripts/scan.sh"
  bash "${REPO_ROOT}/tests/reachability.sh" | tee "${RESULTS}/reachability-${state}.txt"
done

step "3/3 report"
python3 -I "${REPO_ROOT}/scripts/report.py"
