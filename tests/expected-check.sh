#!/usr/bin/env bash
# Phase 6 test: actual results against the contract in tests/expected.json.
#   1. the committed proof (results/<state>.json, the input of docs/report.md) satisfies the contract
#   2. LIVE: the whole attack suite, run now against the current state, satisfies it too
# The live run writes to a temporary file, so testing never rewrites the committed results.
set -euo pipefail

# shellcheck source=../scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../scripts/common.sh"
require_tools kubectl docker python3
guard_context

committed=()
for state in baseline hardened; do
  if [[ -f "${REPO_ROOT}/results/${state}.json" ]]; then
    committed+=("${REPO_ROOT}/results/${state}.json")
  fi
done
if [[ ${#committed[@]} -gt 0 ]]; then
  python3 -I "${REPO_ROOT}/scripts/report.py" check "${committed[@]}"
else
  echo "note: no results/<state>.json yet (make report creates them); checking the live run only"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT
bash "${REPO_ROOT}/attacks/run-all.sh" "${tmp}/run.json"
python3 -I "${REPO_ROOT}/scripts/report.py" check "${tmp}/run.json"
