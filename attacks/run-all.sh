#!/usr/bin/env bash
# Run every attack against the current state and write results/<state>.json (or the file given as $1):
# one record per attack with its verdict, evidence and the matching API audit log entry.
# Exits non-zero if any attack is ERROR, produced no result, or left no audit entry. ALLOWED or BLOCKED are
# both fine here: whether the verdicts are the RIGHT ones is the contract's job (scripts/report.py check).
set -euo pipefail

# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_tools kubectl docker python3
guard_context

STATE="$(current_state)"
OUT="${1:-${RESULTS_DIR}/${STATE}.json}"
EXPECTED="${REPO_ROOT}/tests/expected.json"
NODE="${CLUSTER_NAME}-control-plane"

mkdir -p "$(dirname "${OUT}")"
rm -f "${OUT}"   # a run that dies halfway must not leave an older run's file looking current

tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT
# The attack scripts append their result here as well as to results/<state>.jsonl (see record_result).
export RUN_LOG="${tmp}/run.jsonl"
: >"${RUN_LOG}"

# The list of attacks comes from the contract, so a deleted script cannot silently shrink the suite...
IDS="$(python3 -I "${REPO_ROOT}/scripts/report.py" ids)"
# ...and a new script with no contract entry is refused rather than silently skipped.
for script in "${REPO_ROOT}"/attacks/[0-9][0-9]-*.sh; do
  id="$(basename "${script}")"
  id="${id%%-*}"
  grep -qx "${id}" <<<"${IDS}" || { echo "ABORT: ${script} has no entry in tests/expected.json" >&2; exit 1; }
done

echo "== attack suite, state=${STATE}"
for id in ${IDS}; do
  scripts=("${REPO_ROOT}/attacks/${id}-"*.sh)
  if [[ ${#scripts[@]} -ne 1 || ! -f "${scripts[0]}" ]]; then
    echo "attack ${id}: expected exactly one script attacks/${id}-*.sh" >&2
    continue   # no result gets recorded, so the assembly below reports it as ERROR
  fi
  name="$(basename "${scripts[0]}" .sh)"
  # A failing attack must not stop the suite: every attack is tried, then the run fails as a whole.
  # Each script prints one word on stdout; its long detail line (stderr) is only shown when it is ERROR.
  verdict="$(bash "${scripts[0]}" 2>"${tmp}/stderr")" || true
  printf '%-28s %s\n' "${name}" "${verdict:-ERROR}"
  [[ "${verdict}" == ALLOWED || "${verdict}" == BLOCKED ]] || cat "${tmp}/stderr" >&2
done

# Collect the audit evidence now: Kyverno's traffic fills the 50 MB log within hours and it rotates away
# (decision 009). "audit*.log" matches the current file and any rotated ones; the rotated names sort first.
status=0
for attempt in 1 2 3; do
  status=0
  docker exec "${NODE}" sh -c 'cat /var/log/kubernetes/audit/audit*.log' \
    | python3 -I "${REPO_ROOT}/scripts/audit_evidence.py" \
      --state "${STATE}" --records "${RUN_LOG}" --expected "${EXPECTED}" --out "${OUT}" 2>"${tmp}/problems" \
    || status=$?
  [[ "${status}" -eq 3 ]] || break   # 3 = only audit entries missing: the log may not be flushed yet
  sleep $((attempt * 2))
done
cat "${tmp}/problems" >&2

if [[ "${status}" -ne 0 ]]; then
  echo "FAIL: attack suite, state=${STATE}: the run is incomplete or has errors (${OUT})" >&2
  exit 1
fi
echo "PASS: every attack has a verdict and an audit entry (${OUT#"${REPO_ROOT}"/})"
