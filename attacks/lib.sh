#!/usr/bin/env bash
# Shared helpers for the attack scripts. Source this file; do not run it.
# shellcheck shell=bash
#
# The one rule that matters: a test that fails for the wrong reason must never count as a block.
#   ALLOWED  the command succeeded AND its goal marker appeared in the output
#   BLOCKED  the command failed AND the output shows a denial by a control (a pattern the attack
#            script supplies, and which must name the attacking identity or the control)
#   ERROR    everything else: timeout, NotFound, typo, missing tool, success without the marker
# ERROR makes the script exit non-zero, so a broken attack fails the run instead of looking safe.

# shellcheck source=../scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../scripts/common.sh"

RESULTS_DIR="${REPO_ROOT}/results"
NAMESPACE=shop

VERDICT=""
EVIDENCE=""
ATTACK_ID=""
ATTACK_NAME=""
ATTACK_STATE=""
ATTACK_STARTED=""   # when the attack began; with the finish time it bounds the audit log search
ATTACK_RECORDED=0
ATTACK_CLEANUP=""   # name of a function the attack script defines; run on every exit
ERR_LINE=""

# The namespace label kubeshield.io/state is set by the overlays (baseline or hardened), so every
# result is stamped with the state the cluster is really in, not the state someone remembers.
current_state() {
  local state
  state="$(kubectl get namespace "${NAMESPACE}" -o jsonpath='{.metadata.labels.kubeshield\.io/state}')"
  case "${state}" in
    baseline | hardened) echo "${state}" ;;
    *) echo "ABORT: namespace ${NAMESPACE} has state label '${state}'; run make baseline or make harden." >&2
       return 1 ;;
  esac
}

# classify RC OUTPUT GOAL_REGEX BLOCK_REGEX
# Sets VERDICT and EVIDENCE. Regexes are extended regular expressions.
classify() {
  local rc="$1" out="$2" goal="$3" block="$4" line
  if [[ "${rc}" -eq 0 ]]; then
    if [[ "${out}" =~ ${goal} ]]; then
      VERDICT=ALLOWED
      EVIDENCE="goal reached: ${BASH_REMATCH[0]}"
    else
      VERDICT=ERROR
      EVIDENCE="command succeeded but the goal marker was not seen: ${out:0:300}"
    fi
  else
    line="$(grep -E -m1 -- "${block}" <<<"${out}" || true)"
    if [[ -n "${line}" ]]; then
      VERDICT=BLOCKED
      EVIDENCE="${line:0:500}"
    else
      VERDICT=ERROR
      EVIDENCE="command failed (exit ${rc}) without a recognised denial: ${out:0:300}"
    fi
  fi
}

# forbidden_regex IDENTITY: an API server denial that names the identity that was refused.
# Every RBAC denial contains `is forbidden: User "<identity>" cannot ...`, whichever kubectl command
# wraps it ("Error from server (Forbidden): ..." for exec, "error: failed to create ..." for create).
# Matching the identity is what separates "RBAC refused dev-user" from any other Forbidden
# (for example a failure in our own setup step running as admin).
forbidden_regex() {
  printf '%s' "is forbidden: User \"${1//./\.}\" cannot"
}

# now_utc: a timestamp for "the attempt started here", in the RFC 3339 form `hubble observe --since` takes.
now_utc() {
  date -u +%Y-%m-%dT%H:%M:%SZ
}

# policy_drop NAMESPACE POD SINCE [HUBBLE FILTERS...]
# A network control gives no "Forbidden" message: a dropped packet just looks like a timeout, and a
# timeout is never counted as a block. So a network attack may only report BLOCKED if Cilium itself
# recorded the drop. This asks Hubble, on the agent of the node that runs POD (egress is enforced at
# the source), for a flow from POD since SINCE that a policy dropped, narrowed by the extra filters
# (for example --to-pod shop/database --to-port 5432). Prints the first such flow, or nothing.
policy_drop() {
  local ns="$1" pod="$2" since="$3" node agent
  shift 3
  node="$(kubectl -n "${ns}" get pod "${pod}" -o jsonpath='{.spec.nodeName}')"
  agent="$(kubectl -n kube-system get pod -l k8s-app=cilium --field-selector "spec.nodeName=${node}" \
    -o jsonpath='{.items[0].metadata.name}')"
  # grep -m1 stops reading early, which can fail the pipeline; || true keeps "no match" an empty answer.
  kubectl -n kube-system exec "${agent}" -c cilium-agent -- hubble observe --since "${since}" \
    --from-pod "${ns}/${pod}" --verdict DROPPED -o compact "$@" 2>&1 \
    | grep -m1 -F 'Policy denied DROPPED' || true
}

# Append one JSON line to results/<state>.jsonl (the history of every run), and also to RUN_LOG when
# attacks/run-all.sh set it (the records of this run only). The JSON is built by python so that quotes
# and newlines in the evidence cannot produce invalid JSON.
record_result() {
  local line
  mkdir -p "${RESULTS_DIR}"
  line="$(python3 -I -c '
import json, sys, datetime
attack, name, state, result, evidence, started = sys.argv[1:7]
print(json.dumps({
    "attack": attack, "name": name, "state": state, "result": result, "evidence": evidence,
    "started": started,
    "time": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
}))
' "${ATTACK_ID}" "${ATTACK_NAME}" "${ATTACK_STATE}" "${VERDICT}" "${EVIDENCE}" "${ATTACK_STARTED}")"
  printf '%s\n' "${line}" >>"${RESULTS_DIR}/${ATTACK_STATE}.jsonl"
  if [[ -n "${RUN_LOG:-}" ]]; then
    printf '%s\n' "${line}" >>"${RUN_LOG}"
  fi
}

# finish: record the verdict, print it, and exit. stdout gets exactly one line; details go to stderr.
finish() {
  record_result
  ATTACK_RECORDED=1
  echo "[${ATTACK_ID} ${ATTACK_NAME}] state=${ATTACK_STATE} ${VERDICT}: ${EVIDENCE}" >&2
  echo "${VERDICT}"
  [[ "${VERDICT}" != ERROR ]] || exit 1
  exit 0
}

# Runs on every exit. If the script ended without reaching finish (a command failed under set -e,
# a tool is missing, ...) the attempt is recorded as ERROR, never as BLOCKED.
on_exit() {
  local code="$1"
  if [[ -n "${ATTACK_CLEANUP}" ]]; then
    "${ATTACK_CLEANUP}" || true
  fi
  if [[ "${ATTACK_RECORDED}" -eq 0 ]]; then
    VERDICT=ERROR
    EVIDENCE="script stopped before a verdict (exit ${code}, line ${ERR_LINE:-unknown})"
    ATTACK_RECORDED=1
    if [[ -n "${ATTACK_STATE}" ]]; then
      record_result || true
    fi
    echo "[${ATTACK_ID} ${ATTACK_NAME}] ${VERDICT}: ${EVIDENCE}" >&2
    echo "ERROR"
    exit 1
  fi
}

# attack_init ID NAME: first call in every attack script. Guard, tools, state, exit handling.
attack_init() {
  ATTACK_ID="$1"
  ATTACK_NAME="$2"
  ATTACK_STARTED="$(now_utc)"
  set -o errtrace
  trap 'ERR_LINE=${LINENO}' ERR
  trap 'on_exit $?' EXIT
  require_tools kubectl python3
  guard_context
  ATTACK_STATE="$(current_state)"
}
