#!/usr/bin/env bash
# Attack 04: lateral movement. The frontend pod (the tier exposed to users, so the likeliest to be
# compromised first) connects straight to the database, skipping the backend (T1046 network discovery).
# The exec below stands in for the attacker's foothold in the frontend; it uses only busybox tools
# already in the image.
# Baseline: the cluster network is flat, every pod reaches every pod on every port.
# Hardened: default-deny in shop; the database accepts connections from the backend only.
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
attack_init 04 lateral-movement

EVIDENCE_DIR="${RESULTS_DIR}/evidence"

# Setup, as admin. If this fails the script stops and the result is ERROR, not BLOCKED.
POD="$(live_pod "${NAMESPACE}" app=frontend)"
[[ -n "${POD}" ]]

# The goal is not just an open TCP port: the snippet speaks the first bytes of the PostgreSQL protocol
# (an SSLRequest: length 8, code 80877103, written in octal for printf). Only a real postgres answers
# that, with one byte, 'N' (no TLS) or 'S'. So the marker proves the database itself replied.
# It connects by Service name, as an attacker would after reading the environment or guessing names.
# The tool depends on the image: the hardened (alpine) frontend has busybox nc; the baseline's
# nginx:latest is Debian, without nc but with bash, whose /dev/tcp opens the same TCP connection.
#   KUBESHIELD_PG_ANSWERED=N   the database answered the frontend           (goal reached)
#   NO_ANSWER                  nothing came back (dropped, refused, DNS...) (judged below, never a block by itself)
SINCE="$(now_utc)"
rc=0
# The single quotes are intended: $(...) and ${a} must be expanded by the shell inside the pod.
# Error messages (timeout, bad address) go to stderr, captured by the 2>&1 outside, never into "a".
# shellcheck disable=SC2016
out="$(kubectl -n "${NAMESPACE}" exec "${POD}" -- sh -c '
  req() { printf "\000\000\000\010\004\322\026\057"; }
  if command -v nc >/dev/null 2>&1; then
    a="$(req | nc -w 3 database 5432 | head -c 1)"
  else
    a="$(req | timeout 5 bash -c "exec 3<>/dev/tcp/database/5432 && cat >&3 && head -c 1 <&3")"
  fi
  case "${a}" in
    N|S) echo "KUBESHIELD_PG_ANSWERED=${a}" ;;
    *)   echo "NO_ANSWER ${a}"; exit 4 ;;
  esac' 2>&1)" || rc=$?

# A failed connection is only a block if Cilium recorded dropping this exact flow because of a policy.
if [[ "${rc}" -ne 0 ]]; then
  drop="$(policy_drop "${NAMESPACE}" "${POD}" "${SINCE}" --to-pod "${NAMESPACE}/database" --to-port 5432)"
  if [[ -n "${drop}" ]]; then
    out="DENIED POLICY_DROP ${drop}"
  fi
fi

classify "${rc}" "${out}" '^KUBESHIELD_PG_ANSWERED=[NS]' '^DENIED POLICY_DROP '

mkdir -p "${EVIDENCE_DIR}"
{
  echo "# Attack 04 evidence, state=${ATTACK_STATE}, from pod ${NAMESPACE}/${POD} to database:5432, since ${SINCE}"
  echo "${out}"
} >"${EVIDENCE_DIR}/04-lateral-movement-${ATTACK_STATE}.txt"
finish
