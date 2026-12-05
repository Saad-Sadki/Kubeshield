#!/usr/bin/env bash
# Phase 4 test: who can open a connection to whom. Prints the source-by-destination matrix for the
# current state and fails if any cell differs from the contract below.
#   baseline: every tested cell is open (the flat default network; otherwise the attacks prove nothing)
#   hardened: only the app's own path is open: client -> frontend -> backend -> database, plus DNS for
#             every shop pod and the API server for the backend (its RBAC 403 in attack 01 needs it)
# "open" means a TCP handshake completed (or, for dns, a name resolved). "closed" means it did not, for
# any reason. A closed cell alone cannot tell a policy drop from a dead server; that is why the baseline
# run must show every cell open first (every server answers), and tests/network-drift.sh proves each
# cell closes BECAUSE of a policy (removing that policy reopens it). Attacks 04 and 05 go further and
# require Hubble's "Policy denied" record before they say BLOCKED.
#
# REACH_ATTEMPTS (default 3): a policy change takes a moment to reach every Cilium agent, so a mismatch
# is retried a few seconds later before it counts. A real drift persists and still fails.
set -euo pipefail

# shellcheck source=../scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../scripts/common.sh"
require_tools kubectl docker
guard_context

ATTEMPTS="${REACH_ATTEMPTS:-3}"
SOURCES=(client frontend backend database)
DESTS=(frontend backend database stray dns api outside)

# The contract. A cell missing from a map is not tested ("-"): a pod talking to itself, and the client's
# own egress, which belongs to its namespace and not to shop's policy.
declare -A HARDENED=(
  [client,frontend]=open    [client,backend]=closed   [client,database]=closed  [client,stray]=closed
  [frontend,backend]=open   [frontend,database]=closed [frontend,stray]=closed  [frontend,dns]=open
  [frontend,api]=closed     [frontend,outside]=closed
  [backend,frontend]=closed [backend,database]=open   [backend,stray]=closed    [backend,dns]=open
  [backend,api]=open        [backend,outside]=closed
  [database,frontend]=closed [database,backend]=closed [database,stray]=closed  [database,dns]=open
  [database,api]=closed     [database,outside]=closed
)
declare -A EXPECTED=()
STATE="$(kubectl get namespace shop -o jsonpath='{.metadata.labels.kubeshield\.io/state}')"
for cell in "${!HARDENED[@]}"; do
  case "${STATE}" in
    hardened) EXPECTED[${cell}]="${HARDENED[${cell}]}" ;;
    baseline) EXPECTED[${cell}]=open ;;
    *) echo "FAIL: unknown state '${STATE}' on namespace shop" >&2; exit 1 ;;
  esac
done

# 1. Fixtures: the client and the stray pod (idempotent), and the listener outside the cluster.
kubectl apply -f "${REPO_ROOT}/tests/fixtures/reachability.yaml" >/dev/null
kubectl -n client wait --for=condition=Ready pod/client --timeout=120s >/dev/null
kubectl -n shop wait --for=condition=Ready pod/stray --timeout=120s >/dev/null
LISTENER_IP="$(bash "${REPO_ROOT}/scripts/listener.sh" up)"

# 2. Where each destination is. Services by ClusterIP (Cilium translates it to the pod before applying
#    policy, see docs/decisions/006), the stray pod by pod IP (it has no Service), DNS by a name.
svc_ip() { kubectl -n "$1" get svc "$2" -o jsonpath='{.spec.clusterIP}'; }
declare -A TARGET=(
  [frontend]="$(svc_ip shop frontend):80"
  [backend]="$(svc_ip shop backend):8080"
  [database]="$(svc_ip shop database):5432"
  [stray]="$(kubectl -n shop get pod stray -o jsonpath='{.status.podIP}'):8080"
  [dns]="kubernetes.default.svc.cluster.local"
  [api]="$(svc_ip default kubernetes):443"
  [outside]="${LISTENER_IP}:${LISTENER_PORT}"
)
declare -A SOURCE_POD=([client]="client/client")
for s in frontend backend database; do
  SOURCE_POD[${s}]="shop/$(live_pod shop "app=${s}")"
done

# Runs inside a source pod: one background probe per argument "name=target", all in parallel.
# The tools depend on the image: the pinned alpine images have busybox nc and nslookup; the baseline's
# "latest" images are Debian, without them but with bash (/dev/tcp opens a TCP connection) and getent.
# A probe that finds neither prints "notool", which the contract never accepts.
# The single quotes are intended: this text is expanded by the shell inside the pod, not here.
# shellcheck disable=SC2016
PROBE='
tcp() {
  if command -v nc >/dev/null 2>&1; then nc -z -w 3 "$1" "$2"
  elif command -v bash >/dev/null 2>&1; then timeout 3 bash -c "exec 3<>/dev/tcp/$1/$2"
  else return 99; fi
}
dns() {
  if command -v nslookup >/dev/null 2>&1; then timeout 4 nslookup "$1"
  elif command -v getent >/dev/null 2>&1; then timeout 4 getent hosts "$1"
  else return 99; fi
}
for spec in "$@"; do
  (
    name="${spec%%=*}"; target="${spec#*=}"
    if [ "${name}" = dns ]; then dns "${target}" >/dev/null 2>&1; else tcp "${target%:*}" "${target##*:}" >/dev/null 2>&1; fi
    case $? in 0) r=open ;; 99) r=notool ;; *) r=closed ;; esac
    echo "${name} ${r}"
  ) &
done
wait'

tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

declare -A GOT=()
measure() {
  local s d args pid pids=() name result
  for s in "${SOURCES[@]}"; do
    args=()
    for d in "${DESTS[@]}"; do
      [[ -n "${EXPECTED[${s},${d}]:-}" ]] && args+=("${d}=${TARGET[${d}]}")
    done
    kubectl -n "${SOURCE_POD[${s}]%/*}" exec "${SOURCE_POD[${s}]#*/}" -- sh -c "${PROBE}" probe "${args[@]}" \
      >"${tmp}/${s}" 2>&1 &
    pids+=("$!")
  done
  for pid in "${pids[@]}"; do wait "${pid}" || true; done
  GOT=()
  for s in "${SOURCES[@]}"; do
    # Only lines "<known destination> <word>" count; a kubectl error line is ignored and the cell stays "error".
    while read -r name result; do
      if [[ -n "${TARGET[${name}]:-}" && -n "${result}" ]]; then GOT[${s},${name}]="${result}"; fi
    done <"${tmp}/${s}"
  done
}

mismatches() {
  local cell n=0
  for cell in "${!EXPECTED[@]}"; do
    [[ "${GOT[${cell}]:-error}" == "${EXPECTED[${cell}]}" ]] || n=$((n + 1))
  done
  echo "${n}"
}

for attempt in $(seq 1 "${ATTEMPTS}"); do
  measure
  bad="$(mismatches)"
  [[ "${bad}" -eq 0 || "${attempt}" -eq "${ATTEMPTS}" ]] && break
  sleep 3
done

# 3. The matrix. A "!" marks a cell that differs from the contract; "error" means the probe gave no answer.
printf '\nReachability, state=%s (rows: source, columns: destination)\n' "${STATE}"
printf '%-10s' 'from\to'
for d in "${DESTS[@]}"; do printf '%-10s' "${d}"; done
echo
for s in "${SOURCES[@]}"; do
  printf '%-10s' "${s}"
  for d in "${DESTS[@]}"; do
    want="${EXPECTED[${s},${d}]:-}"
    if [[ -z "${want}" ]]; then
      cell="-"
    else
      cell="${GOT[${s},${d}]:-error}"
      [[ "${cell}" == "${want}" ]] || cell="${cell}!"
    fi
    printf '%-10s' "${cell}"
  done
  echo
done
echo

if [[ "${bad}" -ne 0 ]]; then
  for cell in "${!EXPECTED[@]}"; do
    [[ "${GOT[${cell}]:-error}" == "${EXPECTED[${cell}]}" ]] ||
      echo "FAIL: ${STATE}: ${cell/,/ -> } is ${GOT[${cell}]:-error}, expected ${EXPECTED[${cell}]}" >&2
  done
  exit 1
fi
echo "PASS: reachability matrix matches the ${STATE} contract (${#EXPECTED[@]} cells)"
