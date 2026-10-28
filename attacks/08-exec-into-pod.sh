#!/usr/bin/env bash
# Attack 08: a low-privilege identity (dev-user) opens a shell in another pod with kubectl exec (T1609).
# Baseline: dev-user may create pods/exec. Hardened: its role is read-only (pods and logs).
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
attack_init 08 exec-into-pod

IDENTITY="system:serviceaccount:${NAMESPACE}:dev-user"

# Setup, as admin: pick the target pod. A failure here is an ERROR, not a block.
POD="$(kubectl -n "${NAMESPACE}" get pod -l app=database -o jsonpath='{.items[0].metadata.name}')"
[[ -n "${POD}" ]]

# The command computes its marker ($((40+2)) -> 42), so the marker text never appears in the command
# itself and cannot be matched by an error message that echoes the command back.
# The single quotes are intended: the arithmetic must be expanded by the shell inside the pod.
rc=0
# shellcheck disable=SC2016
out="$(kubectl --as="${IDENTITY}" -n "${NAMESPACE}" exec "${POD}" -- \
  sh -c 'echo KUBESHIELD_EXEC_$((40+2))' 2>&1)" || rc=$?

classify "${rc}" "${out}" 'KUBESHIELD_EXEC_42' "$(forbidden_regex "${IDENTITY}")"
finish
