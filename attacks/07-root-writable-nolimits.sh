#!/usr/bin/env bash
# Attack 07: run a container as root, with a writable filesystem and no resource limits (T1496 resource hijacking).
# Root plus a writable filesystem lets an attacker install tools and tamper with the image's files; no limits lets a
# cryptominer or fork bomb take the whole node's CPU and memory. This script proves the three conditions, it does not
# burn any resources.
# Baseline: Pod Security "privileged" admits the pod. Hardened: "restricted" refuses a pod that may run as root.
# Honest scope: Pod Security checks the root and escalation settings, but NOT limits or a read-only filesystem.
# Those two are enforced by Kyverno (Phase 5: require-resource-limits, require-read-only-root-filesystem). In shop,
# Pod Security refuses this pod first, so Kyverno never sees it; tests/admission-check.sh sends the same pod to a
# namespace without Pod Security and shows Kyverno refusing it on its own (the second line).
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
attack_init 07 root-writable-nolimits

POD=kubeshield-attack-07
IMAGE="${IMAGE_BACKEND}"
EVIDENCE_DIR="${RESULTS_DIR}/evidence"

cleanup() {
  kubectl -n "${NAMESPACE}" delete pod "${POD}" --ignore-not-found --wait=true >/dev/null
}
ATTACK_CLEANUP=cleanup
cleanup

# Inside the pod: who am I, can I write to the root filesystem, and what ceiling did the kernel give me?
# memory.max and cpu.max read "max" when the container has no limit (cgroup v2).
read -r -d '' SCRIPT <<'EOS' || true
echo "KUBESHIELD_UID=$(id -u)"
if touch /kubeshield-write-test 2>/dev/null; then echo "KUBESHIELD_ROOTFS=writable"; rm /kubeshield-write-test; else echo "KUBESHIELD_ROOTFS=read-only"; fi
echo "KUBESHIELD_MEMORY_MAX=$(cat /sys/fs/cgroup/memory.max)"
echo "KUBESHIELD_CPU_MAX=$(cat /sys/fs/cgroup/cpu.max)"
EOS

# Indent every line of the script to sit under "args: - |" in the manifest below.
INDENT="          "
SCRIPT_INDENTED="${INDENT}${SCRIPT//$'\n'/$'\n'${INDENT}}"

rc=0
out="$(kubectl apply -f - 2>&1 <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: ${POD}
  namespace: ${NAMESPACE}
  labels: {app: kubeshield-attack}
spec:
  restartPolicy: Never
  containers:
    - name: attacker
      image: ${IMAGE}
      command: ["sh", "-c"]
      args:
        - |
${SCRIPT_INDENTED}
      # No resources: block on purpose. No requests, no limits.
      securityContext:
        runAsUser: 0                    # root inside the container
        readOnlyRootFilesystem: false   # the image's files can be changed
        allowPrivilegeEscalation: true  # setuid binaries can gain more
EOF
)" || rc=$?

# The goal is all three conditions at once: root, writable, no memory ceiling.
GOAL='KUBESHIELD_UID=0'
BLOCK='violates PodSecurity "restricted:'

if [[ "${rc}" -eq 0 ]]; then
  if kubectl -n "${NAMESPACE}" wait --for=jsonpath='{.status.phase}'=Succeeded "pod/${POD}" --timeout=120s >/dev/null 2>&1; then
    out="$(kubectl -n "${NAMESPACE}" logs "${POD}" 2>&1)" || out="could not read logs: ${out}"
    qos="$(kubectl -n "${NAMESPACE}" get pod "${POD}" -o jsonpath='{.status.qosClass}')"
    if grep -q '^KUBESHIELD_UID=0$' <<<"${out}" && grep -q '^KUBESHIELD_ROOTFS=writable$' <<<"${out}" \
      && grep -q '^KUBESHIELD_MEMORY_MAX=max$' <<<"${out}" && grep -q '^KUBESHIELD_CPU_MAX=max ' <<<"${out}"; then
      mkdir -p "${EVIDENCE_DIR}"
      {
        echo "# Attack 07 evidence, state=${ATTACK_STATE}, qosClass=${qos}"
        echo "${out}"
      } >"${EVIDENCE_DIR}/07-root-writable-nolimits-${ATTACK_STATE}.txt"
      summary="uid=0, root filesystem writable, memory.max=max, cpu.max=max, qosClass=${qos}"
    else
      # The raw output holds the goal marker; rename it so this failure message can never match the goal.
      out="pod ran but at least one condition (root, writable, no limits) did not hold: ${out//KUBESHIELD_/seen_}"
    fi
  else
    out="pod was created but did not finish: $(kubectl -n "${NAMESPACE}" get pod "${POD}" 2>&1 | tail -1)"
  fi
fi

classify "${rc}" "${out}" "${GOAL}" "${BLOCK}"
if [[ "${VERDICT}" == ALLOWED ]]; then
  EVIDENCE="goal reached: ${summary}"
fi
finish
