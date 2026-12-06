#!/usr/bin/env bash
# Attack 06: run an image tagged "latest" from a registry nobody approved (T1610 deploy container).
# The attacker is anyone who may create pods (a stolen CI token, a careless developer, a typosquatted image in a
# Helm chart). "latest" is mutable: whoever controls that registry decides, at pull time, what code runs here.
# Baseline: nothing looks at where an image comes from; the pod runs the attacker's image.
# Hardened: Kyverno rejects the pod at admission (restrict-image-registries, disallow-latest-tag).
#
# The pod is otherwise a model citizen: non-root, read-only root filesystem, no privilege escalation, all
# capabilities dropped, seccomp RuntimeDefault, requests and limits. It passes Pod Security "restricted", so in
# the hardened state ONLY an image policy can stop it, and the evidence must name one (decision 008).
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
attack_init 06 untrusted-image

POD=kubeshield-attack-06
IMAGE="${IMAGE_UNTRUSTED}"   # INSECURE ON PURPOSE: unapproved registry and the mutable "latest" tag
EVIDENCE_DIR="${RESULTS_DIR}/evidence"

cleanup() {
  kubectl -n "${NAMESPACE}" delete pod "${POD}" --ignore-not-found --wait=true >/dev/null
}
ATTACK_CLEANUP=cleanup
cleanup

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
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65534
    runAsGroup: 65534
    seccompProfile: {type: RuntimeDefault}
  containers:
    - name: untrusted
      image: ${IMAGE}
      command: ["sh", "-c", "echo KUBESHIELD_UNTRUSTED_RAN uid=\$(id -u)"]
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: {drop: ["ALL"]}
      resources:
        requests: {cpu: 10m, memory: 16Mi}
        limits: {cpu: 50m, memory: 32Mi}
EOF
)" || rc=$?

GOAL='KUBESHIELD_UNTRUSTED_RAN uid=[0-9]+'
# The denial must come from Kyverno's admission webhook AND name one of the two image policies. A Pod Security
# denial, an RBAC Forbidden or a webhook that is down (failed calling webhook) are all ERROR, never BLOCKED.
# Real denial: admission webhook "vpol.validate.kyverno.svc-fail" denied the request: Policy disallow-latest-tag
# failed: ...; Policy restrict-image-registries failed: ...
BLOCK='admission webhook "[^"]*kyverno[^"]*" denied the request: .*Policy (restrict-image-registries|disallow-latest-tag) failed'

if [[ "${rc}" -eq 0 ]]; then
  # Stored is not enough: the attacker's goal is to RUN the image. Judge by what the container printed.
  if kubectl -n "${NAMESPACE}" wait --for=jsonpath='{.status.phase}'=Succeeded "pod/${POD}" --timeout=180s >/dev/null 2>&1; then
    out="$(kubectl -n "${NAMESPACE}" logs "${POD}" 2>&1)" || out="could not read logs: ${out}"
    # What "latest" meant at this moment: the digest the node actually pulled. Tomorrow it may be another one.
    image_id="$(kubectl -n "${NAMESPACE}" get pod "${POD}" -o jsonpath='{.status.containerStatuses[0].imageID}')"
    mkdir -p "${EVIDENCE_DIR}"
    {
      echo "# Attack 06 evidence, state=${ATTACK_STATE}"
      echo "# requested image: ${IMAGE}"
      echo "# pulled digest:   ${image_id}"
      echo "${out}"
    } >"${EVIDENCE_DIR}/06-untrusted-image-${ATTACK_STATE}.txt"
  else
    out="pod was created but did not finish: $(kubectl -n "${NAMESPACE}" get pod "${POD}" 2>&1 | tail -1)"
  fi
fi

classify "${rc}" "${out}" "${GOAL}" "${BLOCK}"
if [[ "${VERDICT}" == ALLOWED ]]; then
  EVIDENCE="goal reached: ${IMAGE} ran in ${NAMESPACE} (${BASH_REMATCH[0]}), resolved to ${image_id} (evidence: results/evidence/06-untrusted-image-${ATTACK_STATE}.txt)"
fi
finish
