#!/usr/bin/env bash
# Phase 1 test: the API audit log records the creation of a Deployment in shop, at Request level (with the body).
# The log lives inside the control-plane node container (see cluster/kind-config.yaml).
#
# The test makes its own evidence: it creates a uniquely named Deployment in shop (replicas 0, so no pod ever
# runs), finds that creation in the log, and deletes it. Until Phase 5 it looked for the one-time creation of
# shop/frontend instead, which stopped working once Kyverno joined the cluster: its controllers fill the 50 MB
# audit log within hours, the log rotates (audit-log-maxsize/maxbackup in kind-config.yaml), and an event from
# weeks ago is rotated out for good. Rotated files are still the audit log, so all of them are searched.
set -euo pipefail

# shellcheck source=../scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../scripts/common.sh"
require_tools kubectl docker python3
guard_context

NODE="${CLUSTER_NAME}-control-plane"
LOG_DIR=/var/log/kubernetes/audit
PROBE="audit-probe-$(date -u +%Y%m%d%H%M%S)-${RANDOM}"

if ! docker exec "${NODE}" test -f "${LOG_DIR}/audit.log"; then
  echo "FAIL: audit log ${LOG_DIR}/audit.log not found in ${NODE}. Is the cluster up with audit enabled? (make up)" >&2
  exit 1
fi

# shellcheck disable=SC2317 # called by the EXIT trap, which shellcheck cannot see
cleanup() { kubectl -n shop delete deployment "${PROBE}" --ignore-not-found --wait=false >/dev/null 2>&1 || true; }
trap cleanup EXIT

# A Deployment that passes every admission control of the hardened state (Pod Security, Kyverno), so the test
# works in both states. replicas: 0 means the Deployment is stored but never starts a pod.
kubectl apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ${PROBE}
  namespace: shop
  labels: {app: audit-probe}
spec:
  replicas: 0
  selector:
    matchLabels: {app: audit-probe}
  template:
    metadata:
      labels: {app: audit-probe}
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 65534
        runAsGroup: 65534
        seccompProfile: {type: RuntimeDefault}
      containers:
        - name: probe
          image: ${IMAGE_PROBE}
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {drop: ["ALL"]}
          resources:
            limits: {cpu: 10m, memory: 16Mi}
EOF

# Read every audit file (rotated ones first, then the current one) as JSON lines. At level Request the body is
# recorded, so the Deployment name is in requestObject (on a create, objectRef.name is empty: the name is not in
# the URL). The default log mode is blocking, so the entry exists once kubectl returns; retry briefly anyway.
for attempt in 1 2 3 4 5; do
  # One glob, "audit*.log": naming audit-*.log separately makes cat exit 1 on a cluster that has not rotated
  # yet, and pipefail then fails the test although the entry is there. Rotated names sort before audit.log.
  if docker exec "${NODE}" sh -c "cat ${LOG_DIR}/audit*.log" | python3 -I -c '
import json, sys
probe = sys.argv[1]

# Read the whole input even after a match: exiting early would close the pipe on docker exec cat,
# which then dies with SIGPIPE and pipefail reports a failure.
found = None
for line in sys.stdin:
    try:
        e = json.loads(line)
    except ValueError:
        continue  # a partial line at the end of a rotating file
    ref = e.get("objectRef", {})
    body = e.get("requestObject") or {}
    if (e.get("verb") == "create" and ref.get("resource") == "deployments"
            and ref.get("namespace") == "shop" and body.get("metadata", {}).get("name") == probe
            and e.get("level") == "Request" and e.get("responseStatus", {}).get("code") == 201):
        found = found or e

if found:
    print("PASS: audit entry %s: %s created deployment shop/%s (HTTP 201, level Request, body recorded) at %s"
          % (found["auditID"], found["user"]["username"], probe, found["requestReceivedTimestamp"]))
    sys.exit(0)
sys.exit(1)
' "${PROBE}"; then
    exit 0
  fi
  sleep "${attempt}"
done
echo "FAIL: no Request-level audit entry for the creation of deployment shop/${PROBE}" >&2
exit 1
