#!/usr/bin/env bash
# Phase 1 test: the API audit log must contain the creation of the frontend Deployment.
# The log lives inside the control-plane node container (see cluster/kind-config.yaml).
set -euo pipefail

# shellcheck source=../scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../scripts/common.sh"
require_tools kubectl docker python3
guard_context

NODE="${CLUSTER_NAME}-control-plane"
LOG=/var/log/kubernetes/audit/audit.log

if ! docker exec "${NODE}" test -f "${LOG}"; then
  echo "FAIL: audit log ${LOG} not found in ${NODE}. Is the cluster up with audit enabled? (make up)" >&2
  exit 1
fi

# Read the log as JSON lines. At level Request the body is recorded, so the Deployment name is in
# requestObject (on a create, objectRef.name is empty because the name is not in the URL).
docker exec "${NODE}" cat "${LOG}" | python3 -I -c '
import json, sys

# Read the whole log even after a match: exiting early would close the pipe on docker exec cat,
# which then dies with SIGPIPE and pipefail reports a failure.
found = None
for line in sys.stdin:
    try:
        e = json.loads(line)
    except ValueError:
        continue  # a partial line at the end of a rotating file
    ref = e.get("objectRef", {})
    name = ref.get("name") or e.get("requestObject", {}).get("metadata", {}).get("name")
    if (e.get("verb") == "create" and ref.get("resource") == "deployments"
            and ref.get("namespace") == "shop" and name == "frontend"
            and e.get("responseStatus", {}).get("code") == 201):
        found = found or e

if found:
    print("PASS: audit entry %s: %s created deployment shop/frontend (HTTP 201) at %s"
          % (found["auditID"], found["user"]["username"], found["requestReceivedTimestamp"]))
    sys.exit(0)
print("FAIL: no audit entry for the creation of deployment shop/frontend. Run: make baseline", file=sys.stderr)
sys.exit(1)
'
