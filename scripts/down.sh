#!/usr/bin/env bash
# Delete the kind cluster. Idempotent: does nothing if it is already gone.
set -euo pipefail

# shellcheck source=common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
require_tools kind

# We only ever delete the cluster named in versions.env, never anything else.
if kind get clusters | grep -qx "${CLUSTER_NAME}"; then
  kind delete cluster --name "${CLUSTER_NAME}"
else
  echo "Cluster '${CLUSTER_NAME}' does not exist, nothing to do."
fi

# The outside listener (attack 05) lives on the kind Docker network; remove it with the cluster.
bash "${REPO_ROOT}/scripts/listener.sh" down
