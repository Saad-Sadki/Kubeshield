#!/usr/bin/env bash
# The "outside the cluster" listener for attack 05 and the reachability matrix.
#   listener.sh up     start it if it is not running (idempotent), print its IP on stdout
#   listener.sh ip     print its IP (fails if it is not running)
#   listener.sh down   remove it
# It is a plain Docker container on the "kind" network, next to the node containers but not part of
# Kubernetes: no NetworkPolicy selects it, Cilium sees it as "world", exactly like a server on the internet.
set -euo pipefail

# shellcheck source=common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
require_tools docker

ip_of() {
  docker inspect "${LISTENER_NAME}" -f '{{(index .NetworkSettings.Networks "kind").IPAddress}}'
}

case "${1:-up}" in
  up)
    if [[ "$(docker inspect -f '{{.State.Running}}' "${LISTENER_NAME}" 2>/dev/null || true)" != true ]]; then
      docker rm -f "${LISTENER_NAME}" >/dev/null 2>&1 || true
      # The code is passed with -c instead of a bind mount: a single-file bind mount from WSL breaks after a
      # Docker Desktop restart (it is what stopped the control plane once, see STATUS.md).
      # The container is hardened like the app: non-root, read-only filesystem, no capabilities.
      docker run -d --name "${LISTENER_NAME}" --network kind --restart unless-stopped \
        --user 65534:65534 --read-only --cap-drop ALL --security-opt no-new-privileges \
        "${IMAGE_LISTENER}" python -c "$(cat "${REPO_ROOT}/scripts/listener.py")" "${LISTENER_PORT}" >/dev/null
      for _ in $(seq 1 20); do
        docker logs "${LISTENER_NAME}" 2>&1 | grep -q KUBESHIELD_LISTENER_UP && break
        sleep 0.5
      done
      docker logs "${LISTENER_NAME}" 2>&1 | grep -q KUBESHIELD_LISTENER_UP || {
        echo "ABORT: listener did not start: $(docker logs "${LISTENER_NAME}" 2>&1 | tail -3)" >&2
        exit 1
      }
    fi
    ip_of
    ;;
  ip) ip_of ;;
  down) docker rm -f "${LISTENER_NAME}" >/dev/null 2>&1 || true ;;
  *) echo "usage: $0 [up|ip|down]" >&2; exit 2 ;;
esac
