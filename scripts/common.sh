#!/usr/bin/env bash
# Shared helpers. Source this file; do not run it.
# shellcheck shell=bash

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../versions.env
source "${REPO_ROOT}/versions.env"

# Safety guard (CLAUDE.md rule 6): abort unless kubectl points at our kind cluster.
guard_context() {
  local current
  current="$(kubectl config current-context 2>/dev/null || true)"
  if [[ "${current}" != "${KUBE_CONTEXT}" ]]; then
    echo "ABORT: kubectl context is '${current}', expected '${KUBE_CONTEXT}'." >&2
    exit 1
  fi
}

# live_pod NAMESPACE SELECTOR: the name of one pod matching SELECTOR that is not being deleted. Right after a
# rollout (make baseline / make harden) the old pod lingers in Terminating, and items[0] could pick it.
# sed -n 1p reads the whole input (unlike head), so kubectl never dies of a closed pipe under pipefail.
live_pod() {
  kubectl -n "$1" get pod -l "$2" \
    -o go-template='{{range .items}}{{if not .metadata.deletionTimestamp}}{{.metadata.name}}{{"\n"}}{{end}}{{end}}' \
    | sed -n 1p
}

require_tools() {
  local missing=0 t
  for t in "$@"; do
    if ! command -v "${t}" >/dev/null 2>&1; then
      echo "ABORT: required tool '${t}' not found in PATH." >&2
      missing=1
    fi
  done
  [[ "${missing}" -eq 0 ]] || exit 1
}
