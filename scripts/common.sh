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
