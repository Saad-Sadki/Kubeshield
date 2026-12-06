#!/usr/bin/env bash
# Install (or upgrade to the pinned version) the Kyverno admission controller. Idempotent: a second run with
# the same pins and values changes nothing. Called by scripts/up.sh; safe to run on its own.
# This installs the ENGINE only. Policies are a hardening layer (hardening/40-admission), applied by
# make harden and removed by make baseline, while the controller stays.
set -euo pipefail

# shellcheck source=common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
require_tools kubectl helm
guard_context

helm repo add kyverno "${KYVERNO_HELM_REPO}" --force-update >/dev/null
helm repo update kyverno >/dev/null

# Chart version and app version are pinned separately in versions.env; refuse a pair that does not match,
# so "Kyverno v1.19.2" in the docs is always what really runs.
app_version="$(helm show chart kyverno/kyverno --version "${KYVERNO_CHART_VERSION}" | sed -n 's/^appVersion: //p')"
if [[ "${app_version}" != "${KYVERNO_VERSION}" ]]; then
  echo "ABORT: chart ${KYVERNO_CHART_VERSION} ships Kyverno ${app_version}, versions.env pins ${KYVERNO_VERSION}." >&2
  exit 1
fi

# --wait: return only once every controller Deployment is available, so a policy applied right after is
# picked up by a running admission controller.
helm upgrade --install kyverno kyverno/kyverno \
  --version "${KYVERNO_CHART_VERSION}" \
  --namespace kyverno --create-namespace \
  --values "${REPO_ROOT}/hardening/40-admission/kyverno-values.yaml" \
  --wait --timeout 10m

kubectl -n kyverno get deployments
