#!/usr/bin/env bash
# Phase 3: score the shop namespace with kubescape, before and after hardening.
# Scores are a second opinion, independent of the attack scripts: they come from kubescape's own
# NSA/MITRE control library, not from anything we wrote, so they cannot pass just because our tests do.
set -euo pipefail

# shellcheck source=common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
require_tools kubectl kubescape
guard_context

PINNED="${KUBESCAPE_VERSION}"
INSTALLED="$(kubescape version 2>/dev/null | sed -n 's/^Your current version is: //p')"
if [[ "${INSTALLED}" != "${PINNED}" ]]; then
  echo "ABORT: kubescape ${INSTALLED:-unknown} is on PATH, versions.env pins ${PINNED}." >&2
  echo "       Install the pinned release: https://github.com/kubescape/kubescape/releases/tag/${PINNED}" >&2
  exit 1
fi

STATE="$(kubectl get namespace shop -o jsonpath='{.metadata.labels.kubeshield\.io/state}')"
case "${STATE}" in
  baseline | hardened) ;;
  *) echo "ABORT: namespace shop has state label '${STATE}'; run make baseline or make harden." >&2; exit 1 ;;
esac

OUT_DIR="${REPO_ROOT}/docs/kubescape"
mkdir -p "${OUT_DIR}"
JSON_OUT="${OUT_DIR}/${STATE}.json"
TXT_OUT="${OUT_DIR}/${STATE}.txt"

echo "== kubescape ${PINNED}, framework nsa, namespace shop, state=${STATE}" >&2

# --format-version v2 keeps the JSON shape stable across kubescape releases.
# --host-scan=false: no node-agent is deployed in this lab cluster, and auto-detection would otherwise
# print a (harmless) error trying to find one; the controls that need it are scored as not evaluated.
kubescape scan framework nsa \
  --include-namespaces shop \
  --host-scan=false \
  --format json --format-version v2 --output "${JSON_OUT}" \
  --logger error || true   # kubescape's own exit code reflects failed controls, not a script error

# A short, readable summary for docs/ (the full JSON is the evidence; this is what a reader opens first).
python3 -I -c '
import json, sys
data = json.load(open(sys.argv[1]))
summary = data["summaryDetails"]
compliance_score = summary["complianceScore"]
print(f"kubescape NSA framework compliance score for namespace shop, state={sys.argv[2]}: "
      f"{compliance_score:.1f}%")
print()
controls = summary["controls"]
failed = sorted(
    (c["name"], c["severity"], c["ResourceCounters"]["failedResources"])
    for c in controls.values() if c["status"] == "failed"
)
if failed:
    print(f"{len(failed)} failed control(s):")
    for name, severity, count in failed:
        print(f"  - [{severity}] {name} ({count} resource(s))")
else:
    print("No failed controls.")
' "${JSON_OUT}" "${STATE}" >"${TXT_OUT}"

cat "${TXT_OUT}"
echo "Full report: ${JSON_OUT}" >&2
