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

# "scan.sh --preflight" stops here: make report calls it first, so a missing or wrong kubescape fails the cycle
# at the start and not ten minutes in.
if [[ "${1:-}" == --preflight ]]; then
  exit 0
fi

STATE="$(kubectl get namespace shop -o jsonpath='{.metadata.labels.kubeshield\.io/state}')"
case "${STATE}" in
  baseline | hardened) ;;
  *) echo "ABORT: namespace shop has state label '${STATE}'; run make baseline or make harden." >&2; exit 1 ;;
esac

OUT_DIR="${REPO_ROOT}/docs/kubescape"
mkdir -p "${OUT_DIR}" "${REPO_ROOT}/results"
JSON_OUT="${OUT_DIR}/${STATE}.json"
TXT_OUT="${OUT_DIR}/${STATE}.txt"
SCORE_OUT="${REPO_ROOT}/results/scan-${STATE}.json"
# Remove the previous outputs first: the scan's exit code is ignored below, so without this a scan that failed
# outright would leave the last run's score looking like today's.
rm -f "${JSON_OUT}" "${TXT_OUT}" "${SCORE_OUT}"

echo "== kubescape ${PINNED}, framework nsa, namespace shop, state=${STATE}" >&2

# --format-version v2 keeps the JSON shape stable across kubescape releases.
# --host-scan=false: no node-agent is deployed in this lab cluster, and auto-detection would otherwise
# print a (harmless) error trying to find one; the controls that need it are scored as not evaluated.
kubescape scan framework nsa \
  --include-namespaces shop \
  --host-scan=false \
  --format json --format-version v2 --output "${JSON_OUT}" \
  --logger error || true   # kubescape's own exit code reflects failed controls, not a script error
if [[ ! -s "${JSON_OUT}" ]]; then
  echo "FAIL: kubescape wrote no report for state=${STATE} (it needs internet access to fetch the framework)" >&2
  exit 1
fi

# A short, readable summary for docs/ (the full JSON is the evidence; this is what a reader opens first),
# and the same numbers as small JSON in results/ for scripts/report.py.
python3 -I -c '
import datetime, json, sys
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
with open(sys.argv[3], "w") as f:
    json.dump({
        "state": sys.argv[2], "framework": "nsa", "namespace": "shop", "kubescape": sys.argv[4],
        "time": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "score": round(compliance_score, 1),
        "failed": [{"name": n, "severity": s, "resources": c} for n, s, c in failed],
    }, f, indent=2)
    f.write("\n")
' "${JSON_OUT}" "${STATE}" "${SCORE_OUT}" "${PINNED}" >"${TXT_OUT}"

cat "${TXT_OUT}"
echo "Full report: ${JSON_OUT}" >&2
