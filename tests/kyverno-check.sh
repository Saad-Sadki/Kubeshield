#!/usr/bin/env bash
# Phase 5 test, OFFLINE (no cluster, no kubectl context needed, like tests/lib-test.sh): the admission policies
# say what we think they say, before they ever reach a cluster. Three checks:
#   1. `kyverno test` on hardening/40-admission/tests: every policy against every good and bad resource.
#   2. No verdict passes only by being "Excluded". kyverno test counts a resource the policy did not look at as a
#      pass, so a policy that matched nothing would be green. (For a Deployment, kyverno test always prints one
#      Excluded row from the pod form of the rule next to the real Ok row from the generated Deployment rule; the
#      real row must be there.)
#   3. The hardened app and the test fixtures are admissible (zero failures), and the insecure app is not: if the
#      hardened app failed a policy, make harden would be refused at `kubectl apply`.
set -euo pipefail

# shellcheck source=../scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../scripts/common.sh"
require_tools kyverno kubectl python3

ADMISSION="${REPO_ROOT}/hardening/40-admission"

installed="$(kyverno version 2>/dev/null | sed -n 's/^Version: //p')"
if [[ "v${installed}" != "${KYVERNO_VERSION}" ]]; then
  echo "FAIL: kyverno CLI ${installed:-not found} on PATH, versions.env pins ${KYVERNO_VERSION}." >&2
  exit 1
fi

# 1 and 2. --detailed-results prints one table row per (policy, resource) verdict; NO_COLOR keeps it parseable.
rc=0
out="$(NO_COLOR=1 kyverno test "${ADMISSION}/tests" --detailed-results 2>&1)" || rc=$?
summary="$(grep -E '^Test Summary' <<<"${out}" || true)"
if [[ "${rc}" -ne 0 ]]; then
  echo "${out}" | sed 's/\x1b\[[0-9;]*m//g' | grep -vE '│ +Ok +│|^\s*$' >&2
  echo "FAIL: kyverno test: ${summary}" >&2
  exit 1
fi
python3 -I -c '
import re, sys
reasons = {}
for line in sys.stdin:
    line = re.sub(r"\x1b\[[0-9;]*m", "", line)   # colour codes, should the CLI print them despite NO_COLOR
    cells = [c.strip() for c in line.split("│")]
    # rows look like: | ID | POLICY | RULE | RESOURCE | RESULT | REASON | MESSAGE |
    if len(cells) < 7 or not cells[1].isdigit():
        continue
    reasons.setdefault((cells[2], cells[4]), set()).add(cells[6])
only_excluded = sorted("%s on %s" % k for k, v in reasons.items() if "Ok" not in v)
if not reasons:
    sys.exit("FAIL: no verdict rows found in the kyverno test output")
if only_excluded:
    sys.exit("FAIL: verdicts that only pass as Excluded (the policy never looked): " + "; ".join(only_excluded))
print("ok   kyverno test: %d (policy, resource) verdicts, each one really evaluated" % len(reasons))
' <<<"${out}"
echo "ok   ${summary}"

# 3. The real manifests. kubectl kustomize renders the app without a cluster. The policies are given as their
#    source files: the kyverno CLI loads NO policy from kustomize's rendered output (it reported "Applying 0
#    policy rule(s)" and pass: 0, which is why a run that checks nothing fails below instead of passing).
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT
kubectl kustomize "${REPO_ROOT}/app/overlays/hardened" >"${tmp}/hardened.yaml"
kubectl kustomize "${REPO_ROOT}/app/overlays/insecure" >"${tmp}/insecure.yaml"

# apply_counts FILE...: "pass fail error" as counted by kyverno apply for the admission layer on those files.
apply_counts() {
  local args=() f
  for f in "$@"; do args+=(--resource "${f}"); done
  NO_COLOR=1 kyverno apply "${ADMISSION}/policies" "${ADMISSION}/mutations" \
    --exception "${ADMISSION}/exceptions/sandbox-netshoot-debug-image.yaml" "${args[@]}" 2>&1 \
    | sed -n 's/.*pass: \([0-9]*\), fail: \([0-9]*\), warn: [0-9]*, error: \([0-9]*\).*/\1 \2 \3/p'
}

read -r pass fail error <<<"$(apply_counts "${tmp}/hardened.yaml" "${REPO_ROOT}"/tests/fixtures/*.yaml)"
if [[ "${fail}" != 0 || "${error}" != 0 || "${pass:-0}" -lt 1 ]]; then
  echo "FAIL: the hardened app or a test fixture breaks a policy (pass=${pass:-?} fail=${fail:-?} error=${error:-?})" >&2
  exit 1
fi
echo "ok   hardened app and test fixtures are admissible: ${pass} policy checks pass, 0 fail"

read -r pass fail error <<<"$(apply_counts "${tmp}/insecure.yaml")"
if [[ "${fail:-0}" -lt 1 ]]; then
  echo "FAIL: the insecure app passes every policy, so the policies would stop nothing of it" >&2
  exit 1
fi
echo "ok   insecure app would be refused: ${fail} policy checks fail"
echo "PASS: kyverno policies (offline)"
