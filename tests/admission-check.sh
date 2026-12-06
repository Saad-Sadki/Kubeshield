#!/usr/bin/env bash
# Phase 5 test, LIVE: the cluster's admission answers match what the current state promises. `kyverno test`
# (tests/kyverno-check.sh) proves the policy files are right; this proves the cluster actually enforces them,
# the same way tests/reachability.sh proves Cilium enforces the network policies.
#   both states  the Kyverno controller is installed at the pinned chart version, all four controllers available
#                (make baseline removes the policies, never the controller)
#   baseline     no policy, mutation or exception of the hardening layer exists, and every test resource is
#                accepted without an owner label: nothing at admission stands in the way
#   hardened     the six validating policies are ready, in Deny mode, failing closed; and each test resource of
#                hardening/40-admission/tests/resources.yaml gets exactly the answer its kubeshield.io/expect
#                annotation states: accepted (a Pod also labelled kubeshield.io/owner=<namespace>), or refused by
#                Kyverno naming exactly the listed policies
# Every resource is sent as a server-side dry-run: the full admission chain runs, nothing is stored.
set -euo pipefail

# shellcheck source=../scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../scripts/common.sh"
require_tools kubectl helm python3
guard_context

STATE="$(kubectl get namespace shop -o jsonpath='{.metadata.labels.kubeshield\.io/state}')"
case "${STATE}" in
  baseline | hardened) ;;
  *) echo "FAIL: unknown state '${STATE}' on namespace shop" >&2; exit 1 ;;
esac
fail=0

# 1. The controller, in both states.
chart="$(helm list -n kyverno -f '^kyverno$' -o json | python3 -I -c 'import json,sys; r=json.load(sys.stdin); print(r[0]["chart"] if r else "")')"
if [[ "${chart}" == "kyverno-${KYVERNO_CHART_VERSION}" ]]; then
  echo "ok:   ${STATE}: Kyverno installed, chart ${chart}"
else
  echo "FAIL: ${STATE}: Kyverno chart '${chart}', expected kyverno-${KYVERNO_CHART_VERSION}" >&2
  fail=1
fi
for d in admission background cleanup reports; do
  if kubectl -n kyverno rollout status "deployment/kyverno-${d}-controller" --timeout=60s >/dev/null 2>&1; then
    echo "ok:   ${STATE}: kyverno-${d}-controller available"
  else
    echo "FAIL: ${STATE}: kyverno-${d}-controller is not available" >&2
    fail=1
  fi
done

# 2. What the hardening layer has stored.
stored="$(kubectl get validatingpolicies,mutatingpolicies -l kubeshield.io/hardening=true -o name;
  kubectl get policyexceptions.policies.kyverno.io -A -l kubeshield.io/hardening=true -o name)"
if [[ "${STATE}" == baseline ]]; then
  if [[ -z "${stored}" ]]; then
    echo "ok:   baseline: no Kyverno policy, mutation or exception of the hardening layer"
  else
    echo "FAIL: baseline: hardening objects still stored: $(tr '\n' ' ' <<<"${stored}")" >&2
    fail=1
  fi
else
  kubectl get validatingpolicies -l kubeshield.io/hardening=true -o json | python3 -I -c '
import json, sys
want = {"disallow-latest-tag", "restrict-image-registries", "require-resource-limits", "require-run-as-non-root",
        "disallow-privileged-and-host-access", "require-read-only-root-filesystem"}
items = {p["metadata"]["name"]: p for p in json.load(sys.stdin)["items"]}
bad = sorted(want - set(items))
for name, p in sorted(items.items()):
    spec, status = p["spec"], p.get("status", {})
    if spec.get("validationActions") != ["Deny"] or spec.get("failurePolicy") != "Fail":
        bad.append("%s is %s/%s, not Deny/Fail" % (name, spec.get("validationActions"), spec.get("failurePolicy")))
    if not status.get("conditionStatus", {}).get("ready"):
        bad.append("%s is not ready" % name)
if bad:
    sys.exit("FAIL: hardened: validating policies: " + "; ".join(bad))
print("ok:   hardened: %d validating policies stored, ready, Deny, failing closed" % len(items))
' || fail=1
fi

# 3. Every test resource, through the real admission chain.
kubectl apply -f "${REPO_ROOT}/tests/fixtures/admission.yaml" >/dev/null
kubectl create --dry-run=client -o json -f "${REPO_ROOT}/hardening/40-admission/tests/resources.yaml" \
  | python3 -I -c '
import json, re, subprocess, sys
state = sys.argv[1]
text, decoder, pos, items = sys.stdin.read(), json.JSONDecoder(), 0, []
while True:  # kubectl prints one JSON document per object, one after the other
    while pos < len(text) and text[pos].isspace():
        pos += 1
    if pos >= len(text):
        break
    obj, pos = decoder.raw_decode(text, pos)
    items.append(obj)

failures = 0
for obj in items:
    meta = obj["metadata"]
    what = "%s %s/%s" % (obj["kind"], meta["namespace"], meta["name"])
    expect = meta["annotations"]["kubeshield.io/expect"]
    if state == "baseline":
        expect = "allow"   # no policy is stored: everything must get through
    run = subprocess.run(["kubectl", "create", "--dry-run=server", "-o", "json", "-f", "-"],
                         input=json.dumps(obj), capture_output=True, text=True)
    answer = (run.stdout + run.stderr).strip()
    named = set(re.findall(r"Policy ([a-z0-9-]+) failed", answer))
    if expect == "allow":
        if run.returncode != 0:
            problem = "refused: " + answer[:300]
        else:
            created = json.loads(run.stdout)
            owner = created["metadata"].get("labels", {}).get("kubeshield.io/owner")
            want_owner = meta["namespace"] if (state == "hardened" and obj["kind"] == "Pod") else None
            if obj["kind"] == "Deployment":
                # The mutation is for pods only: a labelled template would restart workloads (autogen is off).
                owner = created["spec"]["template"]["metadata"].get("labels", {}).get("kubeshield.io/owner")
            problem = None if owner == want_owner else "owner label %r, expected %r" % (owner, want_owner)
        verdict = "accepted" + (" and labelled" if state == "hardened" and obj["kind"] == "Pod" else "")
    else:
        want = set(expect.split(":", 1)[1].split())
        if run.returncode == 0:
            problem = "accepted, expected a refusal by " + " ".join(sorted(want))
        elif not re.search(r"admission webhook \"[^\"]*kyverno[^\"]*\" denied the request", answer):
            problem = "refused, but not by Kyverno: " + answer[:300]
        elif named != want:
            problem = "refused by %s, expected exactly %s" % (" ".join(sorted(named)), " ".join(sorted(want)))
        else:
            problem = None
        verdict = "refused by " + " ".join(sorted(named))
    if problem:
        failures += 1
        print("FAIL: %s: %s: %s" % (state, what, problem), file=sys.stderr)
    else:
        print("ok:   %s: %-55s %s" % (state, what, verdict))
sys.exit(1 if failures else 0)
' "${STATE}" || fail=1

if [[ "${fail}" -ne 0 ]]; then
  exit 1
fi
echo "PASS: admission control matches the ${STATE} contract"
