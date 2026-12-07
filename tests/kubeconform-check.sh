#!/usr/bin/env bash
# Phase 7 test, OFFLINE (no cluster, no context guard; it does download the schemas): render every kustomization
# under app/ and hardening/ and validate it against the Kubernetes schemas.
#
# kubeconform has no schema for custom resources (Cilium, Kyverno) and skips them. Skipping is silent success,
# and a wrong schema address would skip EVERYTHING and still exit 0. So the skipped resources must be exactly the
# list in tests/kubeconform-skipped.txt, and every rendered resource must appear in kubeconform's answer.
set -euo pipefail

# shellcheck source=../scripts/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../scripts/common.sh"
require_tools kubectl kubeconform python3

installed="$(kubeconform -v)"
if [[ "${installed}" != "${KUBECONFORM_VERSION}" ]]; then
  echo "FAIL: kubeconform ${installed} on PATH, versions.env pins ${KUBECONFORM_VERSION}." >&2
  exit 1
fi

# The schemas of the Kubernetes version the kind node runs, taken from one fixed commit.
kube_version="${KIND_NODE_IMAGE##*:v}"
schemas="https://raw.githubusercontent.com/yannh/kubernetes-json-schema/${KUBE_SCHEMA_COMMIT}"
schemas+="/{{.NormalizedKubernetesVersion}}-standalone{{.StrictSuffix}}/{{.ResourceKind}}{{.KindSuffix}}.json"

tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT
cd "${REPO_ROOT}"

targets="$(find app hardening -name kustomization.yaml -printf '%h\n' | LC_ALL=C sort)"
for target in ${targets}; do
  kubectl kustomize "${target}" >"${tmp}/render.yaml"
  rendered="$(grep -c '^kind:' "${tmp}/render.yaml" || true)"
  # -strict refuses unknown fields (a misspelled key). The exit code is ignored here because the statuses are
  # read below; if kubeconform produced no report at all, reading it fails.
  kubeconform -strict -ignore-missing-schemas -kubernetes-version "${kube_version}" \
    -schema-location "${schemas}" -output json -verbose <"${tmp}/render.yaml" >"${tmp}/report.json" || true
  python3 -I -c '
import json, sys
target, rendered, report, skipped = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
with open(report) as f:
    resources = json.load(f)["resources"]
bad = [r for r in resources if r["status"] not in ("statusValid", "statusSkipped")]
for r in bad:
    print("FAIL: %s: %s %s: %s" % (target, r["kind"], r["name"], r["msg"]), file=sys.stderr)
if bad:
    sys.exit(1)
if rendered == 0 or len(resources) != rendered:
    sys.exit("FAIL: %s renders %d resources, kubeconform reported %d" % (target, rendered, len(resources)))
with open(skipped, "a", newline="\n") as f:
    for r in resources:
        if r["status"] == "statusSkipped":
            f.write("%s %s %s %s\n" % (target, r["version"], r["kind"], r["name"]))
valid = sum(r["status"] == "statusValid" for r in resources)
print("ok   %s: %d valid, %d skipped" % (target, valid, rendered - valid))
' "${target}" "${rendered}" "${tmp}/report.json" "${tmp}/skipped"
done

touch "${tmp}/skipped"
LC_ALL=C sort "${tmp}/skipped" >"${tmp}/actual"
grep -vE '^(#|[[:space:]]*$)' tests/kubeconform-skipped.txt | LC_ALL=C sort >"${tmp}/expected"
if ! diff -u --label expected --label actual "${tmp}/expected" "${tmp}/actual" >&2; then
  echo "FAIL: the skipped resources are not the ones in tests/kubeconform-skipped.txt (- expected, + actual)" >&2
  exit 1
fi
echo "PASS: kubeconform ($(wc -l <"${tmp}/actual") resources skipped, exactly the expected custom resources)"
