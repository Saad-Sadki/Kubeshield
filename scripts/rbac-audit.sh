#!/usr/bin/env bash
# List what each ServiceAccount in `shop` may do with the three most dangerous RBAC powers.
# Uses `kubectl auth can-i --as=...`, so the answer is what the API server would decide right now.
# Usage: rbac-audit.sh          print the table
#        rbac-audit.sh --save   also write `can-i --list` for each identity to docs/rbac/<state>/
set -euo pipefail

# shellcheck source=common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
require_tools kubectl
guard_context

SAVE=0
[[ "${1:-}" == "--save" ]] && SAVE=1

STATE="$(kubectl get namespace shop -o jsonpath='{.metadata.labels.kubeshield\.io/state}')"
echo "State: ${STATE}"
printf '%-34s %-12s %-12s %-10s %-10s\n' IDENTITY "READ-SECRETS" "EXEC-PODS" "CREATE-CRB" "CREATE-RB"

# Every ServiceAccount in shop. The default account is included: pods without serviceAccountName use it.
for sa in $(kubectl -n shop get serviceaccounts -o jsonpath='{.items[*].metadata.name}'); do
  who="system:serviceaccount:shop:${sa}"
  # can-i exits 1 when the answer is "no", so `|| true` keeps set -e from stopping the loop.
  secrets="$(kubectl auth can-i get secrets --all-namespaces --as="${who}" 2>/dev/null || true)"
  exec_="$(kubectl auth can-i create pods --subresource=exec -n shop --as="${who}" 2>/dev/null || true)"
  crb="$(kubectl auth can-i create clusterrolebindings --as="${who}" 2>/dev/null || true)"
  rb="$(kubectl auth can-i create rolebindings -n shop --as="${who}" 2>/dev/null || true)"
  printf '%-34s %-12s %-12s %-10s %-10s\n' "${sa}" "${secrets}" "${exec_}" "${crb}" "${rb}"
  if [[ "${SAVE}" -eq 1 ]]; then
    mkdir -p "${REPO_ROOT}/docs/rbac/${STATE}"
    {
      echo "# kubectl auth can-i --list --as=${who} (state: ${STATE})"
      echo "# cluster-wide, then namespace shop"
      kubectl auth can-i --list --as="${who}" || true
      echo
      kubectl auth can-i --list -n shop --as="${who}" || true
    } >"${REPO_ROOT}/docs/rbac/${STATE}/${sa}.txt"
  fi
done
