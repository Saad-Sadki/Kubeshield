#!/usr/bin/env bash
# Wait until Cilium ENFORCES the network policies that exist in namespace shop, on every node.
#
# Why: `kubectl apply` of a NetworkPolicy returns as soon as the API server has stored it. Each Cilium agent
# then learns about it, computes the new rules and rebuilds the BPF program of every pod it selects. In
# between, traffic still follows the OLD rules. Phase 4 hit this: attacks 04 and 05 run seconds after
# `make harden` were ALLOWED, and BLOCKED a few seconds later. A state is only "hardened" once enforced.
#
# How, on each agent:
#   1. poll until the agent's own rule set for shop holds exactly the policy names the API server has now
#      (covers additions by make harden and removals by make baseline or tests/network-drift.sh)
#   2. read the agent's policy revision and run `cilium-dbg policy wait <revision>`, Cilium's own command
#      that blocks until every endpoint on that node has been regenerated with that revision.
set -euo pipefail

# shellcheck source=common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
require_tools kubectl python3
guard_context

NS=shop
want="$(kubectl get networkpolicies,ciliumnetworkpolicies -n "${NS}" \
  -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' | sort -u | tr '\n' ' ')"

for agent in $(kubectl -n kube-system get pod -l k8s-app=cilium -o jsonpath='{.items[*].metadata.name}'); do
  rev=""
  for _ in $(seq 1 60); do
    # Prints "<revision>|<sorted names of the agent's rules that come from a policy in shop>".
    state="$(kubectl -n kube-system exec "${agent}" -c cilium-agent -- cilium-dbg policy get -o json |
      python3 -I -c '
import json, sys
ns = sys.argv[1]
d = json.load(sys.stdin)
rules = json.loads(d.get("policy") or "[]") or []
names = set()
for r in rules:
    labels = {l.get("key"): l.get("value") for l in r.get("labels") or []}
    if labels.get("io.cilium.k8s.policy.namespace") == ns:
        names.add(labels.get("io.cilium.k8s.policy.name"))
print("%s|%s" % (d.get("revision"), " ".join(sorted(names)) + (" " if names else "")))
' "${NS}")"
    if [[ "${state#*|}" == "${want}" ]]; then
      rev="${state%%|*}"
      break
    fi
    sleep 1
  done
  if [[ -z "${rev}" ]]; then
    echo "ABORT: ${agent} still has policies '${state#*|}' for ${NS}, expected '${want}' after 60s" >&2
    exit 1
  fi
  kubectl -n kube-system exec "${agent}" -c cilium-agent -- \
    cilium-dbg policy wait "${rev}" --max-wait-time 120 >/dev/null
  echo "${agent}: enforcing policy revision ${rev} (${NS}: ${want:-no policies})"
done
