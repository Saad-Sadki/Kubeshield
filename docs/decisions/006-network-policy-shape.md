# 006: Shape of the network layer (`hardening/30-network`)

**Context.** Phase 4 must replace the flat network of `shop` with explicit flows: the client namespace to
the frontend, frontend to backend, backend to database, DNS for every pod, and, because the backend keeps
a token on purpose (decision 003), the backend to the Kubernetes API. Cilium is the enforcing plugin
(decision 001) and accepts both the standard `NetworkPolicy` and its own `CiliumNetworkPolicy`.

**Options.**
- (a) Standard `NetworkPolicy` only, the API server reached through an `ipBlock` on the control-plane IP.
- (b) `CiliumNetworkPolicy` for everything (entities, L7 rules, DNS-aware rules).
- (c) Standard `NetworkPolicy` for every pod-to-pod flow and DNS, plus one `CiliumNetworkPolicy` for the API
  server only.

And for the layout: one policy per allowed flow, or one policy per workload holding its ingress and egress.

**Choice.** (c), one policy per workload, plus `default-deny` and `allow-dns` for the whole namespace.
- (a) does not work on Cilium: the API server listens on a node IP, which Cilium gives a reserved identity
  (`kube-apiserver`, `remote-node`). An `ipBlock` does not select cluster identities, so the rule would
  never match and attack 01 would turn into a network timeout (ERROR) instead of RBAC's 403. `toEntities:
  [kube-apiserver]` names it directly and survives a change of the control-plane IP.
- (b) would tie every rule to Cilium. Standard `NetworkPolicy` is what a reader knows and what any
  enforcing plugin understands; the Cilium-specific part stays one small, commented file.
- One policy per workload reads like the architecture ("what may the backend do?") and gives 6 objects
  instead of about 10, each of which `tests/network-drift.sh` proves necessary.

**Measured before writing the rules** (experiment in Phase 4, session 2): with `kubeProxyReplacement:
false`, Cilium still translates a Service's ClusterIP to the chosen pod *before* checking policy, so a rule
allowing `podSelector: app=backend` also allows traffic sent to the backend Service, and Hubble reports the
drop against the destination pod's identity. Without this, every rule would have needed the Service IPs.

**Consequence.**
- Under default-deny in both directions, one flow needs an egress rule on the sender AND an ingress rule on
  the receiver; removing either side breaks it. `tests/network-drift.sh` checks each policy is load-bearing.
- `scripts/baseline.sh` deletes `ciliumnetworkpolicies` by label as well as `networkpolicies`.
- The kubelet's health probes come from the node (identity `host`), which Cilium allows by default; no
  probe is defined today, but adding one needs no new rule.
- A new workload in `shop` is isolated until someone writes its rule: that is what `default-deny` buys, and
  the `stray` pod of `tests/reachability.sh` is there to prove it.
