# 007: How a network attack proves BLOCKED, and when a state counts as enforced

**Context.** RBAC and Pod Security refuse with a message naming the control (`is forbidden: User ...`,
`violates PodSecurity "restricted"`), which `attacks/lib.sh` requires before it says BLOCKED. A network
policy sends nothing back: Cilium drops the packet and the attacker sees a timeout. But a timeout is also
what a dead pod, a typo in a host name or a broken DNS looks like, and decision 002 says a failure for the
wrong reason must never count as a block.

A second problem appeared while testing: right after `make harden`, attacks 04 and 05 were ALLOWED, and a
few seconds later BLOCKED. `kubectl apply` returns once the API server has *stored* a policy; every Cilium
agent then still has to compute it and rebuild the BPF program of each selected pod.

**Options for the proof.**
- (a) Treat a timeout as BLOCKED in the hardened state only.
- (b) Configure Cilium to answer denied packets with an ICMP error, and match that.
- (c) After a failed connection, ask Cilium's flow log (Hubble) for a `Policy denied DROPPED` record of
  that exact flow (source pod, destination pod or IP, port, since the attempt started).

**Options for the timing.** Sleep a fixed time after applying; retry the attack; or wait for Cilium to
report that every endpoint runs the new policy revision.

**Choice.** (c), and wait for the revision.
- (a) breaks the project's one rule: an ERROR could hide as a block.
- (b) changes Cilium's behaviour for the sake of the test and is not the default anyone runs.
- (c) is positive evidence from the enforcing component itself, the network equivalent of the API server's
  Forbidden message. Hubble runs inside each agent (no relay, no UI), and the `hubble` CLI is in the agent
  image, so `policy_drop` in `attacks/lib.sh` runs it with `kubectl exec` on the source pod's node, where
  egress is enforced. The record is saved as evidence under `results/evidence/`.
- `scripts/wait-network.sh` waits, on each agent, until its rule set for `shop` equals the policies the API
  server holds, then runs `cilium-dbg policy wait <revision>`. Both `make harden` and `make baseline` call
  it. A fixed sleep guesses; retrying the attack would hide a real gap between "applied" and "enforced".

**Consequence.**
- Hubble is enabled in `cluster/cilium-values.yaml`; its ring buffer holds the last 4095 flows per node.
  An attack queries it seconds after its own attempt, so that is ample. A long burst can overflow it: the
  drift test (6 policies x 2 matrix runs) did, and Hubble then emits a `lost_events` record, which
  `scripts/hubble-drops.sh` counts in its report instead of hiding.
- The query is bounded by a timestamp taken just before the attempt, so a drop left over from an earlier
  run cannot be counted. The WSL and node clocks were checked to agree; a large clock skew would make
  network attacks report ERROR (safe direction), not a false BLOCKED.
- `tests/reachability.sh` does not need Hubble: it asserts which cells are open or closed. Its "closed" is
  shown to be caused by policy by `tests/network-drift.sh` (remove a policy, the cell reopens).
- Lesson recorded for the report: "hardened" is a property of the running datapath, not of the stored
  objects.
