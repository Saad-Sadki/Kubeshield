# KubeShield status

Last updated: 2026-12-05 (session 6)

## Current phase
Phase 4: Network isolation (K4). State: done (acceptance test passed this session; check question not yet answered by the owner)

## Done
- Phase 0: acceptance test passed (2026-10-26)
- Phase 1: acceptance test passed (2026-10-28): `make baseline` left frontend, backend and database Running in `shop`, and `make test` printed `PASS: audit entry ...: kubernetes-admin created deployment shop/frontend (HTTP 201)`
- Phase 2: acceptance test passed (2026-11-15): attacks 01, 03, 08 ALLOWED after `make baseline`, BLOCKED after `make harden`, denial recorded in `results/hardened.jsonl`
- Phase 3: acceptance test passed (2026-11-15): attacks 02 and 07 BLOCKED when hardened, all three workloads Running and Ready
- Phase 4: acceptance test passed (2026-12-05): see "This session"

## This session
- Outside listener (`scripts/listener.{sh,py}`, a hardened Docker container on the kind network, started by `make up`), attacks `04-lateral-movement.sh` (frontend speaks postgres to the database) and `05-egress-exfiltration.sh` (backend sends a nonce the listener must log); Hubble enabled (agent-local, no relay/UI)
- `hardening/30-network/`: default-deny both ways, `allow-dns`, one policy per workload, one `CiliumNetworkPolicy` backend -> `kube-apiserver` (decision 006). `scripts/wait-network.sh` makes `make harden`/`make baseline` return only once every Cilium agent enforces the new policy revision (decision 007)
- `tests/reachability.sh` (in `make test`): 4 sources x 7 destinations, 22 cells, contract per state; `tests/network-drift.sh` (`make drift`); `scripts/hubble-drops.sh` (`make drops`) -> `docs/network/hubble-drops-hardened.txt`; kubescape hardened 71.7% -> 79.5%
- Attacks 01 and 08 now pick a live pod (`live_pod` in `scripts/common.sh`), not one still Terminating from the previous state
- **Acceptance test:** `make drift` (hardened) printed `PASS: removing any one of the 6 network policies makes the reachability test fail`, every policy restored and the matrix passing again after each, run twice. Also, twice in a row: `make baseline` then all 7 attacks ALLOWED, `make harden` then all 7 BLOCKED (04 and 05 with a Hubble `Policy denied DROPPED` record), `make test` green in both states, all three workloads Running/Ready. Cluster left hardened

## Decisions
- Standard NetworkPolicy per workload plus one CiliumNetworkPolicy for the API server, which `ipBlock` cannot match on Cilium (`docs/decisions/006-network-policy-shape.md`)
- A network attack is BLOCKED only with Hubble's policy-drop record for that flow, never on a timeout; states wait for Cilium's policy revision (`docs/decisions/007-proving-a-network-block.md`)

## Problems and open questions
- Fixed, worth knowing: after a Docker Desktop restart the control plane stayed `Exited (127)`: `error mounting ".../docker-desktop-bind-mounts/Ubuntu/..." to rootfs at "/etc/kubernetes/policies/audit-policy.yaml": ... not a directory`. The single-file bind mount of `cluster/audit-policy.yaml` (kind-config) loses its WSL source when Docker Desktop restarts; `docker start kubeshield-control-plane` once WSL is up fixed it. Not changed yet: mounting the `cluster/` directory instead of one file would likely avoid it (needs a cluster rebuild to test)
- Fixed: attacks 04/05 were ALLOWED for a few seconds after `make harden` (policy stored, not yet enforced) -> `scripts/wait-network.sh`
- Fixed: attack 01 gave `ERROR ... HTTP_401` once: it exec'd into the old backend pod still Terminating, whose ServiceAccount `shop-admin` harden had just deleted
- The baseline's `latest` images are Debian (no busybox `nc`/`nslookup`); probes fall back to `bash /dev/tcp` and `getent`
- Hubble's ring buffer (4095 flows per node) overflowed during the drift test (`lost_events`); harmless for attacks, reported by `make drops`
- Still open from before: kubescape installed by hand; `kubeconform` is not wired into `make lint` (it would also need the Cilium CRD schema for `CiliumNetworkPolicy`); `make` runs only in WSL (`wsl bash -l <script>`)

## Concepts to review in the Claude Project
- Flat pod network; NetworkPolicy stored vs enforced (CNI); isolation per direction and the two allows a flow needs under default-deny; DNS as egress; Cilium identities (`world`, `kube-apiserver`) and Service translation before policy; Hubble as proof of a drop (summary in `docs/concepts.md`, Phase 4)
- Check question Phase 4 (not yet answered): Why does NetworkPolicy do nothing without an enforcing network plugin, and why must DNS be allowed explicitly under default-deny egress?
- Still open, not marked answered: check questions of Phase 2 (ServiceAccount token as a credential, Role vs ClusterRole) and Phase 3 (privileged pod with host filesystem)
- Worth double-checking: why removing an *allow* policy closes cells instead of opening them (drift table in `docs/concepts.md`), and the claim in decision 006 that Cilium translates ClusterIPs before policy even with `kubeProxyReplacement: false` (measured here, not taken from docs)

## Next
- Phase 5 (Admission control, K5), session 1: pin `KYVERNO_VERSION` in `versions.env`, install Kyverno with helm excluding system namespaces, write attack 06 (image tagged `latest` from an unapproved registry) and confirm it ALLOWED in the baseline
