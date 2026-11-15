# KubeShield status

Last updated: 2026-11-15 (session 5)

## Current phase
Phase 3: Pod hardening. State: done (acceptance test passed this session; check question not yet answered by the owner)

## Done
- Phase 0: acceptance test passed (2026-10-26)
- Phase 1: acceptance test passed (2026-10-28): `make baseline` left frontend, backend and database Running in `shop`, and `make test` printed `PASS: audit entry ...: kubernetes-admin created deployment shop/frontend (HTTP 201)`
- Phase 2: acceptance test passed (2026-11-15): `make baseline` then attacks 01, 03, 08 printed ALLOWED x3; `make harden` then the same attacks printed BLOCKED x3, twice in a row, with the denial in `results/hardened.jsonl`; `make test` green in both states; a second `make baseline` and a second `make harden` both succeeded
- Phase 3: acceptance test passed (2026-11-15): see "This session" for the exact commands and output

## This session
- `attacks/02-privileged-hostpath.sh` and `attacks/07-root-writable-nolimits.sh`: evidence-producing attacks (host hostname/files/processes read through a hostPath+hostPID+privileged pod; uid=0, writable rootfs, uncapped cgroup read back from inside a container), saved under `results/evidence/` (gitignored)
- `hardening/20-pod-security/`: labels `shop` with `pod-security.kubernetes.io/{enforce,warn,audit}=restricted` (version-pinned `v1.34`), built on top of `app/overlays/hardened` so the Namespace keeps one owner (decision 005)
- `app/overlays/hardened/security-{frontend,backend,database}.yaml`: non-root user (exact image UID: nginx 101, postgres 70, python's "nobody" 65534), read-only root filesystem, `allowPrivilegeEscalation: false`, all capabilities dropped (`NET_BIND_SERVICE` added back for nginx only), `RuntimeDefault` seccomp, requests/limits, `emptyDir` only where a workload writes
- `scripts/scan.sh` + `KUBESCAPE_VERSION=v4.0.21` pinned in `versions.env`: NSA framework score for `shop`, saved under `docs/kubescape/{baseline,hardened}.{json,txt}`
- **Acceptance test:** `make harden` then `bash attacks/02-*.sh` and `bash attacks/07-*.sh` printed `BLOCKED` x2 (PodSecurity "restricted" denial), all three workloads `Running`/`Ready`, `make test` green -- repeated twice. `make baseline` then the same two attacks printed `ALLOWED` x2 again, `make test` green. Re-ran `make harden` to leave the cluster hardened.

## Decisions
- Attack image reuse and host-state proofs, not static YAML claims (`docs/decisions/004-attack-02-07-design.md`)
- Pod Security layer built on top of the hardened overlay, not a bare Namespace patch, to avoid a two-owner `kubectl apply` clobber on the Namespace's labels (`docs/decisions/005-pod-security-layer-shape.md`)

## Problems and open questions
- Fixed: postgres `CrashLoopBackOff` on the first hardening attempt. Mounting the emptyDir straight at PGDATA left it owned `root:70` (fsGroup changes group, not owner); postgres's entrypoint could not `chmod` a directory it didn't own. Fixed by mounting one level up, at `/var/lib/postgresql`, so the entrypoint creates (and owns) PGDATA itself. Detail in `security-database.yaml` and `docs/concepts.md`
- `hardening/20-pod-security` rebuilds the whole hardened overlay rather than patching only the Namespace, so `scripts/harden.sh` step 2 and this layer both apply the same Deployments; harmless (every apply is a complete desired state) but worth knowing before adding a Phase 4/5 layer that also touches a shared object -- see decision 005's consequence note
- kubescape needed installing by hand (pinned `v4.0.21` binary from GitHub releases, not the `latest` install script); not yet wired into any CI
- Phase 4 will still need an egress allow from the backend to the API server, or attack 01 turns into a timeout (ERROR) -- carried over from Phase 2
- `make` runs only in WSL; pipe a script over stdin to `wsl bash -l`

## Concepts to review in the Claude Project
- Capabilities, mount/PID/user namespaces and cgroups: which Linux feature each insecure setting in the baseline weakens, and what Pod Security's "restricted" level does and does not check (admission-time, declarative -- it never inspects the image)
- Check question Phase 3 (not yet answered): What can an attacker do from a privileged pod that mounts the host filesystem? Owner records the answer in `docs/concepts.md`, using the evidence in `results/evidence/02-host-access-baseline.txt`
- Check question Phase 2 (still open, not marked answered): Why is a mounted ServiceAccount token a credential, and why does the scope of a binding (Role versus ClusterRole) matter?
- Phase 1 check question: owner's draft is in `docs/concepts.md`
- Worth double-checking: the kubescape NSA score interpretation (46.6% baseline -> 71.7% hardened) and whether the remaining failed controls really are all Phase 4/5 territory, not something this phase missed

## Next
- Phase 4, session 1: add the outside listener container, write attacks 04 (frontend to database) and 05 (backend to outside listener), confirm ALLOWED in the baseline, write `tests/reachability.sh`. Cluster is currently left in the hardened state
