# 004: How attacks 02 and 07 prove their goal, and what image they use

**Context.** Attacks 02 and 07 (Phase 3, session 1) must each prove a real condition on the node or inside the
container, not just that a Pod object was created, and must do so with no image pull available beyond what the
kind nodes already hold (`versions.env` pins `IMAGE_FRONTEND`/`IMAGE_BACKEND`/`IMAGE_DATABASE`; nothing in this
project assumes internet access from inside the cluster at attack time).

**Options.**
- Image for the attacker container: (a) pull a dedicated tool image (e.g. `alpine`, `busybox`) tagged and pinned
  for this purpose, or (b) reuse `IMAGE_BACKEND` (`python:3.13.7-alpine`), already present on both kind nodes from
  `make baseline`, which is Alpine-based and so ships BusyBox `sh`, `ps`, `id`, `ls`, `cat`.
- Proof of host access (attack 02): (a) trust that the Pod applied with `privileged: true` + `hostPath: /` means
  access was real, or (b) have the pod read something from the mount that can be checked against a value Kubernetes
  itself reports for that node, so the proof cannot be faked by a pod that mounted nothing.
- Proof of "no limits" (attack 07): (a) check that the Pod spec has no `resources.limits` (a static claim), or
  (b) read back the cgroup ceiling the kernel actually gave the running container.

**Choice.** (b) in all three cases.
- Reusing `IMAGE_BACKEND` avoids adding a new pinned image and a new pull for a one-line shell script, and keeps
  every image in the project traceable to `versions.env`.
- Attack 02 reads `/host/etc/hostname` through the mount and compares it to `spec.nodeName` that the API server
  recorded for the Pod; a match is only possible if the mount really exposes that node's filesystem, not some other
  path. The rest of the evidence (kubelet config and PKI directory listing, a write-then-remove of a host file,
  `ps` showing node-wide processes via `hostPID`) is kept as a file under `results/evidence/` for the write-up.
- Attack 07 reads `/sys/fs/cgroup/memory.max` and `cpu.max` from inside the container. cgroup v2 writes the literal
  string `max` when no limit was set and a number otherwise, so this is a direct observation of what the kernel
  will actually enforce, not a guess from the YAML.

**Consequence.**
- Both scripts depend on cgroup v2 paths (`/sys/fs/cgroup/memory.max`, `cpu.max`); if the kind node image changes to
  something still on cgroup v1, these specific checks would need `memory.limit_in_bytes` instead and should fail
  as ERROR (goal marker not seen), not silently pass.
- Pod Security's `restricted` level blocks attacks 02 and 07 by refusing `privileged`, `hostPath`, `hostPID` and
  `runAsUser: 0` at admission (session 2). It does not look at `readOnlyRootFilesystem` or `resources.limits`, so
  those two conditions in attack 07 are closed by the app's own hardened overlay, not by Pod Security; Kyverno
  (Phase 5) is the later layer meant to enforce them on manifests it does not control.
- Evidence files under `results/evidence/` are regenerated on every attack run (one per state) and are not meant to
  be committed verbatim across sessions; `.gitignore` already ignores `results/*.jsonl` and should be extended to
  ignore `results/evidence/` too so stale host data (node name, PKI listing) never lands in the repo by accident.
