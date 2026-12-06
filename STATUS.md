# KubeShield status

Last updated: 2026-12-06 (session 7)

## Current phase
Phase 5: Admission control (K5). State: done (acceptance test passed this session; check question not yet answered by the owner)

## Done
- Phase 0: acceptance test passed (2026-10-26)
- Phase 1: acceptance test passed (2026-10-28)
- Phase 2: acceptance test passed (2026-11-15): attacks 01, 03, 08 ALLOWED after `make baseline`, BLOCKED after `make harden`
- Phase 3: acceptance test passed (2026-11-15): attacks 02 and 07 BLOCKED when hardened, all three workloads Running and Ready
- Phase 4: acceptance test passed (2026-12-05): reachability test passes hardened and fails when any of the 6 network policies is removed
- Phase 5: acceptance test passed (2026-12-06): see "This session"

## This session
- All three Phase 5 sessions in one: Kyverno v1.19.2 (chart 3.9.2) pinned and installed by `make up` (`scripts/install-kyverno.sh`); CLI v1.19.2 installed by hand in `~/.local/bin` (checksum verified)
- Attack `06-untrusted-image.sh` (restricted-compliant pod, only its image `quay.io/prometheus/busybox:latest` is wrong): ALLOWED in baseline first, then BLOCKED by Kyverno naming `disallow-latest-tag` and `restrict-image-registries`
- `hardening/40-admission/`: 6 CEL `ValidatingPolicy` (Deny, failurePolicy Fail, all non-system namespaces), 1 `MutatingPolicy` (default `kubeshield.io/owner` label on new pods), 1 `PolicyException` (one netshoot digest in `sandbox`, expires 2027-06-30); `audit-mode/` + `make admission-audit` -> `docs/admission/policy-reports-baseline.txt` (24 would-be rejections)
- `make harden` applies admission first and `make baseline` removes the policies (controller stays); both wait for enforcement (`scripts/wait-admission.sh`). Tests: `tests/kyverno-check.sh` (offline `kyverno test`, 21 good/bad resources, 127 verdicts) and `tests/admission-check.sh` (live dry-run contract) in `make test`; policy -> attack table in `docs/admission/README.md`
- **Acceptance test**, twice in a row: `make baseline` -> attacks 01-08 all ALLOWED, Kyverno 4/4 controllers up with 0 policies, `make test` green; `make harden` -> attacks 01-08 all BLOCKED, 06 evidence `admission webhook "vpol.validate.kyverno.svc-fail" denied the request: Policy restrict-image-registries failed ...; Policy disallow-latest-tag failed ...`, `kyverno test` 139 passed/0 failed, `make test` green. Cluster left hardened

## Decisions
- CEL `policies.kyverno.io/v1` kinds instead of the deprecated `ClusterPolicy`; v1.19.2 over fresh v1.20.0; cluster-wide minus system namespaces; validation fails closed, mutation fails open; admission applied before the app in `make harden`; five conditions for an acceptable exception (`docs/decisions/008-admission-policy-shape.md`)

## Problems and open questions
- Fixed, worth knowing: `tests/audit-check.sh` (Phase 1) failed after Kyverno arrived: `FAIL: no audit entry for the creation of deployment shop/frontend`. Kyverno makes ~70% of audit traffic, the 50 MB log rotated (`audit-2026-12-06T01-34-15.845.log`) and the test read only `audit.log`. It now creates its own zero-replica Deployment, finds that creation (HTTP 201, level Request) in all audit files, and deletes it
- Open, for Phase 6: with `audit-log-maxsize 50` / `maxbackup 3`, the audit log keeps only hours of history under Kyverno. The report must read rotated files and run right after the attacks; or trim Kyverno's read-only noise in `cluster/audit-policy.yaml` (needs an API server restart or cluster rebuild, which could also fix the single-file audit-policy mount problem noted in Phase 4)
- Traps found (all guarded now): CEL `image()` names Docker Hub `index.docker.io`; `kyverno test` counts `Excluded` rows as passes; `kyverno apply` loads 0 policies from kustomize output and still reports "fail: 0"
- When Windows runs a script directly as WSL's top-level login shell (`wsl bash -l script.sh`), the exit code seen in Git Bash is unreliable (1 for a passing `audit-check.sh`, 0 for a failing `make test`). Judge by output, or run `make` inside WSL as usual
- Still open from before: kubescape installed by hand (now also the Kyverno CLI); `kubeconform` not wired into `make lint` (would need the Cilium and Kyverno CRD schemas); a pre-existing yamllint line-length *warning* in `hardening/10-rbac/backend-role.yaml`

## Concepts to review in the Claude Project
- Request path: authentication -> RBAC -> mutating admission -> schema validation -> validating admission (Pod Security plugin, then webhooks) -> etcd; audit vs enforce (`validationActions`); webhook failure policy; Kyverno autogen for pod controllers; mutation only at creation; PolicyException scope and expiry (summary in `docs/concepts.md`, Phase 5)
- Check question Phase 5 (not yet answered): Where does admission run relative to authentication and RBAC, and why does that order matter?
- Still open, not marked answered: check questions of Phase 2, Phase 3 and Phase 4
- Worth double-checking: the claim that `PodSecurity` runs before `ValidatingAdmissionWebhook` so Kyverno never sees attacks 02/07 in `shop` (observed: only Pod Security's message comes back; derived from the plugin order, not traced in Kyverno's logs); and whether failing closed (`failurePolicy: Fail`) is the right trade-off for a real cluster

## Next
- Phase 6 (Attack runner and report), session 1: write `attacks/run-all.sh` to run attacks 01-08 for the current state and write `results/<state>.json`, exiting non-zero on any ERROR; decide how the report reads the rotating audit log
