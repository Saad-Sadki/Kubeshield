# KubeShield status

Last updated: 2026-12-07 (session 9)

## Current phase
Phase 7: Continuous integration. State: in progress (fast job green; cluster job not written)

## Done
- Phase 0: acceptance test passed (2026-10-26)
- Phase 1: acceptance test passed (2026-10-28)
- Phase 2: acceptance test passed (2026-11-15): attacks 01, 03, 08 ALLOWED after `make baseline`, BLOCKED after `make harden`
- Phase 3: acceptance test passed (2026-11-15): attacks 02 and 07 BLOCKED when hardened, all three workloads Running and Ready
- Phase 4: acceptance test passed (2026-12-05): reachability test passes hardened and fails when any of the 6 network policies is removed
- Phase 5: acceptance test passed (2026-12-06): attack 06 BLOCKED naming the Kyverno policies, `kyverno test` green
- Phase 6: acceptance test passed (2026-12-06): `make report` from a zero cluster, 8/8 ALLOWED in baseline, 8/8 BLOCKED hardened (check question not yet answered)

## This session
- Repo published at `github.com/Saad-Sadki/Kubeshield` (public, branch `main`), after a scan of the whole history found no secrets
- Fast job in `.github/workflows/ci.yml`: shellcheck, yamllint, kubeconform on every kustomization, Kyverno tests; `contents: read`; tools pinned with checksums in `versions.env`
- `make lint` now runs the same three static checks as CI, including kubeconform with an exact skip list (21 custom resources)
- **Result:** GitHub run #1 green (https://github.com/Saad-Sadki/Kubeshield/actions/runs/47871419987); `make test` green, cluster hardened. Phase 7 acceptance test not yet run
- Checked that it fails when it should (on a scratch copy, not on GitHub): wrong schema address, vanished expected skip, misspelled field, empty layer, unquoted variable, duplicate YAML key, weakened Kyverno rule

## Decisions
- CI downloads checksummed releases itself and runs the same `make` targets as a developer (`docs/decisions/010-ci-fast-job.md`)

## Problems and open questions
- `docs/concepts.md` is now local only (gitignored, owner's choice); earlier commits still contain it. `PROJECT.md` Phase 8 and the definition of done expect it in the published repo, so decide before publishing
- Fixed, present since Phase 5: `make baseline` and `make harden` failed on a fresh cluster (`FAIL: after 2 minutes Kyverno admission is not open: wanted unlabelled|unlabelled, got other|other`). The admission probe used namespace `shop` before it existed; it now uses `default`. The old cluster hid it
- Fixed: `tests/audit-check.sh` would fail on a cluster whose audit log had not rotated yet (`cat audit-*.log` exits 1, `pipefail`)
- Fixed: the report first attached a 403 to attack 08's successful baseline exec. `kubectl exec` tries a WebSocket `get` (refused, `dev-user` holds only `create`) and falls back to a `create`; the last request is now kept
- Added a database readiness probe as prevention: no failure was reproduced (it listens within a second here), but a slower machine could give attack 04 a spurious ERROR
- Still open: after a Docker Desktop restart the control plane has stayed `Exited (127)` (not this session; `docker start kubeshield-control-plane` fixes it). Matters for the Phase 8 quick start
- For the cluster job: the cycle needs internet (image pulls, quay.io for attack 06, the kubescape framework); CI must also install kind, helm and kubescape at pinned versions
- The fast job does not notice a Kyverno policy switched from `Deny` to `Audit` (tried: passed); only the cluster checks do
- One yamllint line-length *warning* in `hardening/10-rbac/backend-role.yaml` (shows as an annotation on each CI run)
- Right after Docker Desktop starts, wait until every pod is Ready before `make test` (this session it failed on the Kyverno webhook while Cilium was still booting)
- Before publishing (Phase 8): `docs/report.md` cites `results/evidence/` files that are not committed (the report says so)

## Concepts to review in the Claude Project
- CI, workflow, job, step, runner; pinning by commit SHA and by checksum; the `contents: read` token; why a check must be able to fail (a skipped resource looks like a pass)
- Check question Phase 7 (not yet asked, phase not finished): Why pin actions to commit SHAs and restrict the token permissions?
- Still open, not marked answered: check questions of Phase 2, 3, 4, 5 and 6

## Next
- Phase 7, step two, after the owner's go-ahead: the cluster job (kind, full cycle, `tests/expected.json`, report artifact). It must run on pull requests, or the acceptance test (a PR deleting a network policy fails) cannot pass
