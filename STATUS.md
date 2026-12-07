# KubeShield status

Last updated: 2026-12-07 (session 9)

## Current phase
Phase 7: Continuous integration. State: done (check question asked, not yet answered)

## Done
- Phase 0: acceptance test passed (2026-10-26)
- Phase 1: acceptance test passed (2026-10-28)
- Phase 2: acceptance test passed (2026-11-15): attacks 01, 03, 08 ALLOWED after `make baseline`, BLOCKED after `make harden`
- Phase 3: acceptance test passed (2026-11-15): attacks 02 and 07 BLOCKED when hardened, all three workloads Running and Ready
- Phase 4: acceptance test passed (2026-12-05): reachability test passes hardened and fails when any of the 6 network policies is removed
- Phase 5: acceptance test passed (2026-12-06): attack 06 BLOCKED naming the Kyverno policies, `kyverno test` green
- Phase 6: acceptance test passed (2026-12-06): `make report` from a zero cluster, 8/8 ALLOWED in baseline, 8/8 BLOCKED hardened (check question not yet answered)
- Phase 7: acceptance test passed (2026-12-07): run #3 on `main` green; PR #1, which deletes `default-deny`, failed. `main` run #13 green too (check question not yet answered)

## This session
- Repo published at `github.com/Saad-Sadki/Kubeshield` (public, branch `main`), after a scan of the whole history found no secrets
- `.github/workflows/ci.yml`: `fast` job (shellcheck, yamllint, kubeconform with an exact skip list, Kyverno tests, offline logic tests) and `cluster` job (`make up`, `make report`, `make test`, report uploaded as artifact); `contents: read`; actions pinned by commit, tools by checksum
- **Acceptance test passed:** run #3 on `main` green, both jobs (https://github.com/Saad-Sadki/Kubeshield/actions/runs/47883864766); PR #1, which deletes `default-deny`, failed with `fast` green and `cluster` red, `FAIL: hardened: client -> stray is open, expected closed` (run #6, https://github.com/Saad-Sadki/Kubeshield/actions/runs/47891715836). PR #1 is not to be merged
- Fast job checks seen failing on a scratch copy
- Minimal `README.md` with the CI badge; the full README is Phase 8

## Decisions
- CI downloads checksummed releases itself and runs the same `make` targets as a developer (`docs/decisions/010-ci-fast-job.md`)
- The cluster job runs on pull requests as well as on `main`: it is fast enough, and only it can catch a deleted network policy

## Problems and open questions
- Fixed: `tests/reachability.sh` could pass falsely, because a new `stray` pod was `Ready` before it listened. With a readiness probe on the test pods: `default-deny` removed and a new pod -> `FAIL` 3 of 3; policy present -> `PASS`. On PR #1, run #9 now fails inside `make report` with `client -> stray is open`; `main` run #8 green. An existing cluster needs the old `client` and `stray` pods deleted once
- PR #1 run #10 explained from its log: same expected failure. The `FAIL:` line (stderr) landed in the middle of the reachability table, and the failure step only matched lines starting with `FAIL`; fixed
- `main` run #7 (before the probe fix) failed in the baseline half: `frontend`, `backend` and `database` -> `stray` closed, expected open. Likely the same cause in the other direction (new `stray` not yet listening, longer than the retries); inferred from the annotations, its log not read. Runs #8 and #11 on `main`, after the fix, are green
- Possible same weakness, not reproduced: `frontend` and `backend` have no readiness probe, so right after a rollout a `closed` cell towards them could mean "not listening yet"
- `docs/concepts.md` is now local only (gitignored, owner's choice); earlier commits still contain it. `PROJECT.md` Phase 8 and the definition of done expect it in the published repo, so decide before publishing
- Fixed, present since Phase 5: `make baseline` and `make harden` failed on a fresh cluster (`FAIL: after 2 minutes Kyverno admission is not open: wanted unlabelled|unlabelled, got other|other`). The admission probe used namespace `shop` before it existed; it now uses `default`. The old cluster hid it
- Fixed: `tests/audit-check.sh` would fail on a cluster whose audit log had not rotated yet (`cat audit-*.log` exits 1, `pipefail`)
- Fixed: the report first attached a 403 to attack 08's successful baseline exec. `kubectl exec` tries a WebSocket `get` (refused, `dev-user` holds only `create`) and falls back to a `create`; the last request is now kept
- Added a database readiness probe as prevention: no failure was reproduced (it listens within a second here), but a slower machine could give attack 04 a spurious ERROR
- Still open: after a Docker Desktop restart the control plane has stayed `Exited (127)` (not this session; `docker start kubeshield-control-plane` fixes it). Matters for the Phase 8 quick start
- The cluster job depends on the internet (image pulls, quay.io for attack 06, the kubescape framework, which is not pinned) and the baseline uses `latest` images, so it can break without any change in the repo
- A push to a branch with an open pull request runs both jobs twice (`push` and `pull_request`); limiting `push` to `main` would avoid it
- The fast job does not notice a Kyverno policy switched from `Deny` to `Audit` (tried: passed); only the cluster checks do
- One yamllint line-length *warning* in `hardening/10-rbac/backend-role.yaml` (shows as an annotation on each CI run)
- Right after Docker Desktop starts, wait until every pod is Ready before `make test` (this session it failed on the Kyverno webhook while Cilium was still booting)
- Before publishing (Phase 8): `docs/report.md` cites `results/evidence/` files that are not committed (the report says so)

## Concepts to review in the Claude Project
- CI, workflow, job, step, runner, artifact; `needs`; pinning by commit SHA and by checksum; the `contents: read` token; `pipefail`; why a check must be able to fail
- Check question Phase 7 (asked, not yet answered): Why pin actions to commit SHAs and restrict the token permissions?
- Still open, not marked answered: check questions of Phase 2, 3, 4, 5 and 6

## Next
- Owner, when ready: close PR #1 without merging and delete branch `test/delete-default-deny`; answer the open check questions
- Phase 8: documentation and publication. First task: the full README
