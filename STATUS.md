# KubeShield status

Last updated: 2026-12-06 (session 8)

## Current phase
Phase 6: Attack runner and report. State: done (acceptance test passed this session; check question not yet answered by the owner)

## Done
- Phase 0: acceptance test passed (2026-10-26)
- Phase 1: acceptance test passed (2026-10-28)
- Phase 2: acceptance test passed (2026-11-15): attacks 01, 03, 08 ALLOWED after `make baseline`, BLOCKED after `make harden`
- Phase 3: acceptance test passed (2026-11-15): attacks 02 and 07 BLOCKED when hardened, all three workloads Running and Ready
- Phase 4: acceptance test passed (2026-12-05): reachability test passes hardened and fails when any of the 6 network policies is removed
- Phase 5: acceptance test passed (2026-12-06): attack 06 BLOCKED naming the Kyverno policies, `kyverno test` green
- Phase 6: acceptance test passed (2026-12-06): see "This session"

## This session
- Both Phase 6 sessions in one: `attacks/run-all.sh` (`make attack`) writes `results/<state>.json`, each verdict with its audit log entry (`scripts/audit_evidence.py`), non-zero on any ERROR or missing entry
- `make report` (`scripts/report-cycle.sh`): baseline, attack, scan, harden, attack, scan, then `scripts/report.py` builds `docs/report.md` (results, evidence, audit entries, reachability matrices, kubescape scores)
- `tests/expected.json` is the contract (verdict, audit HTTP status, text of the hardened denial). `make test` now checks the committed results and runs all 8 attacks live; `tests/report-test.py` tests the pipeline offline
- **Acceptance test:** `make down && make up && make report` from a zero cluster, then `make report` again: `PASS: docs/report.md written`, 8 rows, 8/8 ALLOWED in baseline, 8/8 BLOCKED hardened; kubescape 46.6% -> 79.4%; `make test` green in both states. Cluster left hardened
- Checked that it fails when it should: `dev-user` given exec while hardened -> `FAIL: ... attack 08 exec-into-pod: ALLOWED, expected BLOCKED`; database scaled to 0 -> attacks 04 and 08 `ERROR`, `run-all.sh` exit 1

## Decisions
- Audit evidence is collected right after each suite, not when the report is built, because the log rotates within hours; the contract checks the reason as well as the verdict; each state is scanned while the cluster is in it (`docs/decisions/009-report-pipeline.md`)

## Problems and open questions
- `docs/concepts.md` is now local only (gitignored, owner's choice); earlier commits still contain it. `PROJECT.md` Phase 8 and the definition of done expect it in the published repo, so decide before publishing
- Fixed, present since Phase 5: `make baseline` and `make harden` failed on a fresh cluster (`FAIL: after 2 minutes Kyverno admission is not open: wanted unlabelled|unlabelled, got other|other`). The admission probe used namespace `shop` before it existed; it now uses `default`. The old cluster hid it
- Fixed: `tests/audit-check.sh` would fail on a cluster whose audit log had not rotated yet (`cat audit-*.log` exits 1, `pipefail`)
- Fixed: the report first attached a 403 to attack 08's successful baseline exec. `kubectl exec` tries a WebSocket `get` (refused, `dev-user` holds only `create`) and falls back to a `create`; the last request is now kept
- Added a database readiness probe as prevention: no failure was reproduced (it listens within a second here), but a slower machine could give attack 04 a spurious ERROR
- Still open: after a Docker Desktop restart the control plane stays `Exited (127)` (seen again this session; `docker start kubeshield-control-plane` fixes it). Mounting the `cluster/` directory instead of the single audit policy file would likely avoid it; matters for the Phase 8 quick start
- For Phase 7: the cycle needs internet (image pulls, quay.io for attack 06, the kubescape framework); CI must install the pinned kubescape and Kyverno CLI, installed by hand here
- Still open: `kubeconform` not in `make lint` (run by hand this session on both app overlays: valid); one yamllint line-length *warning* in `hardening/10-rbac/backend-role.yaml`
- Before publishing (Phase 8): `docs/report.md` cites `results/evidence/` files that are not committed (the report says so)

## Concepts to review in the Claude Project
- ALLOWED / BLOCKED / ERROR; a contract that checks the reason; the audit log as witness not control (RBAC "allow" next to a 403 means admission refused); what the audit log cannot see (network traffic); why a report must be rebuilt from scratch (draft in `docs/concepts.md`, Phase 6)
- Check question Phase 6 (not yet answered): Why must the attack scripts tell BLOCKED apart from ERROR?
- Still open, not marked answered: check questions of Phase 2, Phase 3, Phase 4 and Phase 5
- Worth double-checking: attacks 04 and 05 have only the `exec` in the audit log, so their proof of blocking rests on Hubble; is that wording in the report clear enough?

## Next
- Phase 7 (Continuous integration), first task: the fast job in `.github/workflows/ci.yml` (shellcheck, yamllint, kubeconform on rendered manifests, `kyverno test`). The repo has no GitHub remote yet; one is needed first
