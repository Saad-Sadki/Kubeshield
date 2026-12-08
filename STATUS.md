# KubeShield status

Last updated: 2026-12-08 (session 10)

## Current phase
Phase 8: Documentation and publication. State: in progress (acceptance test passed, v1.0.0 published; demo recording and repo pin remain)

## Done
- Phase 0: acceptance test passed (2026-10-26)
- Phase 1: acceptance test passed (2026-10-28)
- Phase 2: acceptance test passed (2026-11-15): attacks 01, 03, 08 ALLOWED after `make baseline`, BLOCKED after `make harden`
- Phase 3: acceptance test passed (2026-11-15): attacks 02 and 07 BLOCKED when hardened, all three workloads Running and Ready
- Phase 4: acceptance test passed (2026-12-05): reachability test passes hardened and fails when any of the 6 network policies is removed
- Phase 5: acceptance test passed (2026-12-06): attack 06 BLOCKED naming the Kyverno policies, `kyverno test` green
- Phase 6: acceptance test passed (2026-12-06): `make report` from a zero cluster, 8/8 ALLOWED in baseline, 8/8 BLOCKED hardened
- Phase 7: acceptance test passed (2026-12-07): run #3 on `main` green; PR #1, which deletes `default-deny`, failed

## This session
- Full `README.md`, `docs/architecture.md`, `docs/threat-model.md`; the 10 decision records already covered the 5 to 8 asked
- `docs/concepts.md` (local only): check questions of Phases 2 to 8 answered **by Claude at the owner's request**, not in the owner's words
- **Acceptance test passed:** fresh clone from GitHub in WSL with a clean PATH, the five README commands (plus `make down` first, to remove the old cluster): 8/8 ALLOWED, then 8/8 BLOCKED, kubescape 46.6% -> 79.4%, about 6 minutes. `make test` passed there and on the working tree. The clone held the code before the README commit; only docs differ. Not tried by a person new to the repo
- Pushed to `main`: CI run #15 green (https://github.com/Saad-Sadki/Kubeshield/actions/runs/48033263144). The commit after it changes only this file and carries the tag `v1.0.0`
- Resume line in `PROJECT.md` now says "allowed in a deliberately misconfigured baseline"; `docs/linkedin-scoreboard.png` drawn from the committed results

## Decisions
- ATT&CK mapping checked on attack.mitre.org (2026-12-08): attack 03 is T1098.006, although `PROJECT.md` says there is no exact technique; T1048 does not list Containers as a platform

## Problems and open questions
- The Mermaid diagrams in `README.md` and `docs/architecture.md` were **not previewed**: rendering was blocked by the Claude Code permission mode. Step labels changed from "1." to "Step 1:" as a precaution. Look at both pages on GitHub
- `docs/concepts.md` is gitignored (owner's choice, earlier commits still contain it), but the definition of done expects the answers in the repo
- Possible weakness, not reproduced: `frontend` and `backend` have no readiness probe, so right after a rollout a `closed` cell towards them could mean "not listening yet"
- The cluster job depends on the internet (image pulls, quay.io, the unpinned kubescape framework) and the baseline uses `latest` images, so it can break without any change in the repo
- A push to a branch with an open pull request runs both CI jobs twice
- The fast job does not notice a Kyverno policy switched from `Deny` to `Audit`; only the cluster checks do
- Two yamllint line-length warnings (one in `hardening/10-rbac/backend-role.yaml`)

## Concepts to review in the Claude Project
- The request path and the four control layers (draw them from memory, see `docs/architecture.md`)
- Check question Phase 8: Explain the project in 60 seconds: the question, what you built, what went wrong, and the proof
- Check questions of Phases 2 to 8: written by Claude, to be reread and said again in the owner's words
- Gaps left open after hardening (`docs/threat-model.md`), marked there as read from the configuration, not tested

## Next
- Owner: check the diagrams on GitHub, close PR #1 without merging and delete branch `test/delete-default-deny`, record the 2 to 3 minute demo and link it in the README, pin the repo, add the resume line to the CV
