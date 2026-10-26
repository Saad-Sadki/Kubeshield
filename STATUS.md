# KubeShield status

Last updated: 2026-10-26 (session 1)

## Current phase
Phase 0: Foundation. State: done

## Done
- Phase 0: acceptance test passed (2026-10-26)

## This session
- Wrote versions.env, kind config (1 control plane + 2 workers, default CNI disabled), Cilium values, scripts/{common,up,down}.sh with context guard, Makefile, repo files, concepts.md, decision 001
- Installed shellcheck, yamllint, kubeconform (Windows) and make, kind, helm (WSL Ubuntu); all commands run from WSL
- Acceptance test (run by the owner in WSL): `make lint` clean; `make up` gave 3 Ready nodes and 3 Running Cilium pods; second `make up` did not fail; `make down` removed the cluster; `kind get clusters` then empty

## Decisions
- Cilium instead of kindnet: docs/decisions/001-cilium-instead-of-kindnet.md
- Work from WSL Ubuntu, not PowerShell: Makefile and scripts are bash
- HELM_VERSION pinned to v4.3.1, the version actually tested (first guess v3.19.0 was never used)

## Problems and open questions
- Local shellcheck in WSL is 0.9.0 (apt), Windows one is 0.11.0; not pinned in versions.env
- `make test` currently only runs lint; the context guard is only exercised once the cluster exists

## Concepts to review in the Claude Project
- CNI, NetworkPolicy enforcement (API stores policies, the CNI enforces them), kind node networking, idempotent scripts, context guard
- Check question: Why is the default network plugin disabled, and what would silently go wrong with NetworkPolicy if it were not? (answered in docs/concepts.md, corrected by Claude Code: default-deny is standard NetworkPolicy, not a Cilium feature)
- Double check: the version numbers in versions.env were chosen from memory and worked on the first run

## Next
- Phase 1: audit policy, mount into kind config, recreate cluster, then app/base. First task: write cluster/audit-policy.yaml
