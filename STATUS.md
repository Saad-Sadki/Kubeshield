# KubeShield status

Last updated: 2026-10-28 (session 3)

## Current phase
Phase 2: RBAC and ServiceAccounts. State: in progress (session 1 of 2 done)

## Done
- Phase 0: acceptance test passed (2026-10-26)
- Phase 1: acceptance test passed (2026-10-28): `make baseline` left frontend, backend and database Running in `shop`, and `make test` printed `PASS: audit entry ...: kubernetes-admin created deployment shop/frontend (HTTP 201)`

## This session
- Wrote `attacks/lib.sh`: context guard, state read from the `kubeshield.io/state` namespace label, `classify` (ALLOWED needs exit 0 and the goal marker; BLOCKED needs a non-zero exit and a denial naming the attacker; everything else ERROR), JSON-lines result recording in `results/<state>.jsonl`, an EXIT handler that turns a script dying early into ERROR
- Wrote attacks 01 (token read from inside the backend pod), 03 (dev-user creates a cluster-admin binding), 08 (dev-user execs into the database pod); added `dev-user` (wildcard RBAC verbs, pods/exec) to the insecure overlay
- Added `tests/lib-test.sh` (no cluster needed) to `make test`: 19 cases including timeout, NotFound, wrong-identity Forbidden and missing tool, which must all be ERROR
- Acceptance for this session (red step): `make baseline`, `make test` (green), then attacks 01, 03, 08 run twice in a row from WSL: all ALLOWED, exit 0, no leftover binding. 08 also reported ERROR (not BLOCKED) while the database pod was down, as intended

## Decisions
- Attacks act as `dev-user` through `kubectl --as=` impersonation; verdict rules in `docs/decisions/002-attack-identities-and-verdicts.md`
- Result state comes from a namespace label set by the overlays, so a result cannot be stamped with the wrong state

## Problems and open questions
- After Docker Desktop was restarted, pods hung and `make baseline` timed out. Cause: the `latest` tags default to `imagePullPolicy: Always`, and pulls from Docker Hub failed with `TLS handshake timeout` (curl from the nodes took ~5 s). No manifest was changed; backend and frontend recovered by themselves and the database after about 12 min. The cached image does not help, because `Always` needs the registry
- Open for session 2: the insecure RBAC (`shop-admin-cluster-admin`, `dev-user-sloppy`) is not labelled `kubeshield.io/hardening`, so `harden.sh` must delete it explicitly or the attacks stay ALLOWED
- `make` runs only in WSL; wrapping commands in `wsl bash -lc '...'` from Windows expands `$` variables, so pipe a script over stdin

## Concepts to review in the Claude Project
- ServiceAccount token as a credential, impersonation (`--as`), the `bind` and `escalate` verbs bypassing the escalation check, why BLOCKED must be told apart from ERROR
- Check question Phase 1 (trace a `kubectl apply` to a running container): owner's draft is in `docs/concepts.md`; not re-asked this session
- Check question Phase 2 (asked at the end of session 2): Why is a mounted ServiceAccount token a credential, and why does the scope of a binding (Role versus ClusterRole) matter?

## Next
- Phase 2 session 2: first task is `hardening/10-rbac` (a ServiceAccount per workload, token automount off, minimal backend Role, read-only dev-user Role), then `scripts/harden.sh`, `scripts/rbac-audit.sh` and the hardened overlay. Attacks 01, 03 and 08 must turn BLOCKED
