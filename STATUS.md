# KubeShield status

Last updated: 2026-11-15 (session 4)

## Current phase
Phase 2: RBAC and ServiceAccounts. State: done (closed by the owner; check question asked, answer not yet recorded)

## Done
- Phase 0: acceptance test passed (2026-10-26)
- Phase 1: acceptance test passed (2026-10-28): `make baseline` left frontend, backend and database Running in `shop`, and `make test` printed `PASS: audit entry ...: kubernetes-admin created deployment shop/frontend (HTTP 201)`
- Phase 2: acceptance test passed (2026-11-15): `make baseline` then attacks 01, 03, 08 printed ALLOWED x3; `make harden` then the same attacks printed BLOCKED x3, twice in a row, with the denial in `results/hardened.jsonl`; `make test` green in both states; a second `make baseline` and a second `make harden` both succeeded

## This session
- `hardening/10-rbac`: Role and RoleBinding for the backend (get one ConfigMap in `shop`) and a read-only Role for `dev-user` (pods and logs in `shop`), all labelled `kubeshield.io/hardening=true`
- `app/overlays/hardened`: one ServiceAccount per workload (token off for frontend, database and dev-user), `state=hardened` label
- `scripts/harden.sh` (deletes insecure RBAC by the label `kubeshield.io/insecure=true`, applies the overlay, then `hardening/NN-*` in order), `scripts/rbac-audit.sh [--save]`, `tests/rbac-check.sh` (in `make test`), `docs/rbac/hardened/*.txt` (`can-i --list` per identity)
- Evidence: attack 01 BLOCKED with `HTTP_403 ... User "system:serviceaccount:shop:backend" cannot get resource "secrets"`; 03 and 08 BLOCKED with the `dev-user` Forbidden message

## Decisions
- Backend keeps its token with a minimal Role, so attack 01 is stopped by RBAC and not only by a missing token; insecure RBAC removed by label (`docs/decisions/003-rbac-hardening-shape.md`)

## Problems and open questions
- Fixed: `forbidden_regex` only knew the `(Forbidden)` wording, so attack 03 hardened was ERROR (correctly not BLOCKED). The real text is `is forbidden: User "<identity>" cannot`; the regex and a self-test case now cover it. No control was changed
- Fixed: `kubectl auth can-i create pods/exec` answers "no" for everyone; the right form is `--subresource=exec`. Found in the baseline run before it could make the hardened test pass for the wrong reason
- Fixed: going hardened to baseline left the deprecated `serviceAccount` field, pods failed with `serviceaccount "frontend" not found`. The insecure overlay now names `default` explicitly (see decision 003)
- Phase 4 will need an egress allow from the backend to the API server, or attack 01 turns into a timeout (ERROR)
- `.gitignore` has an uncommitted edit from before this session (ignores `concepts_recap.md`); left as is
- `make` runs only in WSL; pipe a script over stdin to `wsl bash -l`

## Concepts to review in the Claude Project
- Least privilege per workload, Role versus ClusterRole scope, `resourceNames`, `can-i --subresource`, `bind` and `escalate`, why `kubectl apply` leaves behind fields it never set
- Check question Phase 2 (still open, not marked answered): Why is a mounted ServiceAccount token a credential, and why does the scope of a binding (Role versus ClusterRole) matter? Owner records the answer in `docs/concepts.md`
- Phase 1 check question: owner's draft is in `docs/concepts.md`

## Next
- Phase 3, session 1: attacks 02 (privileged pod mounting the node filesystem) and 07 (root, writable, no limits), confirmed ALLOWED in the baseline. Cluster is currently left in the baseline state
