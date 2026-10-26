# KubeShield status

Last updated: 2026-10-26 (session 2)

## Current phase
Phase 1: Anatomy, audit log and the baseline app. State: in progress (session 1 of 2 done)

## Done
- Phase 0: acceptance test passed (2026-10-26)

## This session
- Wrote cluster/audit-policy.yaml and mounted it into the control plane through kind-config.yaml (API server audit flags via a kubeadm patch); up.sh now runs from the repo root because the mount path is relative
- Wrote app/base (namespace shop, frontend/backend/database Deployments and Services, fake db Secret); added kube-system pod notes to docs/concepts.md (draft, owner to rewrite)
- Verified from WSL after `make down && make up`: 3 Ready nodes, API server shows the 5 --audit-* flags, `kubectl apply -k app/base` gave 3 rolled-out Deployments, audit log holds the frontend Deployment create at level Request, the Secret read is level Metadata and the fake password appears 0 times in the log
- Phase 1 acceptance test (make baseline + make test finding the audit entry) is NOT done yet: it needs session 2

## Decisions
- Audit policy: Secrets and ConfigMaps at Metadata (first rule), watches/health/leases dropped, Request level for pods, pods/exec, ServiceAccounts, workloads and RBAC objects, Metadata for everything else
- Audit log stays inside the control-plane node (/var/log/kubernetes/audit/audit.log), read with docker exec; no host log mount (avoids WSL/Windows path and permission problems)
- Base image tags verified with docker manifest inspect: postgres:16.10-alpine, python:3.13.7-alpine, nginx:1.29.1-alpine (to be moved into versions.env or noted there)

## Problems and open questions
- First `make up` failed: kubeadm "cannot unmarshal array into ... extraArgs of type map[string]string". Cause: kind v0.30 generates kubeadm v1beta3 (map form), I had written the v1beta4 list form. Fixed in kind-config.yaml, cluster then came up
- Image tags are not yet in versions.env (CLAUDE.md rule 9)

## Concepts to review in the Claude Project
- Audit policy rule order (first match wins), audit levels, why Secrets are Metadata only, static pods and extraVolumes, kubeadm config versions
- Check question (Phase 1, not asked yet): Trace a kubectl apply of a Deployment to a running container, step by step
- Double check: the kube-system descriptions in docs/concepts.md were written by Claude Code

## Next
- Phase 1 session 2: first task is app/overlays/insecure (flaws marked INSECURE ON PURPOSE), then scripts/baseline.sh, the audit/etcd exercise and the `make test` audit check
