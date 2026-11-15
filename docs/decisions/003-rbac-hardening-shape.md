# 003: Shape of the RBAC hardening

**Context.** Attacks 01, 03 and 08 must turn BLOCKED, and `make baseline` and `make harden` must switch the cluster in both directions without leftovers.

**Options.** (a) Remove the backend's token entirely, so attack 01 finds nothing to steal. (b) Keep the token and give the backend a minimal Role, so attack 01 reaches the API and gets a 403. For removing the insecure RBAC: (c) delete each object by name in `harden.sh`, (d) label every insecure RBAC object `kubeshield.io/insecure=true` and delete by selector.

**Choice.** (b) and (d). The backend keeps its token and may only `get` its own ConfigMap `backend-config` in `shop` (Role plus RoleBinding, not ClusterRole). That makes attack 01 test the permission, not only the absence of a credential, and a 403 naming `system:serviceaccount:shop:backend` is real evidence. Frontend and database never call the API, so they get no token. `dev-user` gets a read-only Role (pods and logs in `shop`). The selector in (d) means a new insecure object cannot be forgotten: if it carries the label, `harden.sh` removes it.

**Consequence.**
- A stolen backend token still works against the API, within its small Role. Phase 4 must let the backend reach the API server under default-deny egress (see decision 002).
- `kubectl apply` does not remove the deprecated `serviceAccount` field when `serviceAccountName` disappears from the manifest, so going from hardened back to baseline left pods looking for accounts that `make baseline` had deleted. The insecure overlay now names `default` explicitly. The same trap applies to any field a later overlay stops setting.
- The Role `resourceNames` limit works for `get` only, which is why `list` and `watch` are not granted.
