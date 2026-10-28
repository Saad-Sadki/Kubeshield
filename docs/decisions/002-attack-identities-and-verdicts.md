# 002: How attacks act as an identity, and how a verdict is decided

**Context.** Attacks 03 and 08 must run as a low-privilege identity, and every attack must report ALLOWED, BLOCKED or ERROR in a way that a broken test can never pass as a block.

**Options.** For the identity: (a) `kubectl --as=system:serviceaccount:shop:dev-user` (impersonation by the admin), (b) mint a token for `dev-user` and build a kubeconfig, (c) run a pod as `dev-user` and exec into it. For the verdict: (d) treat any non-zero exit as BLOCKED, (e) require a goal marker for ALLOWED and a denial that names the identity for BLOCKED, everything else ERROR.

**Choice.** (a) and (e). Impersonation makes the API server evaluate RBAC for exactly that identity, needs no token handling and leaves no credentials on disk, and the audit log records `impersonatedUser`. Attack 01 is the exception because it is about the pod's own token, so it runs a small Python snippet inside the backend pod that uses only the mounted token. The verdict follows (e): the regexes are supplied per attack, the denial must be a `Forbidden` naming the attacker (or the 01 markers `NO_TOKEN` and `HTTP_403`), and setup steps run as admin so their failures end as ERROR. The state (baseline or hardened) is read from the label `kubeshield.io/state` on the `shop` namespace, set by the overlays.

**Consequence.** Impersonation does not test that a token for `dev-user` works, only the RBAC rules, which is what the attack suite is about. Option (d) was rejected because a timeout or a typo would look like a successful defense. Once Phase 4 adds default-deny egress, attack 01 will hit a timeout and report ERROR unless the backend may reach the API server; that is the intended behavior and will need an explicit allow rule.
