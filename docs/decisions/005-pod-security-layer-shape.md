# 005: Where the Pod Security Standard labels live, and how `hardening/20-pod-security` is built

**Context.** Phase 3 session 2 must label `shop` to enforce the `restricted` Pod Security Standard (plus
warn and audit) without breaking the pattern that already works for the namespace's other labels
(`kubeshield.io/state`, `pod-security.kubernetes.io/enforce=privileged` in the baseline): `kubectl apply`
keeps exactly one last-applied-configuration per object, so whichever kustomization applies to the
Namespace *last* decides what's on it, and anything the previous apply set that the new one omits is
read as "remove it" (the trap already hit once for `serviceAccountName`, decision 003).

**Options.**
- (a) Add the three PSS labels directly to `app/overlays/hardened`'s existing Namespace patch (the same
  file that already sets `kubeshield.io/state`), so the Namespace keeps a single owner.
- (b) Give `hardening/20-pod-security` its own, independent Namespace patch, parallel to how
  `hardening/10-rbac` is independent of the app overlay (its Role/RoleBinding objects are never touched
  by anything else, so there is no shared-ownership risk).
- (c) Give `hardening/20-pod-security` a Namespace patch, but build it *on top of* `../../app/overlays/hardened`
  (a full, additional rebuild of the whole hardened app) rather than on bare `app/base`, so every apply of
  this layer is a complete, self-consistent desired state that includes everything the overlay already set.

**Choice.** (c), even though (a) alone would have been enough to make the labels round-trip correctly.
PROJECT.md's repo map lists `hardening/20-pod-security/*` as the home for "pod and container
restrictions" the same way `hardening/10-rbac/` holds Phase 2's controls, and the Namespace is the one
place that convention collides with the ownership trap: (b) would have silently deleted
`kubeshield.io/state` (or the PSS labels, depending on apply order) the first time `make harden` ran both
layers, because each apply's object for `shop` would be missing whatever the other one had set.
Rebuilding the full hardened overlay inside `hardening/20-pod-security` keeps the folder structure the
project expects while keeping a single, complete object graph for every apply that touches `shop`.

**Consequence.**
- `scripts/harden.sh`'s step 2 (`kubectl apply -k app/overlays/hardened`) is now redundant with step 3's
  pass over `hardening/20-pod-security` for every object they share (Namespace, Deployments,
  ServiceAccounts): the layer rebuilds all of it. This is wasted work, not wrong work -- each apply still
  submits the complete desired state, so nothing is lost -- and it is why `scripts/scan.sh` and the attack
  scripts only ever see the fully-converged state, never an inconsistent one.
- If Phase 4 or 5 ever need their own layer to patch the Namespace or an existing Deployment again (rather
  than add wholly new objects, which is what NetworkPolicy and Kyverno ClusterPolicy objects are), the same
  choice applies: either fold the patch into `app/overlays/hardened` directly, or rebuild on top of it like
  this layer does. Never give two independently-applied kustomizations partial, non-overlapping ownership
  of the same object's fields.
- Pod Security's `restricted` level is pinned to `v1.34` to match `KIND_NODE_IMAGE` in `versions.env`
  (`kindest/node:v1.34.0`); bump both together.
