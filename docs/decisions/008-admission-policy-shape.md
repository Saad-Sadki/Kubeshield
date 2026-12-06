# 008: Kyverno policy API, scope, failure mode, and when an exception is acceptable

**Context.** Phase 5 adds admission control with Kyverno: refuse unsafe objects before they are stored. Several
real choices came up while building it.

1. **Which policy API.** Every tutorial uses `kyverno.io/v1 ClusterPolicy` (YAML patterns, JMESPath). In the pinned
   release the chart marks it deprecated (`kyverno.io/v1 ClusterPolicy is deprecated and will be removed in a
   future release; migrate to ValidatingPolicy, MutatingPolicy, ...`), and `kyverno.io/v2 PolicyException` too.
   The replacements live in `policies.kyverno.io/v1` and use CEL, the same expression language as Kubernetes'
   own ValidatingAdmissionPolicy.
2. **Which version.** The chart repo offered Kyverno v1.20.0 (2026-11-12) and v1.19.2 (2026-10-20).
3. **Where the policies apply.** Only `shop`, or every namespace except the system ones.
4. **What happens when Kyverno is down.** `failurePolicy: Fail` (refuse) or `Ignore` (let through).
5. **How attack 06 proves a Kyverno block**, when Pod Security sits in the same admission stage.
6. **The one exception** the plan asks for: what makes an exception acceptable.

**Options and choice.**

- **API: CEL `ValidatingPolicy` / `MutatingPolicy` / `PolicyException` (`policies.kyverno.io/v1`)**, not
  `ClusterPolicy`. Starting a new project on a kind that prints a deprecation warning on every apply would mean a
  forced rewrite later. The cost: fewer examples to copy, and two CLI quirks met on the way (`kyverno test` counts
  an `Excluded` row as a pass; `kyverno apply` loads no policy from kustomize's rendered output). Both are guarded
  in `tests/kyverno-check.sh`. CEL's `image()` names Docker Hub `index.docker.io`: a first draft approving
  `docker.io/library/` refused the app's own nginx, caught by `kyverno test` before it reached the cluster.
- **Version v1.19.2 (chart 3.9.2)**, the latest patch of the previous minor, over the fresh v1.20.0. Both serve
  the CEL kinds at `v1`. `scripts/install-kyverno.sh` refuses a chart whose `appVersion` is not
  `KYVERNO_VERSION`, and `tests/kyverno-check.sh` refuses a CLI of another version.
- **Scope: every namespace except `kube-system`, `kube-public`, `kube-node-lease`, `local-path-storage` and
  `kyverno`**, set twice: in the webhook configuration (`kyverno-values.yaml`) and in each policy's
  `namespaceSelector`, so `kyverno test` judges like the cluster. Pod Security is opt-in per namespace label; the
  value of a cluster-wide engine is covering the namespace nobody labelled. `tests/admission-check.sh` proves it
  with `sandbox`, a namespace without Pod Security labels where Kyverno alone refuses attack 02's and 07's pods.
  System namespaces are excluded so a broken Kyverno can never stop Cilium or CoreDNS from restarting. The flip
  side: anyone allowed to create pods in `kube-system` is not checked, so RBAC (Phase 2) must keep that list short.
- **Fail closed for validation, open for mutation.** The six validating policies use `failurePolicy: Fail`: if
  Kyverno cannot answer, pods outside the system namespaces cannot be created. That is an availability cost
  accepted for a security control, and the system namespaces stay creatable. The owner-label mutation uses `Ignore`: a
  missing label is not worth refusing a pod for.
- **Attack 06's pod passes Pod Security `restricted`**: non-root, read-only, no escalation, all capabilities
  dropped, seccomp, limits. Only its image is wrong (`quay.io/prometheus/busybox:latest`). So in the hardened
  state only an image policy can refuse it, and the attack's BLOCK pattern requires Kyverno's webhook AND the text
  `Policy restrict-image-registries failed` or `Policy disallow-latest-tag failed`. Kyverno down (`failed calling
  webhook`), another policy, or a Pod Security message is ERROR (`tests/lib-test.sh` has a case for each).
- **Admission first in `make harden`.** `scripts/harden.sh` applies `hardening/40-admission` and waits for
  enforcement *before* rolling out the hardened app, so every `make harden` re-proves the hardened app is
  admissible in Deny mode, and its new pods are labelled. The first version applied it last, and the pods came
  up before the policies (no owner label, never checked at admission). `make baseline` deletes the policies and
  waits until Kyverno stops enforcing before applying the insecure overlay. `scripts/wait-admission.sh` judges
  both by server-side dry-runs, the admission twin of decision 007.

**When an exception is acceptable.** Only when all five hold; `exceptions/sandbox-netshoot-debug-image.yaml` is
written to meet each one:
1. **Narrow:** it lifts one named policy (`restrict-image-registries`), not "Kyverno" as a whole. The excepted
   pod still has to pass every other rule.
2. **Pinned to content:** it matches one image by digest. A tag or a whole registry account would let whoever
   controls that account change what runs.
3. **Scoped:** one namespace (`sandbox`) and bare pods only. It does not match on labels: a requester can set
   any label, so a label-based exception is an exception for everyone.
4. **Time-limited and recorded:** `expiresAt: 2027-06-30`, with reason, ticket and reviewer in `properties`.
   When it expires, `make test` fails on the excepted pod by design, forcing a re-review or a deletion.
5. **Written only by admins:** Kyverno honours exceptions only from the `kyverno` namespace
   (`features.policyExceptions.namespace`), which nobody but cluster-admin can write in the hardened state.

Never acceptable: an exception for an attack pod, for a whole namespace, keyed on a label, or without an expiry.

**Consequences.**
- Not matched on purpose: the `pods/ephemeralcontainers` subresource (`kubectl debug`). In the hardened state no
  identity except admin holds that permission (Phase 2 RBAC), so RBAC closes it rather than Kyverno.
- Pod Security runs before Kyverno's validating webhook (it is an earlier plugin of the same validating stage, and
  the first refusal ends the chain), so in `shop` attacks 02 and 07 are still refused by Pod Security. Kyverno is
  the second line, and it is proven separately in `sandbox`.
- Kyverno's controllers are chatty in the API audit log (about 70% of its volume, mostly access reviews, events
  and report churn): the 50 MB log now rotates within hours. `tests/audit-check.sh` was changed to create its own
  evidence and read rotated files. Trimming that noise in `cluster/audit-policy.yaml` needs an API server restart
  and is left for Phase 6, whose report reads the audit log.
