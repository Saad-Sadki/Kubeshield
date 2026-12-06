# Admission control (Phase 5, K5)

Kyverno v1.19.2 runs as a webhook in the **admission** stage of every API request: after authentication and RBAC,
before the object is stored. It refuses objects by their *content*: image, tag, limits, security settings.
The controller is installed with the cluster (`scripts/install-kyverno.sh`, from `make up`) and stays in both
states. The policies in `hardening/40-admission` are the hardening layer: `make harden` applies them first,
`make baseline` removes them. Why CEL policies, the scope and the exception rules: `docs/decisions/008`.

## Which policy stops which attack

| Policy (`hardening/40-admission/policies/`) | Refuses | Attack it prevents | In `shop`, who refuses first | Test cases (`hardening/40-admission/tests/resources.yaml`) |
| --- | --- | --- | --- | --- |
| `disallow-latest-tag` | an image tagged `latest`, or untagged (a digest is fine) | **06** | Kyverno (Pod Security has no image rule) | bad-latest-tag, bad-no-tag, bad-deployment-latest; good-digest |
| `restrict-image-registries` | an image outside Docker Official Images (`docker.io/library/`) | **06** | Kyverno | bad-registry, bad-netshoot-by-tag, bad-netshoot-in-shop; excepted-netshoot |
| `require-resource-limits` | a container or init container without cpu and memory limits | **07** (no limits), 02 | Pod Security (07 and 02 fail it on other grounds first) | bad-no-limits, bad-init-no-limits |
| `require-run-as-non-root` | no `runAsNonRoot: true`, or an explicit `runAsUser: 0` | **07** (root), 02 | Pod Security | bad-may-run-as-root, bad-uid-zero |
| `disallow-privileged-and-host-access` | `privileged`, `hostPID`/`hostIPC`/`hostNetwork`, `hostPath` volumes | **02** | Pod Security | bad-privileged, bad-host-pid, bad-host-path |
| `require-read-only-root-filesystem` | a writable root filesystem | **07** (writable), 02 | Pod Security does not check it; 07 is refused for root first | bad-writable-root |
| `add-default-owner-label` (mutation) | nothing: adds `kubeshield.io/owner: <namespace>` to new pods without one | none (accountability) | n/a | good-pod (patched-good-pod.yaml) |

Every policy also judges Deployments, ReplicaSets, Jobs and the other pod controllers (Kyverno autogen), so a bad
Deployment is refused at `kubectl apply`, not later when its pods fail to appear. The mutation is pods only.

## Which layer refused 02 and 07 first, and why both layers exist

In the hardened `shop`, attacks 02 and 07 are refused by **Pod Security** (`violates PodSecurity
"restricted:v1.34"`), and Kyverno's validating webhook never sees them. The admission chain runs mutating
admission first (Kyverno's mutation does see them), then the validating plugins in a fixed order. `PodSecurity`
comes before `ValidatingAdmissionWebhook`, and the first refusal ends the chain. Attack 06 passes Pod Security
and is refused by **Kyverno**:

```
admission webhook "vpol.validate.kyverno.svc-fail" denied the request: Policy disallow-latest-tag failed: images
without a pinned version (tag latest or no tag): quay.io/prometheus/busybox:latest; ... Policy
restrict-image-registries failed: images from unapproved registries: quay.io/prometheus/busybox:latest ...
```

Both layers exist because neither covers the other:
- **Pod Security** is built in (no webhook to go down) and is the Kubernetes standard, but it only applies where
  a namespace carries its label, and its rule set is fixed: no registries, no tags, no limits, no read-only root
  filesystem.
- **Kyverno** applies cluster-wide and takes custom rules, but it is an extra component that can fail. Ours fails
  closed: if it is down, pods outside the system namespaces cannot be created.

Proof that Kyverno is a real second line, not a theory: `tests/admission-check.sh` sends attack 02's and 07's pods
to `sandbox`, a namespace with no Pod Security label. There Kyverno alone refuses them, naming 4 and 3 policies.

## The exception

`exceptions/sandbox-netshoot-debug-image.yaml` lets one reviewed build of the netshoot debugging image
(`docker.io/nicolaka/netshoot:v0.17@sha256:7c6d61...`) run as a bare pod in `sandbox` until 2027-06-30, lifting
only `restrict-image-registries`. The same digest in `shop`, the same image by tag, or any other image is still
refused (test cases `bad-netshoot-in-shop`, `bad-netshoot-by-tag`). When it is acceptable: decision 008.

## How it is tested

| Check | Command | What it proves |
| --- | --- | --- |
| `kyverno test` (offline) | `tests/kyverno-check.sh` in `make test` | each of the 6 policies against 21 resources (126 verdicts, fail AND pass) plus the mutation; no verdict passes only as `Excluded`; the hardened app and fixtures pass every policy; the insecure app fails 12 checks |
| live contract | `tests/admission-check.sh` in `make test` | baseline: Kyverno installed, no policy stored, everything accepted. Hardened: 6 policies ready, Deny, Fail; each of the 21 resources gets exactly its expected answer from the API server (server-side dry-run) |
| enforced, not just stored | `scripts/wait-admission.sh` in `make harden` / `make baseline` | the state is only reached when a dry-run probe gets the expected answer |
| audit mode | `make admission-audit` (baseline only) | what the policies would refuse before turning them on: `policy-reports-baseline.txt` (24 failures across the 3 Deployments and their pods) |

Removing one policy by hand (`require-resource-limits`) made the live contract fail on exactly the four
resources that depended on it, and pass again once restored.
