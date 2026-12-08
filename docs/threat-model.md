# Threat model

Scope: the `shop` app on the local `kubeshield` kind cluster. It is a lab, so the assets are stand-ins, but the
attack paths are the ones that matter on a real cluster.

## Assets

| Asset | Why it matters |
| --- | --- |
| Secret `db-credentials` | gives access to the database |
| Database contents | the data an attacker wants to read or send out (fake here) |
| Cluster permissions | `cluster-admin` controls every workload and every Secret |
| Nodes | whoever controls a node controls the pods on it and their credentials |
| Node CPU and memory | an unconstrained container can starve its neighbours |

## Attacker positions

1. **Compromised pod.** The attacker runs code inside `frontend` or `backend`, for example through an application
   bug. How they got in is not modelled.
2. **Low-privilege user.** The attacker holds the credentials of `dev-user`, a developer identity.
3. **Malicious manifest.** The attacker can get a pod definition applied, for example through a stolen deploy
   pipeline. These attacks are run as `kubernetes-admin` on purpose: admission must refuse even a caller whom RBAC
   allows.

## Trust assumptions

- The cluster administrator is trusted. They can remove every control here.
- The host machine, Docker and the node images are trusted.
- Cilium and Kyverno behave as documented. The tests check their effect, not their code.

## Attacks and controls

| ID | Position | Baseline weakness | Control | Why the control stops it | ATT&CK |
| --- | --- | --- | --- | --- | --- |
| 01 | compromised pod | backend's account is `cluster-admin` and its token is mounted | RBAC: own account per workload, a Role allowing one ConfigMap | the token still exists, but has no permission on Secrets | T1552.007 |
| 02 | malicious manifest | nothing restricts privileged pods or host mounts | Pod Security `restricted`; Kyverno | refused at admission, so the pod never exists | T1610, T1611 |
| 03 | low-privilege user | `dev-user` may write RBAC objects, with `bind` and `escalate` | RBAC: read-only Role in `shop` | no permission to create bindings | T1098.006 |
| 04 | compromised pod | flat network | default-deny; database ingress from backend only | the frontend's packets to port 5432 are dropped | T1046 |
| 05 | compromised pod | unrestricted egress | default-deny egress | no rule lets the backend leave the cluster | T1048 [^1] |
| 06 | malicious manifest | any registry, any tag | Kyverno: approved registries, no `latest` | refused at admission; the pod is otherwise compliant, so only this layer can | T1610 |
| 07 | malicious manifest | root, writable filesystem, no limits | Pod Security `restricted`; Kyverno | refused at admission; the app itself also runs non-root, read-only and limited | T1496 |
| 08 | low-privilege user | `dev-user` may create `pods/exec` cluster-wide | RBAC: no `pods/exec` | the exec request is refused | T1609 |

ATT&CK identifiers were checked against attack.mitre.org on 2026-12-08. They map the technique closest to each
script, not a full emulation of it.

[^1]: MITRE does not list Containers as a platform of T1048.

## What is still possible after hardening

These are not covered by the eight attacks. Unless noted, they follow from reading the configuration and were not
tested.

| Gap | What an attacker could do | What would close it |
| --- | --- | --- |
| Allowed flows stay allowed | a compromised frontend can attack the backend; a compromised backend can query the database | application-level authentication, L7 policy |
| DNS is open to CoreDNS | encode data in DNS queries that CoreDNS forwards outside | DNS-aware egress rules |
| Secrets are unencrypted in etcd (observed) | read every Secret with access to etcd or its disk | encryption at rest |
| The database password reaches postgres as environment variables | code in the database pod reads it | mounted files, a secret manager |
| The backend keeps a token | a stolen token can still read `backend-config` | turn automount off when the app does not need the API |
| Images are pinned by tag, not digest | a re-pushed tag changes what runs | digests and signature verification |
| Every Docker Official Image is approved | run any tool published there | a narrower list, signature verification |
| System namespaces are not checked by Kyverno | whoever can create pods in `kube-system` bypasses the policies | keep that permission to administrators |
| No runtime detection | activity inside an allowed container goes unnoticed | Falco or similar |
| The audit log stays on the control-plane node and rotates | evidence is lost, or removed by whoever owns the node | ship the log elsewhere |

Out of scope for this version: cloud IAM and metadata services, service mesh, image signing, runtime detection.
