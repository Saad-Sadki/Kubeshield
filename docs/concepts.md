# Concepts

Answers to the check questions, in my own words. Filled in by the owner, not by Claude.

## Phase 0

**Why is the default network plugin disabled, and what would silently go wrong with NetworkPolicy if it were not?**

kind's default CNI (kindnet) does not enforce NetworkPolicy, so we disable it and install Cilium, which does. Default-deny is not a Cilium feature: it is a standard NetworkPolicy (empty `podSelector`, `policyTypes: [Ingress, Egress]`, no allow rules). The API server only stores NetworkPolicy objects; the CNI plugin is what enforces them.

With kindnet the API would accept the policy without any error and `kubectl get networkpolicy` would show it, but nothing would act on it. Every pod could still reach every other pod, and I would wrongly believe the namespace was isolated. Attack 04 (frontend to database) would still be ALLOWED. With Cilium the policy is enforced and the attack is BLOCKED.

## Phase 1

### What runs in `kube-system` (draft written by Claude Code, owner to check and rewrite)

Control plane (on the control-plane node):

- `kube-apiserver`: the only front door. Authenticates, authorizes, runs admission, validates and stores objects. Writes the audit log.
- `etcd`: the database holding all cluster state. Only the API server talks to it.
- `kube-scheduler`: picks a node for each pod that has none yet.
- `kube-controller-manager`: runs the control loops (Deployment creates ReplicaSet, ReplicaSet creates Pods) that push actual state toward desired state.

On every node:

- `kube-proxy`: programs Service virtual IPs so traffic to a Service reaches one of its pods.
- `cilium` (DaemonSet): the CNI. Gives pods their network and enforces NetworkPolicy.
- `cilium-envoy` (DaemonSet): the L7 proxy Cilium uses for HTTP-aware features.

Cluster add-ons:

- `coredns` (2 replicas): cluster DNS, resolves names like `database.shop.svc`.
- `cilium-operator`: cluster-wide Cilium housekeeping (IP address management, cleaning up resources).

Not in the list: the `kubelet` (it runs as a service on each node and starts the containers) and the container runtime.

### What is stored in etcd (observed, written by Claude Code)

Read with `etcdctl` inside the etcd pod, using the certificates in `/etc/kubernetes/pki/etcd`.

- Keys follow `/registry/<resource>/<namespace>/<name>`, for example `/registry/deployments/shop/frontend`.
- The value is protobuf (it starts with the bytes `k8s`), not plain JSON, but the strings inside are readable.
- The `kubectl.kubernetes.io/last-applied-configuration` annotation added by `kubectl apply` is stored too.
- Secrets are stored unencrypted: the fake password `not-a-real-password-fake-1234` is visible in clear text in `/registry/secrets/shop/db-credentials`, twice (the data itself and the last-applied annotation). Anyone who can read etcd or its disk reads every Secret. Encryption at rest is extension E3.
- The audit log is different: Secret requests are logged at Metadata level, and the password appears 0 times in it.

### Check question: trace a `kubectl apply` of a Deployment to a running container

(Drafted by Claude Code at the owner's request, from the owner's session notes. To be reread and reworded by the owner.)

Everything goes through the API server. It is the only component that writes to etcd, and the other components never call each other: they watch the API server for work and write their results back to it.

1. **kubectl** reads my YAML and kubeconfig, then sends a `POST` (create) or `PATCH` (update) to the API server over TLS, with my client certificate. It also adds the `last-applied-configuration` annotation.
2. **Authentication**: the certificate says I am `kubernetes-admin`.
3. **Authorization (RBAC)**: am I allowed to `create` `deployments` in `shop`? If not: `403`.
4. **Admission**: mutating admission may change the object, then the schema is validated, then validating admission (Pod Security, Kyverno later) may reject it. Nothing is stored before this passes.
5. **etcd**: the Deployment is stored at `/registry/deployments/shop/frontend` and I get `201 Created`. The audit log records the request.
6. **Deployment controller** (in `kube-controller-manager`) sees the new Deployment and creates a ReplicaSet. The **ReplicaSet controller** then creates a Pod object. It is only a record in etcd so far, with no node, and it goes through steps 2 to 5 as well.
7. **kube-scheduler** sees a pod with no node, picks one and writes it into the pod.
8. The **kubelet** on that node sees the pod. It asks the container runtime to pull the image and create the container, and Cilium (the CNI) gives the pod its IP. The ServiceAccount token is mounted if automount is on.
9. The kubelet reports the status back to the API server, and `kubectl get pods` shows `Running`. A Service plus kube-proxy then lets other pods reach it.

Where the four layers sit: RBAC at step 3, admission and Pod Security at step 4 (before storage), network policy at runtime when traffic flows, and the audit log records the request at the API server.

## Phase 3

### Which Linux feature each insecure setting weakens (draft by Claude Code, owner to check and rewrite)

A container is an ordinary Linux process made to look isolated by four separate kernel mechanisms. Each insecure
setting in `app/overlays/insecure` switches one of them off, and attacks 02 and 07 show what is visible once it is.

- **`privileged: true`** — grants every Linux **capability** (fine-grained slices of what used to be "root can do
  anything": `CAP_SYS_ADMIN`, `CAP_NET_ADMIN`, `CAP_SYS_PTRACE`, ...), turns off the **seccomp** filter that
  normally blocks dangerous syscalls, and lifts the device cgroup restriction, so the container can open any device
  node under `/dev`. None of that is reachable through a mere `hostPath` mount; it is what let attack 02's container
  `mknod`/open arbitrary devices if it had needed to, not just read files.
- **`hostPath: {path: /}`** — a bind mount of the node's real root filesystem into the container's **mount
  namespace**. Mount namespaces are what make `/` look different inside a container from outside; a hostPath mount
  deliberately punches a hole through that isolation. Attack 02's evidence (`/host/etc/kubernetes/pki`,
  `/host/var/lib/kubelet`, writing and deleting a file under `/host/tmp`) is exactly what sits behind that hole: the
  kubelet's own config and credentials, and write access to the node, not just the pod's own files.
- **`hostPID: true`** — shares the node's **PID namespace** instead of giving the container its own. Attack 02's
  `ps` saw every process on the node (`kubelet`, `containerd`, `cilium-agent`, other pods' containers), including
  their full command lines, which can themselves leak secrets passed as arguments. Combined with the capabilities
  above, a process visible this way can also be signaled or traced.
- **`runAsUser: 0`** — the container's main process runs as **UID 0** inside its **user namespace** (here, the same
  UID namespace as the host, since no user namespace remapping is configured), so it is the same root the kernel
  grants filesystem and capability checks to on the node — attack 07 reads this back as `KUBESHIELD_UID=0`.
- **`readOnlyRootFilesystem: false`** — the only one of the five that is not a kernel isolation feature as such: it
  is whether the container's own mount of its image layer is mounted read-write. Writable image layers are routine
  outside containers; the hardening value is that a read-only root makes "drop a tool, replace a binary, persist
  a backdoor in the image's own files" impossible without a separate writable volume. Attack 07's
  `KUBESHIELD_ROOTFS=writable` is this condition observed directly.
- **No `resources.limits`** — not a kernel isolation feature at all but the absence of a **cgroup** ceiling. The
  kubelet only writes a `memory.max`/`cpu.max` cgroup limit when the Pod spec asks for one; attack 07 reads back
  the literal string `max` for both, meaning the kernel enforces no ceiling and the container's `qosClass` is
  `BestEffort` (lowest priority to keep running, but no cap on how much it can take while it does).

Pod Security's `restricted` level (Phase 3, session 2) directly closes the first four — it refuses `privileged`,
`hostPath`, `hostPID` and `runAsUser: 0` at admission, before a Pod is ever stored. It does not look at
`readOnlyRootFilesystem` or `resources.limits` at all; those two are closed by configuring the app's own overlay
(session 2) and, later, enforced on anyone else's manifests by Kyverno (Phase 5).

### Check question Phase 3: what can an attacker do from a privileged pod that mounts the host filesystem?

(Owner to answer in their own words after reading the evidence in `results/evidence/02-host-access-baseline.txt`
and the breakdown above, then record it here.)

### Session 2: what broke under the `restricted` Pod Security Standard, and why (draft by Claude Code)

Only the database needed a real fix; the frontend and backend came up clean on the first try once given
the right non-root UID for each image (see `app/overlays/hardened/security-*.yaml`).

- **database (postgres), first attempt: `CrashLoopBackOff`.** The emptyDir for PGDATA was mounted
  directly at `/var/lib/postgresql/data`. Kubernetes' `fsGroup` only changes a volume's **group**
  ownership, not its owner, so the mountpoint came up `root:70` (group-writable, not owner-writable).
  postgres's own entrypoint found that directory already existing and tried `chmod 0700
  "$PGDATA"` to fix its permissions -- which the kernel only lets the *owner* (or root) do, and the
  container was neither. `initdb` failed with "could not change permissions of directory ...: Operation
  not permitted", on every restart. Fix: mount the emptyDir one level up, at `/var/lib/postgresql`
  instead. `data` then does not exist yet inside the fresh volume, so the entrypoint creates it itself
  with `mkdir` -- and a directory you create, you own, so the later `chmod` succeeds. (Full detail in the
  comment above `volumeMounts` in `app/overlays/hardened/security-database.yaml`.)
- **Pod Security admission is a static check, not an image scan.** It only verifies what the Pod spec
  declares (`runAsNonRoot: true`, no root `runAsUser`, no added capabilities beyond `NET_BIND_SERVICE`,
  `seccompProfile.type: RuntimeDefault`). It does not know that `python:3.13.7-alpine` and
  `postgres:16.10-alpine` both default to `root` if left unset. A Pod that only sets `runAsNonRoot: true`
  without naming a UID would have passed admission and then failed later at the kubelet
  (`CreateContainerConfigError: ... container has runAsNonRoot and image will run as root`) -- a second,
  later form of the same mistake, caught by naming the exact UID each image already uses internally
  (checked with `docker run <image> id <user>`, not guessed): nginx's "nginx" (101), postgres's "postgres"
  (70), and python's built-in "nobody" (65534).
- **One capability is allowed back even under `restricted`:** `NET_BIND_SERVICE`. Dropping every other
  capability still lets nginx bind to its own container port 80 (a port under 1024) as a non-root user,
  because that is the one exception the Pod Security Standard itself carves out of "no added capabilities".

### kubescape NSA framework score, namespace `shop` (full reports: `docs/kubescape/{baseline,hardened}.json`)

| State | Compliance score |
| --- | --- |
| baseline | 46.6% |
| hardened | 71.7% |

Controls fixed by this phase: allow privilege escalation, CPU/memory limits, immutable (read-only) root
filesystem, Linux hardening, non-root containers. Controls still failing in the hardened state, by design,
belong to later phases: "Ingress and Egress blocked" and "Cluster internal networking" are Phase 4
(network policy); "Administrative Roles" and "Automatic mapping of service account" reflect the backend
keeping its token on purpose (decision 003); "Prevent containers from allowing command execution" is the
`pods/exec` RBAC surface Kyverno and tighter RBAC narrow further in later phases. None of this phase's own
acceptance test (attacks 02 and 07 BLOCKED) depends on these remaining scores improving.

## Phase 4

### What the network layer does, in six ideas (draft by Claude Code, owner to check and rewrite)

- **The default network is flat.** Kubernetes asks the network plugin for one thing: every pod can reach every
  other pod by its IP, with no NAT. Nothing in that model says "should". The baseline matrix shows it: all 22
  tested cells open, including the frontend talking postgres to the database (attack 04) and the backend
  sending data to a server outside the cluster (attack 05, received by the listener at `172.21.0.5:9000`).
- **A NetworkPolicy is only a wish until the plugin enforces it.** The API server stores it and does nothing
  else. Cilium (not kindnet, decision 001) turns it into BPF programs attached to each pod's network interface.
- **Isolation is opt-in, per direction.** A pod is isolated for ingress (or egress) as soon as one policy selects
  it for that direction; from then on only what some policy allows passes. `default-deny` selects every pod
  for both. So under default-deny one connection needs TWO allows: egress on the sender, ingress on the receiver.
  The drift test shows it: removing `backend` breaks both frontend -> backend (its ingress) and
  backend -> database (its egress).
- **DNS is just another connection.** A lookup is a UDP packet to the CoreDNS pods in `kube-system`, port 53.
  Under default-deny egress it is dropped like everything else, so every connection *by name* fails, even the
  allowed ones. Removing `allow-dns` closes the three dns cells.
- **Cilium enforces by identity, not by IP.** Each set of pod labels gets a numeric identity; rules are compiled
  against identities, and Service IPs are translated to the chosen pod *before* the check. Things that are not
  pods get reserved identities: `world` (the listener), `kube-apiserver` (the API server on the control-plane
  node IP), `host`. That is why the API server needs `toEntities: [kube-apiserver]` (decision 006).
- **Stored is not enforced.** Right after `make harden`, attacks 04 and 05 were still ALLOWED for a few seconds:
  each agent had to compute the new policy and rebuild its pods' programs. `scripts/wait-network.sh` now waits
  for Cilium's own policy revision on every node (decision 007).

### What each policy protects (`make drift`, hardened state, removing one policy at a time)

| Policy removed | Cells that changed | Reading |
| --- | --- | --- |
| `default-deny` | client -> stray becomes **open** | the only policy whose removal *opens* something: a new workload nobody wrote a rule for |
| `allow-dns` | frontend, backend, database -> dns **closed** | default-deny egress also kills name lookups |
| `frontend` | client -> frontend, frontend -> backend **closed** | the frontend's own ingress and egress allows |
| `backend` | frontend -> backend, backend -> database **closed** | two allows per flow: its ingress and its egress |
| `database` | backend -> database **closed** | the receiving side of the app's last hop |
| `backend-apiserver` | backend -> api **closed** | without it attack 01 would be a timeout (ERROR), not RBAC's 403 |

Removing an allow rule *closes* cells, it does not open them, because default-deny still isolates the pod.
This is why the matrix needs both "open" and "closed" expectations to notice every removal.

### How a network block is proven (decision 007)

A dropped packet sends no error back: the attacker sees a timeout, which is also what a typo or a dead pod
looks like. So attacks 04 and 05 only say BLOCKED when Hubble, the flow log built into each Cilium agent, holds
a `Policy denied DROPPED` record for that exact flow since the attempt started, for example:
`shop/frontend-... <> shop/database-...:5432 Policy denied DROPPED (TCP Flags: SYN)`. The drops behind the 15
closed cells of the hardened matrix are saved in `docs/network/hubble-drops-hardened.txt`.

### kubescape after Phase 4

| State | Compliance score |
| --- | --- |
| baseline | 46.6% |
| hardened, Phase 3 | 71.7% |
| hardened, Phase 4 | 79.5% |

"Ingress and Egress blocked" and "Cluster internal networking" now pass. The three controls still failing are
RBAC-shaped: "Administrative Roles", "Automatic mapping of service account" (the backend keeps its token on
purpose, decision 003) and "Prevent containers from allowing command execution".

### Check question Phase 4: why does NetworkPolicy do nothing without an enforcing network plugin, and why must DNS be allowed explicitly under default-deny egress?

(Owner to answer in their own words, then record it here.)

## Phase 5

### What admission control does, in six ideas (draft by Claude Code, owner to check and rewrite)

- **Admission is the last gate before etcd.** A request is authenticated (who are you), authorized by RBAC (may
  you do this verb on this resource), then admitted: mutating admission may change the object, the schema is
  validated, validating admission may refuse it. Only then is it stored. RBAC answers "may dev-user create pods?";
  admission answers "may *this* pod, with *this* image and *these* settings, exist?".
- **Kyverno is a webhook in that stage.** The API server calls it over HTTPS for the requests its webhook
  configuration matches; Kyverno evaluates its policies and answers allow or deny. A policy is a list of CEL
  expressions that must be true (`ValidatingPolicy`) or a patch to apply (`MutatingPolicy`).
- **Audit before enforce.** `validationActions: [Audit]` records a failure in a PolicyReport and lets the request
  through. Run on the baseline (`make admission-audit`) it showed 24 failures: every app Deployment and pod uses
  `latest`, runs as root, writes its root filesystem and has no limits. `[Deny]` refuses them.
- **Two validating layers, in a fixed order.** Pod Security is a built-in plugin that runs before the webhook
  plugin; the first refusal wins. In `shop` it refuses attacks 02 and 07 before Kyverno sees them; attack 06 is
  compliant for Pod Security and only Kyverno refuses it. In a namespace without the Pod Security label
  (`sandbox`) Kyverno alone refuses 02 and 07: that is why both layers exist.
- **Mutation runs first, and only at creation.** The owner label is added by mutating admission, before any
  validation, so validators judge the final object. Pods that existed before the policy keep no label (`stray`).
- **A policy that matches nothing looks like a pass.** Three times in this phase something passed for the wrong
  reason: `image()` calls Docker Hub `index.docker.io` (a `docker.io` rule refused the app's own image);
  `kyverno test` counts `Excluded` as a pass; `kyverno apply` loaded zero policies from kustomize output and
  reported "0 fail". Hence tests that demand failures as well as passes, and exact policy names in each denial.

### Check question Phase 5: where does admission run relative to authentication and RBAC, and why does that order matter?

(Owner to answer in their own words, then record it here.)

## Phase 6

### What makes a before and after report believable (draft by Claude Code, owner to check and rewrite)

- **A verdict has three values, not two.** ALLOWED needs proof the goal was reached, BLOCKED needs proof a control
  refused, and everything else is ERROR. One ERROR fails the whole run (`attacks/run-all.sh`).
- **The contract says why, not only what.** `tests/expected.json` names, per attack and state, the verdict, the
  HTTP status in the audit log and the text the denial must contain. Attack 06 refused by Pod Security instead of
  Kyverno would be BLOCKED and still fail.
- **The audit log is a witness, not a control.** It is on in both states. It shows the attempt happened, who made
  it and what the API server answered. Reading it is part of the run, because it rotates away within hours.
- **RBAC "allow" and a refusal can appear together.** For attacks 02, 06 and 07 the audit entry says RBAC allowed
  the request, then the response is 403 or 400: admission refused it afterwards. That is the request path.
- **The audit log cannot see everything.** The packets of attacks 04 and 05 never touch the API server. The log
  holds the `exec` that started them; the proof of the block is Hubble's drop record.
- **From scratch, or it proves nothing.** `make report` deletes its inputs first, so a failed cycle leaves no
  report rather than an old one.

### Check question Phase 6: why must the attack scripts tell BLOCKED apart from ERROR?

(Owner to answer in their own words, then record it here.)
