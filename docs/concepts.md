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
