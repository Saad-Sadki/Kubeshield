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
