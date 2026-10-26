# Concepts

Answers to the check questions, in my own words. Filled in by the owner, not by Claude.

## Phase 0

**Why is the default network plugin disabled, and what would silently go wrong with NetworkPolicy if it were not?**

kind's default CNI (kindnet) does not enforce NetworkPolicy, so we disable it and install Cilium, which does. Default-deny is not a Cilium feature: it is a standard NetworkPolicy (empty `podSelector`, `policyTypes: [Ingress, Egress]`, no allow rules). The API server only stores NetworkPolicy objects; the CNI plugin is what enforces them.

With kindnet the API would accept the policy without any error and `kubectl get networkpolicy` would show it, but nothing would act on it. Every pod could still reach every other pod, and I would wrongly believe the namespace was isolated. Attack 04 (frontend to database) would still be ALLOWED. With Cilium the policy is enforced and the attack is BLOCKED.
