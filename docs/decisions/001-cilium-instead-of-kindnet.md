# 001: Cilium instead of the default kind network plugin

**Context.** Phase 4 relies on default-deny NetworkPolicy. kind's default plugin (kindnet) does not enforce NetworkPolicy, so policies would be accepted by the API and then ignored.

**Options.** (a) keep kindnet, (b) Calico, (c) Cilium.

**Choice.** Cilium, installed with helm at the version pinned in `versions.env`, with `disableDefaultCNI: true` in `cluster/kind-config.yaml`. It enforces NetworkPolicy and gives Hubble for flow evidence in Phase 4.

**Consequence.** Nodes stay NotReady until Cilium runs, so `up.sh` must install it before waiting. Cilium uses more memory than kindnet.
