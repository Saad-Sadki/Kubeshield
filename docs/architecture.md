# Architecture

KubeShield is one local cluster that can be switched between an insecure and a hardened state, an attack suite that
runs against whichever state is live, and a report that compares the two.

## The cluster

- kind: 1 control plane and 2 workers, each a Docker container.
- Cilium replaces kind's default network plugin, which does not enforce NetworkPolicy
  ([001](decisions/001-cilium-instead-of-kindnet.md)). Hubble, its flow log, is the evidence for network blocks.
- Kyverno is installed with the cluster and stays in both states. Only its policies belong to the hardened state.
- The API server writes an audit log in both states.
- A small listener container runs on the Docker network, outside Kubernetes. It is the "internet" that attack 05
  sends data to.

## The app

Three Deployments in namespace `shop`: `frontend` (nginx), `backend` (a small Python HTTP server) and `database`
(postgres), with fake credentials only. The workloads are stand-ins: their job is to be attacked and to keep running
once hardened.

`app/base` holds what both states share. `app/overlays/insecure` adds the flaws, each marked
`INSECURE ON PURPOSE`. `app/overlays/hardened` adds the fixes that belong to the app itself.

## Where each control sits

```mermaid
flowchart TD
    req["Request to the API server"] --> authn["Step 1: Authentication: who are you?"]
    authn --> rbac["Step 2: RBAC: may you do this? (attacks 01, 03, 08)"]
    rbac --> mutate["Step 3: Mutating admission: Kyverno adds the owner label"]
    mutate --> psa["Step 4: Pod Security restricted (attacks 02, 07)"]
    psa --> kyv["Step 5: Kyverno validating policies (attack 06)"]
    kyv --> etcd[("Step 6: etcd: the object now exists")]
    etcd --> run["Scheduler and kubelet start the pod"]
    run --> net["At runtime: Cilium enforces NetworkPolicy (attacks 04, 05)"]
```

The schema check that sits between mutating and validating admission is left out of the picture.

The four layers answer different questions, so none replaces another:

| Layer | Question | Judges | Cannot see |
| --- | --- | --- | --- |
| RBAC | may this identity do this verb on this resource? | identity, verb, resource, name | what is inside the object |
| Pod Security | is this pod configured safely? | the pod's security settings | images, registries, limits |
| Kyverno | does this object meet our rules? | any field of the object | reads and network traffic |
| NetworkPolicy | may these two talk? | packets between endpoints | anything done through the API |

## Network flows in the hardened state

```mermaid
flowchart LR
    client["client namespace"] -->|80| fe["frontend"]
    fe -->|8080| be["backend"]
    be -->|5432| db[("database")]
    be -->|6443| api["API server"]
    fe & be & db -->|53| dns["CoreDNS"]
```

Everything else to or from a pod in `shop` is dropped ([006](decisions/006-network-policy-shape.md)).

## Switching states

| Command | What happens |
| --- | --- |
| `make harden` | deletes the insecure RBAC, applies the admission policies and waits until they enforce, applies the hardened app and every layer in `hardening/`, waits until Cilium enforces |
| `make baseline` | deletes every hardening object, waits until Kyverno stops enforcing, applies the insecure overlay, waits until Cilium catches up |

The waits matter: a policy that is stored is not yet a policy that is enforced
([007](decisions/007-proving-a-network-block.md)).

## From attack to report

1. Each script in `attacks/` reads the live state from a label on `shop`, tries one thing and decides
   ALLOWED, BLOCKED or ERROR. ALLOWED needs proof the goal was reached, BLOCKED needs proof a control refused, and
   anything else is ERROR ([002](decisions/002-attack-identities-and-verdicts.md)).
2. `attacks/run-all.sh` runs all eight and attaches the matching audit log entry to each result. Any ERROR or missing
   entry fails the run.
3. `tests/expected.json` is the contract: the verdict, the audit HTTP status and the denial text expected per attack.
   A block by the wrong control fails.
4. `scripts/report.py` builds [report.md](report.md) from the result files
   ([009](decisions/009-report-pipeline.md)).

CI runs static checks and offline tests, then builds a real cluster and runs the whole cycle
([010](decisions/010-ci-fast-job.md)).

## Decision records

| Record | Subject |
| --- | --- |
| [001](decisions/001-cilium-instead-of-kindnet.md) | Cilium instead of the default network plugin |
| [002](decisions/002-attack-identities-and-verdicts.md) | Attack identities and how a verdict is decided |
| [003](decisions/003-rbac-hardening-shape.md) | Shape of the RBAC hardening |
| [004](decisions/004-attack-02-07-design.md) | How attacks 02 and 07 prove their goal |
| [005](decisions/005-pod-security-layer-shape.md) | Where the Pod Security labels live |
| [006](decisions/006-network-policy-shape.md) | Shape of the network layer |
| [007](decisions/007-proving-a-network-block.md) | Proving a network block, and when a state is enforced |
| [008](decisions/008-admission-policy-shape.md) | Kyverno API, scope, failure mode and exceptions |
| [009](decisions/009-report-pipeline.md) | How the proof is collected and judged |
| [010](decisions/010-ci-fast-job.md) | Shape of the CI fast job |
