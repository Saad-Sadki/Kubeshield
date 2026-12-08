# Project 0: KubeShield, a Hardened Kubernetes Baseline

Oct 26, 2026 · @Saad

## Objective

**KubeShield** is one repository that takes a Kubernetes cluster from insecure to hardened and proves it. It combines the five Kubernetes micro projects (K1 to K5) into a single story:

1. Deploy the same small three-tier app (frontend, backend, database) in two states on one local kind cluster: **baseline** (deliberately sloppy defaults) and **hardened** (RBAC, Pod Security, default-deny networking and Kyverno admission policies applied).
2. Run the **same attack suite** against both states. Each attack prints `ALLOWED` or `BLOCKED`.
3. Generate a **before and after report** showing which control stopped which attack, with API audit log evidence for every attempt.

The value is the proof. Anyone can install Kyverno from a tutorial. This repo shows that you know what each control is for, because you demonstrated the attack it stops.

**What this file is.** This document is the specification for the repo. Export it, place it in the repo root as `PROJECT.md`, and have Claude Code follow it phase by phase. The section "Rules for Claude Code" is meant to be copied into `CLAUDE.md`.

**What you will be able to explain at the end**

- The path of a request through the API server and where each control sits on it
- Why RBAC, Pod Security, network policy and admission policy are four different layers and not duplicates
- Why a default Kubernetes cluster lets every pod reach every other pod
- How to turn security rules into code with automated tests

**Resume line (adjust the number to what you actually build):** *Built and red-teamed a hardened Kubernetes baseline (RBAC, Pod Security Standards, Cilium default-deny networking, Kyverno admission policies, API audit logging) with an automated attack suite showing eight attack paths allowed in a deliberately misconfigured baseline and blocked after hardening.*

## Rules for Claude Code

Copy this section into `CLAUDE.md` at the repo root. It exists so that Claude Code builds the project in a way that teaches you, stays safe, and produces consistent work across many short sessions.

**Working style**

1. **Work one phase at a time.** Read the current phase in the build plan, do only that phase, then stop at its acceptance test and show the output. Never start the next phase on your own.
2. **Explain before generating.** Before writing files for a task group, give a short explanation (3 to 6 lines) of the concept and what you are about to build. After generating, explain every non-obvious line of YAML or script.
3. **Red first.** For every control, write the attack that succeeds in the baseline first, then add the control, then confirm the same attack is blocked. Never add a control without its attack.
4. **End each phase with its check question.** Ask it, wait for the owner's answer, and correct it if it is wrong. The owner records the final answer in `docs/concepts.md` in their own words.
5. **Record decisions.** When choosing between real alternatives, write a short decision record in `docs/decisions/` (context, options, choice, consequence).

**Safety**

6. Operate only on the kind cluster named `kubeshield` (kubectl context `kind-kubeshield`). Every script must begin with a guard that aborts if the current context is anything else.
7. No cloud accounts, no real credentials, no secrets in the repo. All secrets in the app are obviously fake values.
8. Baseline manifests are insecure on purpose. Mark each insecure line with a comment `# INSECURE ON PURPOSE: <reason>` so it is never mistaken for a mistake or copied elsewhere.

**Quality**

9. Pin every version (kind, kubectl, Cilium, Kyverno, helm, images) in `versions.env`. Never use the `latest` tag in the hardened state.
10. Shell scripts use `set -euo pipefail`, are idempotent, and pass `shellcheck`. YAML passes `yamllint` and `kubeconform`.
11. Every control has a test, and `make test` must pass before any commit.
12. Small commits, one per task group, with the message format `phase-N: what changed`.
13. Prefer plain tools (bash, kubectl, kustomize, helm, python standard library) over extra frameworks. The owner must be able to read everything.
14. If a step fails or behaves unexpectedly, diagnose and explain the cause before changing anything. Do not retry blindly or loosen a control to make a test pass.

**Progress log (`STATUS.md`)**

15. `STATUS.md` in the repo root is the handoff between this repo and the owner's Claude Project, where the owner reviews the concepts and prepares the next phase. Keep it accurate and short.
16. **At the end of every session, and always when a phase's acceptance test passes, update `STATUS.md` before the final commit.** Commit it on its own with the message `status: phase N, <what changed>`.
17. Mark a phase done only if its acceptance test passed in this session, and record the command run and its result. Never mark a phase done from memory or assumption.
18. In "Concepts to review", list the concepts the phase used and its check question. Do not mark the question answered until the owner has answered it.
19. Describe the current state, not the whole history. Replace outdated lines instead of piling up new ones.

Use this template for `STATUS.md`:

```markdown
# KubeShield status

Last updated: YYYY-MM-DD (session N)

## Current phase
Phase N: <name>. State: not started | in progress | done

## Done
- Phase 0: acceptance test passed (YYYY-MM-DD)

## This session
- What was built or changed, in 3 to 5 lines
- Acceptance test: command run and result

## Decisions
- Choice made and why (link to docs/decisions/NNN if one exists)

## Problems and open questions
- Anything failing, surprising or unresolved, with the exact error

## Concepts to review in the Claude Project
- Concepts this phase used
- Check question for this phase
- Anything Claude Code explained that the owner should double check

## Next
- Next phase and its first task
```

**Starter prompt for each session**

```markdown
Read PROJECT.md, CLAUDE.md and STATUS.md. We are on Phase <N>. Summarize the goal and the
concepts in 5 lines, list the files you will create, then wait for my go-ahead.
```

**Closing prompt for each session**

```markdown
This phase is done (or we are stopping for now). Update STATUS.md using the
template in CLAUDE.md: what was built, the acceptance test result, decisions,
open problems, the concepts to review and the check question. Then commit it
as "status: phase N".
```

## Decisions and scope

| Decision | Choice | Why |
| --- | --- | --- |
| Repo structure | One monorepo named `kubeshield`; K1 to K5 are phases and folders, not separate repos | One story and one set of shared tooling (cluster, app, attacks) reads as a real project, not five tutorials |
| Cluster | kind (Kubernetes in Docker), 1 control plane and 2 workers | Free, local, disposable, and fast to rebuild |
| Network plugin | Cilium, with the default kind network plugin disabled | The default kind plugin does not enforce NetworkPolicy, so default-deny would silently do nothing |
| Two states | One cluster, toggled by `make baseline` and `make harden`, using kustomize overlays | Two clusters would double the memory use for no extra learning |
| Admission engine | Kyverno | Policies are plain YAML, and it has a built-in test command that runs in CI |
| Pod Security | Built-in Pod Security Admission (restricted) plus Kyverno | Pod Security is the standard baseline; Kyverno adds custom rules such as approved registries and resource limits |
| Attack suite | Bash scripts using `kubectl`, results as JSON | Transparent and readable; every attack is a few lines you can explain |
| Report | One Python script using only the standard library | No dependencies, easy to audit |
| Scanner | kubescape for a before and after score | Gives a recognizable external number to quote |

**In scope:** audit logging, RBAC and ServiceAccounts, pod hardening and Pod Security, network segmentation, admission policy, the attack suite, CI, and documentation.

**Out of scope for version 1:** cloud IAM and EKS specifics (that is the Secure AWS Landing Zone project), service mesh, runtime detection and image signing (listed as extensions at the end).

**Requirements**

- Linux, or Windows with WSL2, with Docker running
- Roughly 6 GB of free memory for three nodes plus Cilium. If memory is tight, use 1 control plane and 1 worker.
- Tools: kind, kubectl, helm, kustomize, Python 3, shellcheck, yamllint, kubeconform, kubescape, and the Kyverno CLI

**Honest limits, stated in the README**

- kind is not a managed cloud cluster. There is no cloud metadata service and no cloud IAM mapping, so those attack paths belong to the AWS project.
- The audit log is available in both states, because visibility is not a control that blocks anything. The report uses it as evidence of each attempt, not as a defense.
- The attacks are scripted simulations of real techniques, run only against your own local cluster.

## Architecture

&#91;embedded content: KubeShield architecture · make commands, attack suite, cluster states, report\]

The Makefile switches the cluster between the two states, and the attack suite runs inside it. Every attack result lands in a JSON file, and the report compares the two states. The four hardening layers map one to one to projects K2 to K5, while K1 provides the audit log that records every attempt.

## Repository layout

```
kubeshield/
├── README.md                  public front page (written in Phase 8)
├── PROJECT.md                 this document
├── STATUS.md                  live progress log, updated after every session
├── CLAUDE.md                  rules for Claude Code (from this document)
├── Makefile                   up, baseline, harden, attack, report, test, down
├── versions.env               pinned versions of every tool and image
├── .github/workflows/ci.yml   CI pipeline (Phase 7)
│
├── cluster/
│   ├── kind-config.yaml       1 control plane + 2 workers, default CNI disabled, audit mounts
│   ├── audit-policy.yaml      what the API server records
│   └── cilium-values.yaml     Cilium settings
│
├── app/
│   ├── base/                  the neutral 3-tier "shop" app: frontend, backend, db
│   └── overlays/
│       ├── insecure/          baseline state, every flaw marked INSECURE ON PURPOSE
│       └── hardened/          hardened state: non-root, limits, own ServiceAccounts
│
├── hardening/
│   ├── 10-rbac/               Roles, bindings, per-workload ServiceAccounts
│   ├── 20-pod-security/       namespace labels for the restricted standard
│   ├── 30-network/            default-deny, DNS, and explicit allow policies
│   └── 40-admission/
│       ├── kyverno-values.yaml
│       ├── policies/          the Kyverno policies
│       └── tests/             good and bad resources for `kyverno test`
│
├── attacks/
│   ├── lib.sh                 shared helpers: run, record result, guard context
│   ├── 01-token-secret-read.sh
│   ├── 02-privileged-hostpath.sh
│   ├── 03-rbac-escalation.sh
│   ├── 04-lateral-movement.sh
│   ├── 05-egress-exfiltration.sh
│   ├── 06-untrusted-image.sh
│   ├── 07-root-no-limits.sh
│   ├── 08-exec-into-pod.sh
│   └── run-all.sh             runs every attack, writes results/<state>.json
│
├── scripts/
│   ├── up.sh  down.sh         create and destroy the cluster
│   ├── baseline.sh            remove hardening, apply insecure overlay
│   ├── harden.sh              apply hardening layers in order
│   ├── scan.sh                kubescape before and after
│   └── report.py              builds docs/report.md from results/
│
├── tests/
│   ├── reachability.sh        asserts the pod-to-pod reachability matrix
│   └── expected.json          contract: every attack ALLOWED in baseline, BLOCKED hardened
│
├── results/                   baseline.json, hardened.json, scan scores (generated)
│
└── docs/
    ├── architecture.md        diagram and explanation
    ├── threat-model.md        assets, attackers, attacks, controls
    ├── concepts.md            your answers to the check questions
    ├── decisions/             short decision records
    └── report.md              generated before and after report
```

| Folder | Purpose | Created in |
| --- | --- | --- |
| `cluster/` | Builds the local cluster and turns on audit logging | Phase 0 and 1 |
| `app/` | The workload being attacked and protected, in two states | Phase 1 |
| `hardening/10-rbac/` | Least privilege and no token abuse | Phase 2 |
| `hardening/20-pod-security/` | Pod and container restrictions | Phase 3 |
| `hardening/30-network/` | Network segmentation | Phase 4 |
| `hardening/40-admission/` | Policy as code with tests | Phase 5 |
| `attacks/` | The proof, one script per attack | Written alongside each control, collected in Phase 6 |
| `tests/` and `.github/` | Automatic verification | Phases 4 to 7 |
| `docs/` and `README.md` | What a reader sees first | Throughout, finished in Phase 8 |
| STATUS.md (repo root) | Progress log that Claude Code updates after every session; you bring it to the Claude Project to prepare the next phase | Phase 0, then every session |

## Attack catalog

Eight attacks, each tied to the control that stops it. The expected results are the contract in `tests/expected.json`: every attack is `ALLOWED` in the baseline and `BLOCKED` when hardened.

| ID | Attack | Baseline | Hardened | Stopped by | MITRE ATT&CK |
| --- | --- | --- | --- | --- | --- |
| 01 | From inside a pod, use its ServiceAccount token to read Secrets through the API | ALLOWED | BLOCKED | K2: least-privilege Role, token automount off | T1552.007 |
| 02 | Deploy a privileged pod that mounts the node filesystem | ALLOWED | BLOCKED | K3: Pod Security (restricted), K5: Kyverno | T1610, T1611 |
| 03 | A low-privilege ServiceAccount creates a binding to `cluster-admin` | ALLOWED | BLOCKED | K2: no permission to create bindings | Privilege escalation, no exact container-matrix technique |
| 04 | The frontend pod connects directly to the database | ALLOWED | BLOCKED | K4: default-deny network policy | T1046 |
| 05 | The backend pod sends data to a listener outside the cluster | ALLOWED | BLOCKED | K4: default-deny egress | T1048 |
| 06 | Deploy an image tagged `latest` from an unapproved registry | ALLOWED | BLOCKED | K5: Kyverno registry and tag policies | T1610 |
| 07 | Run a container as root, with a writable filesystem and no resource limits | ALLOWED | BLOCKED | K3: Pod Security, K5: Kyverno | T1496 |
| 08 | A low-privilege identity opens a shell in another pod with `kubectl exec` | ALLOWED | BLOCKED | K2: no `pods/exec` permission | T1609 |

Verify the ATT&CK identifiers on attack.mitre.org before publishing, since the matrix is revised over time.

**Rules every attack script follows**

- It prints one line, `ALLOWED` or `BLOCKED`, and appends a JSON record with the attack ID, the state, the result, a short evidence snippet and the time.
- `ALLOWED` means the attacker's goal was achieved. `BLOCKED` means a control refused it, and the script records which one (for example the Kyverno policy name or the RBAC error message).
- A failure for an unrelated reason (typo, timeout, missing tool) is recorded as `ERROR` and fails the run. A test that fails for the wrong reason must never count as a block.
- Attack 05 targets a small listener container on the Docker network outside the cluster, so the result does not depend on internet access.
- Each script cleans up after itself, so it can run twice in a row.
- After each run, the report pulls the matching API audit log entry for every attack as evidence that the attempt happened and was recorded.

## Model and effort guide

This guide tells you which Claude Code model and effort level to select for each phase. The recommendations are a starting point, not a tested rule: switch models inside a session with `/model` when the work changes character, and check what effort levels your Claude Code version offers.

| Level | Model | Effort | Use it for |
| --- | --- | --- | --- |
| Default | Claude Sonnet 5.5 | medium | Writing manifests, scripts, Makefile targets, docs, and tests whose expected result is already clear |
| Scaffolding | Claude Sonnet 5.5 | low | Mechanical, well-specified files (Makefile placeholders, `.gitignore`, directory layout, docs formatting) |
| Careful build | Claude Sonnet 5.5 | high | Code where a quiet mistake would corrupt the proof (result classification, report logic) |
| Hard debugging or design | Claude Opus 5.5 | high | Failures you cannot explain, and anything involving Cilium, NetworkPolicy or Kyverno behavior |

**Rules of thumb**

- Start each phase on its listed model and effort. Move up only when something fails in a way you cannot explain, then move back down once it is solved.
- Moving up does not relax rule 14: diagnose and explain the cause first, and never loosen a control to make a test pass.
- Claude Haiku 5.5 is too light for debugging cluster behavior, and Claude Fable 5.1 adds extra safety measures around cybersecurity that may interfere with the attack scripts. Neither is recommended here.
- Anything that quotes a version number, a commit SHA or a tool flag should be checked against the real source (release pages, `--help`, `helm search repo`), whichever model wrote it.

## Build plan

Nine phases. Each one ends at an acceptance test, which is a stopping point you can pause at for days without losing context. Tick the boxes in this document, or copy the checklists into your issue tracker.

### Phase 0: Foundation (1 session)

**Goal:** a reproducible local cluster you can create and destroy with one command.

**Model and effort:** Sonnet 5.5, low to medium. Mostly scaffolding. Use medium for `up.sh` and the kind config, and verify every pinned version number yourself before the first run. Escalate to Opus 5.5, high, only if Cilium does not come up or nodes stay NotReady.

**Files:** `Makefile`, `versions.env`, `CLAUDE.md`, `cluster/kind-config.yaml`, `cluster/cilium-values.yaml`, `scripts/up.sh`, `scripts/down.sh`

- [ ] Run `git init`, add `.gitignore` and a licence, and place `PROJECT.md` and `CLAUDE.md` in the root
- [ ] Write `versions.env` with pinned versions of kind, kubectl, helm, Cilium and the images
- [ ] Write `kind-config.yaml` with 1 control plane and 2 workers, the default network plugin disabled, and an explicit pod subnet
- [ ] Write `up.sh` (context guard, create cluster, install Cilium with helm, wait until all nodes are Ready) and `down.sh`
- [ ] Create the Makefile with working `up` and `down`, and placeholder targets for the rest

* [ ] Create `STATUS.md` from the template in "Rules for Claude Code" and commit it, so every later session starts from it

**Acceptance test:** `make up` gives 3 Ready nodes and running Cilium pods; running it twice does not fail; `make down` removes the cluster.

**Check question:** Why is the default network plugin disabled, and what would silently go wrong with NetworkPolicy if it were not?

### Phase 1: Anatomy, audit log and the baseline app (2 sessions)

**Goal:** understand the control plane, record every API request, and deploy the deliberately insecure app.

**Model and effort:** Sonnet 5.5, medium for both sessions. In session 1, the audit mounts in the kind config are easy to get wrong and a bad audit flag can stop the API server from starting: if the control plane will not come up, switch to Opus 5.5, high, to diagnose from the kubelet and API server logs. Session 2 (insecure overlay, reading etcd) stays on Sonnet, medium.

**Files:** `cluster/audit-policy.yaml`, `cluster/kind-config.yaml` (updated), `app/base/*`, `app/overlays/insecure/*`, `scripts/baseline.sh`, `docs/concepts.md`

**Session 1**

- [ ] Write the audit policy (metadata level by default, request level for creation and changes of pods and bindings, metadata only for Secrets so contents are never logged)
- [ ] Mount the policy and a log path into the control plane through the kind config and recreate the cluster
- [ ] List the pods in `kube-system` and write one line each on their job in `docs/concepts.md`
- [ ] Write `app/base`: namespace `shop` with frontend, backend and database Deployments and Services, using fake credentials only

**Session 2**

- [ ] Write the insecure overlay with every flaw marked `# INSECURE ON PURPOSE`: a ServiceAccount bound to `cluster-admin`, token automount on, containers running as root with writable filesystems and no limits, `latest` image tags, nothing restricting privileged pods
- [ ] Write `scripts/baseline.sh` to remove all hardening resources and apply the insecure overlay, safe to run repeatedly
- [ ] Apply one Deployment, find its creation in the audit log, and read its key from etcd; note what is stored
- [ ] Write the request path from `kubectl apply` to a running container in your own words

**Acceptance test:** `make baseline` leaves the three workloads Running in `shop`, and `make test` finds the audit log entry for the creation of the frontend Deployment.

**Check question:** Trace a `kubectl apply` of a Deployment to a running container, step by step.

### Phase 2: RBAC and ServiceAccounts, K2 (2 sessions)

**Goal:** least privilege, and proof that loose RBAC becomes privilege escalation. Attacks 01, 03 and 08.

**Model and effort:** Session 1: Sonnet 5.5, high for `attacks/lib.sh`, because the ALLOWED, BLOCKED and ERROR classification is the foundation of every later result and a wrong rule makes an error look like a block. Medium for the attack scripts themselves. Session 2: Sonnet 5.5, medium for the Roles, bindings and `harden.sh`. Switch to Opus 5.5, high, if an attack stays ALLOWED after hardening and you cannot see which permission still grants it.

**Files:** `attacks/lib.sh`, `attacks/01-*.sh`, `03-*.sh`, `08-*.sh`, `hardening/10-rbac/*`, `app/overlays/hardened/*` (ServiceAccounts), `scripts/harden.sh`, `scripts/rbac-audit.sh`

**Session 1**

- [ ] Write `attacks/lib.sh`: context guard, JSON result recording, and the ALLOWED, BLOCKED and ERROR logic
- [ ] Add a low-privilege identity `dev-user` to the insecure overlay with deliberately sloppy permissions, marked INSECURE ON PURPOSE
- [ ] Write attacks 01, 03 and 08 and confirm all three report ALLOWED in the baseline

**Session 2**

- [ ] Write `hardening/10-rbac`: one ServiceAccount per workload with token automount off unless needed, a minimal Role for the backend, a read-only Role for `dev-user` (pods and logs in `shop` only), and remove the `cluster-admin` binding
- [ ] Write the first version of `scripts/harden.sh`, applying the layers in numeric order
- [ ] Write `scripts/rbac-audit.sh` listing which identities can read Secrets, exec into pods or create bindings
- [ ] Save the `kubectl auth can-i --list` output for each identity in `docs/`

**Acceptance test:** attacks 01, 03 and 08 are ALLOWED after `make baseline` and BLOCKED after `make harden`, with the denial message recorded as evidence.

**Check question:** Why is a mounted ServiceAccount token a credential, and why does the scope of a binding (Role versus ClusterRole) matter?

### Phase 3: Pod hardening, K3 (2 sessions)

**Goal:** limit what an attacker can do from inside a compromised container. Attacks 02 and 07.

**Model and effort:** Session 1: Sonnet 5.5, medium (two attack scripts and evidence capture). Session 2: Sonnet 5.5, medium to high. Making the app run under the `restricted` standard (non-root, read-only filesystem, dropped capabilities, seccomp) often breaks images in non-obvious ways. If a workload will not start and the cause is unclear, move to Opus 5.5, high, and fix the app configuration, never the Pod Security label.

**Files:** `attacks/02-*.sh`, `attacks/07-*.sh`, `hardening/20-pod-security/*`, `app/overlays/hardened/*` (security contexts), `scripts/scan.sh`

**Session 1**

- [x] Write attacks 02 (privileged pod mounting the node filesystem) and 07 (root, writable, no limits) and confirm ALLOWED in the baseline
- [x] From the privileged pod, list host files and processes and keep the output as evidence
- [x] In `docs/concepts.md`, write which Linux feature each insecure setting weakens (capabilities, namespaces, mounts)

**Session 2**

- [x] Label `shop` to enforce the `restricted` Pod Security Standard, and also set the warn and audit modes
- [x] Harden the app in the hardened overlay: non-root user, read-only root filesystem, no privilege escalation, all capabilities dropped, `RuntimeDefault` seccomp profile, requests and limits, and writable `emptyDir` volumes only where needed
- [x] Fix whatever breaks under the restricted standard and note what broke and why
- [x] Run kubescape on the namespace before and after and save both scores

**Acceptance test:** attacks 02 and 07 are BLOCKED when hardened, and all three workloads are still Running and Ready.

**Check question:** What can an attacker do from a privileged pod that mounts the host filesystem?

### Phase 4: Network isolation, K4 (3 sessions)

**Goal:** replace the flat default network with explicit allowed flows. Attacks 04 and 05.

**Model and effort:** Opus 5.5, high for the whole phase. This is one of the two hardest phases: Cilium enforcement, default-deny with DNS, the outside listener on the Docker network, and Hubble all fail silently or in confusing ways. Session 1 (listener, attacks, matrix script) can drop to Sonnet 5.5, high. Sessions 2 and 3 (policies, Hubble evidence, drift test) should stay on Opus.

**Files:** `attacks/04-*.sh`, `attacks/05-*.sh`, `hardening/30-network/*`, `tests/reachability.sh`

**Session 1**

- [ ] Add a small listener container on the kind Docker network outside the cluster to act as the exfiltration target
- [ ] Write attacks 04 (frontend to database) and 05 (backend to the outside listener) and confirm ALLOWED in the baseline
- [ ] Write `tests/reachability.sh` to print the full source by destination matrix

**Session 2**

- [ ] Write default-deny for ingress and egress in `shop`, then allow DNS explicitly
- [ ] Allow only: a `client` namespace to the frontend, the frontend to the backend, and the backend to the database, each on specific ports
- [ ] Confirm attacks 04 and 05 are BLOCKED and the allowed path still works

**Session 3**

- [ ] Observe flows with Hubble and save the dropped flows as evidence
- [ ] Make `tests/reachability.sh` assert the expected matrix and fail on any drift
- [ ] Delete one policy on purpose, watch the test fail, then restore it

**Acceptance test:** the reachability test passes when hardened and fails when any policy is removed.

**Check question:** Why does NetworkPolicy do nothing without an enforcing network plugin, and why must DNS be allowed explicitly under default-deny egress?

### Phase 5: Admission control, K5 (3 sessions)

**Goal:** reject unsafe objects before they are stored, as policy as code with tests. Attack 06, and a second line of defense for 02 and 07.

**Model and effort:** Opus 5.5, high for sessions 1 and 2. Kyverno policy syntax (match, exclude, validate patterns, audit versus enforce, PolicyException) is subtle, and a policy that silently matches nothing looks like a pass. Session 3 (good and bad test resources, `kyverno test`, the mapping table) can run on Sonnet 5.5, medium, once the policies are stable.

**Files:** `attacks/06-*.sh`, `hardening/40-admission/*`, `tests/` additions

**Session 1**

- [ ] Install Kyverno with helm at the pinned version, excluding system namespaces
- [ ] Write attack 06 and confirm ALLOWED in the baseline
- [ ] Write the policies in audit mode first: no `latest` tag, approved registries only, require resource limits, require non-root, no privileged containers
- [ ] Read the policy reports to see what would have been rejected

**Session 2**

- [ ] Switch the policies to enforce and confirm attack 06 is BLOCKED
- [ ] Rerun attacks 02 and 07 and note which layer rejected them first, and why both layers exist
- [ ] Add one mutate policy that adds a default label to workloads
- [ ] Document one exception through a PolicyException and say when it is acceptable

**Session 3**

- [ ] Write good and bad test resources for every policy and make `kyverno test` pass
- [ ] Add `kyverno test` to `make test`
- [ ] Write a table in `docs/` mapping each policy to the attack it prevents

**Acceptance test:** attack 06 is BLOCKED with the policy name in the evidence, and `kyverno test` is green. `make baseline` removes the policies but leaves the Kyverno controller installed.

**Check question:** Where does admission run relative to authentication and RBAC, and why does that order matter?

### Phase 6: Attack runner and report (2 sessions)

**Goal:** one command that produces the before and after proof.

**Model and effort:** Session 1: Sonnet 5.5, high for `run-all.sh` and the `make report` cycle ordering, since the full baseline, attack, harden, attack, scan, report sequence must be reliable and exit non-zero on any ERROR. Session 2: Sonnet 5.5, medium for `report.py` (standard library only) and the comparison against `tests/expected.json`. Use Opus 5.5 only if the full cycle fails intermittently.

**Files:** `attacks/run-all.sh`, `scripts/scan.sh`, `scripts/report.py`, `tests/expected.json`, `results/*`, `docs/report.md`

**Session 1**

- [ ] Write `run-all.sh` to run every attack for the current state and write `results/<state>.json`, exiting non-zero on any ERROR
- [ ] Finish `scripts/scan.sh` to save the kubescape score for each state
- [ ] Define `make report` as the full cycle: baseline, attack, harden, attack, scan, report

**Session 2**

- [ ] Write `scripts/report.py` (standard library only) to build `docs/report.md` with one row per attack: baseline result, hardened result, stopping control, evidence and the matching audit log entry
- [ ] Add the reachability matrix and the scan scores to the report
- [ ] Make `make test` compare actual results to `tests/expected.json`

**Acceptance test:** `make report` regenerates `docs/report.md` from scratch with 8 rows, every baseline result ALLOWED and every hardened result BLOCKED.

**Check question:** Why must the attack scripts tell BLOCKED apart from ERROR?

### Phase 7: Continuous integration (1 session)

**Goal:** every change is verified automatically, so the security claims cannot silently rot.

**Model and effort:** Sonnet 5.5, medium for the workflow. Look up every action's commit SHA from the real repository rather than trusting a generated one. If the cluster job is slow, flaky or fails only on the CI runner, switch to Opus 5.5, high, to diagnose it from the logs.

**Files:** `.github/workflows/ci.yml`

- [ ] Add a fast job: shellcheck, yamllint, kubeconform on rendered manifests, and `kyverno test`
- [ ] Add a cluster job: create the kind cluster, run the full cycle, compare to `tests/expected.json`, and upload `docs/report.md` as an artifact
- [ ] Pin every action to a commit SHA and set `permissions: contents: read`
- [ ] If the cluster job is slow or flaky, require only the fast job on pull requests and run the cluster job on `main`
- [ ] Add the CI badge to the README

**Acceptance test:** a green run on `main`, and a pull request that deletes a network policy fails.

**Check question:** Why pin actions to commit SHAs and restrict the token permissions?

### Phase 8: Documentation and publication (1 session)

**Goal:** a stranger understands and verifies the project in two minutes.

**Model and effort:** Sonnet 5.5, low to medium. Use medium for the threat model and the README, low for formatting and the decision records. Write the check question answers in `docs/concepts.md` yourself, in your own words. Ask Claude only to review them.

**Files:** `README.md`, `docs/architecture.md`, `docs/threat-model.md`, `docs/concepts.md`, `docs/decisions/*`

- [ ] Write the README: one-paragraph pitch, the architecture diagram from this document, a quick start of five commands or fewer, the results table, a threat model summary, and the honest limits
- [ ] Write the threat model: assets, attacker positions (compromised pod, low-privilege user, malicious manifest), each attack and its control
- [ ] Finalize `docs/concepts.md` with all check question answers in your own words
- [ ] Write 5 to 8 decision records
- [ ] Record a 2 to 3 minute terminal demo: baseline ALLOWED, `make harden`, hardened BLOCKED
- [ ] Tag `v1.0.0`, pin the repo on GitHub, and add the resume line

**Acceptance test:** someone who has never seen the repo can run `make report` using only the README.

**Check question:** Explain the project in 60 seconds: the question, what you built, what went wrong, and the proof.

## Definition of done

The project is finished and publishable when every box below is ticked.

**Works**

- [ ] `make up`, `make baseline`, `make harden`, `make attack`, `make report` and `make down` all work from a clean machine using only the README
- [ ] All 8 attacks are ALLOWED in the baseline and BLOCKED when hardened, and `make test` enforces this against `tests/expected.json`
- [ ] The application is still healthy and reachable along its allowed path in the hardened state
- [ ] The reachability matrix test passes, and fails when a policy is removed
- [ ] `kyverno test` passes with a good and a bad case for every policy

**Proven**

- [ ] `docs/report.md` is generated, with evidence and an audit log entry for each attack
- [ ] Before and after kubescape scores are recorded
- [ ] CI is green on `main` and fails on a deliberately broken pull request

**Understood**

- [ ] All check questions are answered in `docs/concepts.md` in your own words
- [ ] You can draw the request path and the four control layers from memory
- [ ] You can explain, for each attack, why the baseline allows it and which control stops it

**Published**

- [ ] README has the pitch, the architecture diagram, a quick start, the results table and the honest limits
- [ ] Threat model and 5 to 8 decision records are written
- [ ] A 2 to 3 minute demo recording is linked
- [ ] Tagged `v1.0.0`, pinned on GitHub, and the resume line added

* [ ] `STATUS.md` is current: every finished phase is listed with its acceptance test result

**README must answer, in this order:** what is this and what does it prove, how do I run it, what does the result look like, what are the limits.

## Time plan and extensions

A session is about 2 to 3 hours. Every phase ends at a stopping point, so you can pause for a week and resume at the next unticked box.

| Phase | Sessions | Running total | Safe pause point | Model and effort |
| --- | --- | --- | --- | --- |
| 0 Foundation | 1 | 1 | Cluster comes up and goes down with one command | Sonnet 5.5, low to medium |
| 1 Anatomy and baseline (K1) | 2 | 3 | Insecure app running, audit log verified | Sonnet 5.5, medium |
| 2 RBAC (K2) | 2 | 5 | Attacks 01, 03, 08 blocked | Sonnet 5.5, high for `lib.sh`, else medium |
| 3 Pod hardening (K3) | 2 | 7 | Attacks 02, 07 blocked | Sonnet 5.5, medium to high |
| 4 Network (K4) | 3 | 10 | Attacks 04, 05 blocked, matrix test passes | Opus 5.5, high |
| 5 Admission (K5) | 3 | 13 | Attack 06 blocked, Kyverno tests green | Opus 5.5, high; Sonnet 5.5 medium for session 3 |
| 6 Runner and report | 2 | 15 | `make report` works | Sonnet 5.5, high then medium |
| 7 CI | 1 | 16 | CI green | Sonnet 5.5, medium |
| 8 Docs and publish | 1 | 17 | v1.0.0 tagged | Sonnet 5.5, low to medium |

That is 17 sessions, about 9 weeks at 2 sessions a week. It is more than the 2 to 3 extra sessions suggested in conversation, because the foundation, report, CI and documentation phases add 5 sessions on top of the 12 for K1 to K5.

**If time runs out.** After Phase 4 you already have a credible repo. Jump to Phases 6 and 8 and publish it as `v0.9`, with attack 06 and the Kyverno work listed as in progress. Then add Phases 5 and 7 as `v1.0`. Update `tests/expected.json` to match whatever is shipped.

**Extensions (each is a separate follow-up, not part of v1.0)**

- **E1, runtime detection (project D3):** install Falco and add attack 09, a shell opened inside a running pod, so the project covers detection as well as prevention.
- **E2, image signing (project C4):** add a Kyverno `verifyImages` policy so the cluster admits only images signed by your pipeline.
- **E3, Secrets encryption at rest:** enable an encryption provider in the kind config and add an attack that reads a Secret directly from etcd, ALLOWED before and BLOCKED after.
- **E4, port to EKS:** run the `hardening/` folder on a managed cluster as part of the Secure AWS Landing Zone project, and document what changes (IAM mapping, managed control plane, node security, the cloud metadata service). This turns KubeShield into the Kubernetes layer of that larger project.
