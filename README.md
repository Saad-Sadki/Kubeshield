# KubeShield

[![ci](https://github.com/Saad-Sadki/Kubeshield/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Saad-Sadki/Kubeshield/actions/workflows/ci.yml?query=branch%3Amain)

**Eight Kubernetes attacks succeed against a deliberately misconfigured cluster. The same eight are refused after
hardening, and the repository proves which control refused each one.**

The same three-tier app runs in two states on one local cluster. `make report` attacks the insecure state, hardens
it (RBAC, Pod Security, default-deny networking, Kyverno admission policies), attacks it again and writes a
[before and after report](docs/report.md) with the denial message and the API audit log entry for every attempt.
A timeout or a typo never counts as a block.

> **Warning:** the baseline manifests are insecure on purpose. Run them only on the local kind cluster.

## Architecture

```mermaid
flowchart LR
    make["make baseline<br/>make harden"] --> cluster
    attacks["8 attack scripts"] --> cluster
    subgraph cluster["kind cluster: 1 control plane, 2 workers, Cilium, Kyverno"]
        api["API server<br/>authentication, RBAC, admission"]
        subgraph shop["namespace shop"]
            fe["frontend"] --> be["backend"] --> db[("database")]
        end
    end
    cluster --> results["results: verdict, evidence,<br/>audit log entry"]
    results --> report["docs/report.md"]
```

How the pieces fit and where each control sits: [docs/architecture.md](docs/architecture.md).

## Quick start

You need Linux or WSL2 on x86-64 with Docker running, about 6 GB of free memory, internet access, and
`git`, `make`, `curl`, `xz`, `python3` and `python3-venv`.

```bash
git clone https://github.com/Saad-Sadki/Kubeshield.git && cd Kubeshield
bash scripts/install-ci-tools.sh "$HOME/.cache/kubeshield/bin" cluster
export PATH="$HOME/.cache/kubeshield/bin:$PATH"
make up        # create the cluster, install Cilium and Kyverno
make report    # attack, harden, attack again, write docs/report.md
```

In a test run on a 16 GB WSL2 machine this took about 6 minutes. Expect longer the first time Docker has to
download the node image.

- The second command downloads the pinned versions of kind, kubectl, helm, kubescape and the check tools into one
  folder and verifies their checksums (the yamllint Python packages are pinned by version only). It installs nothing
  system-wide.
- `make up` switches your kubectl context to `kind-kubeshield`. Scripts that talk to the cluster check the context
  first and stop if it is anything else.
- `make report` rewrites the committed report and result files with your own run.
- `make down` deletes the cluster and the outside listener container.

To look at one state at a time: `make baseline` or `make harden`, then `make attack`. `make test` runs every check
against the current state.

If the cluster stops answering after Docker restarts, run `docker start kubeshield-control-plane`, then wait until
all pods are Ready.

## Results

| ID | Attack | Baseline | Hardened | Stopped by | MITRE ATT&CK |
| --- | --- | --- | --- | --- | --- |
| 01 | Read a Secret with the pod's ServiceAccount token | ALLOWED | BLOCKED | RBAC | T1552.007 |
| 02 | Privileged pod that mounts the node filesystem | ALLOWED | BLOCKED | Pod Security (Kyverno as second line) | T1610, T1611 |
| 03 | Low-privilege account binds itself to `cluster-admin` | ALLOWED | BLOCKED | RBAC | T1098.006 |
| 04 | Frontend connects straight to the database | ALLOWED | BLOCKED | NetworkPolicy (Cilium) | T1046 |
| 05 | Backend sends data to a server outside the cluster | ALLOWED | BLOCKED | NetworkPolicy (Cilium) | T1048 |
| 06 | Run a `latest` image from an unapproved registry | ALLOWED | BLOCKED | Kyverno | T1610 |
| 07 | Root container, writable filesystem, no limits | ALLOWED | BLOCKED | Pod Security (Kyverno as second line) | T1496 |
| 08 | Low-privilege account opens a shell in another pod | ALLOWED | BLOCKED | RBAC | T1609 |

As a second opinion that uses none of this repository's scripts, the kubescape NSA score of the app's namespace
goes from **46.6%** to **79.4%**. Evidence per attack, the network reachability matrix and the remaining failed
controls are in [docs/report.md](docs/report.md).

## Threat model in short

| Attacker position | What they try | Attacks |
| --- | --- | --- |
| Code execution in a pod | steal a credential, move to the database, send data out | 01, 04, 05 |
| A low-privilege account | become cluster admin, get a shell in another pod | 03, 08 |
| Someone who can submit a manifest | take over a node, run an untrusted or unconstrained container | 02, 06, 07 |

Assets, assumptions and what is **not** covered: [docs/threat-model.md](docs/threat-model.md).

## Limits

- This is a lab on kind, not a managed cloud cluster: no cloud IAM and no metadata service.
- The baseline is misconfigured on purpose. It is not what a default Kubernetes install looks like.
- BLOCKED means these eight paths were refused. It does not mean the cluster is secure.
- Some gaps remain open on purpose or by scope: Secrets are not encrypted in etcd, DNS could still carry data out,
  there is no runtime detection and no image signing.
- The attacks are scripted simulations. Where an attacker's foothold in a pod is needed, `kubectl exec` as admin
  stands in for it.
- The audit log is on in both states. It records attempts; it blocks nothing.
- The quick start needs internet access (image pulls and the kubescape framework, which is not version-pinned).

## Repository map

| Path | Content |
| --- | --- |
| `cluster/` | kind, Cilium and audit log configuration |
| `app/` | the three-tier app: `base`, plus the `insecure` and `hardened` overlays |
| `hardening/` | the control layers: RBAC, Pod Security, network, admission |
| `attacks/` | one script per attack, and the verdict logic in `lib.sh` |
| `tests/` | the contract (`expected.json`), reachability matrix, policy and logic tests |
| `scripts/` | cluster lifecycle, state switching, scanning and the report builder |
| `docs/` | report, architecture, threat model, [decision records](docs/decisions/) |

[PROJECT.md](PROJECT.md) is the original specification. Built with Claude Code. Licensed under [LICENSE](LICENSE).
