# 010: Shape of the CI fast job

## Context
The static checks must run on every push and pull request, give the same answer as on the developer's machine,
and not quietly check nothing.

## Options
1. Install the tools with third-party setup actions, one per tool.
2. Use whatever versions the GitHub runner already has.
3. Download pinned releases in our own script and verify their SHA-256 (chosen).

## Choice
- `scripts/install-ci-tools.sh` installs the versions of `versions.env`. The only action used is
  `actions/checkout`, pinned to a commit.
- The workflow runs the same `make` targets and scripts as a developer, so the commands exist in one place.
- kubeconform skips custom resources, so the skipped list must equal `tests/kubeconform-skipped.txt`.

## Consequence
- Upgrading a tool means changing its version and checksum together.
- A new custom resource fails the job until it is added to the skip list on purpose.
- The job proves nothing about a running cluster. It also does not notice a Kyverno policy switched from `Deny`
  to `Audit` (tried: it passed). `tests/admission-check.sh` checks that, and needs the cluster.
