SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

.PHONY: help up down baseline harden rbac-audit scan drops drift admission-audit attack report test lint shellcheck yamllint kubeconform

help: ## List targets
	@grep -E '^[a-z]+:.*##' $(MAKEFILE_LIST) | sed 's/:.*##/ -/'

up: ## Create the kind cluster and install Cilium
	@bash scripts/up.sh

down: ## Delete the kind cluster
	@bash scripts/down.sh

baseline: ## Remove hardening and apply the insecure state
	@bash scripts/baseline.sh

harden: ## Remove the insecure RBAC and apply the hardening layers
	@bash scripts/harden.sh

rbac-audit: ## Who can read Secrets, exec into pods or create bindings (state-independent)
	@bash scripts/rbac-audit.sh

scan: ## Score the shop namespace with kubescape for the current state (baseline or hardened)
	@bash scripts/scan.sh

drops: ## Save the flows Hubble saw dropped by policy in shop (docs/network/hubble-drops-<state>.txt)
	@bash scripts/hubble-drops.sh

drift: ## (hardened) Remove each network policy in turn; the reachability test must fail, then pass again
	@bash tests/network-drift.sh

admission-audit: ## (baseline) Run the Kyverno policies report-only; save what they would reject (docs/admission/)
	@bash scripts/admission-audit.sh

attack: ## Run the 8 attacks against the current state; writes results/<state>.json
	@bash attacks/run-all.sh

report: ## Full cycle (baseline, attack, scan, harden, attack, scan) and docs/report.md
	@bash scripts/report-cycle.sh

lint: shellcheck yamllint kubeconform ## All static checks (CI runs the same three targets)

shellcheck: ## shellcheck on every script
	shellcheck -x -P SCRIPTDIR scripts/*.sh tests/*.sh attacks/*.sh

yamllint: ## yamllint on every YAML file of the repo, including .github
	yamllint .

kubeconform: ## Validate the rendered manifests against the Kubernetes schemas; the skip list must match
	@bash tests/kubeconform-check.sh

test: lint ## Lint, offline logic tests, then the live checks of the current state, ending with the attack contract
	@bash tests/lib-test.sh
	@python3 -I tests/report-test.py
	@bash tests/kyverno-check.sh
	@bash tests/audit-check.sh
	@bash tests/rbac-check.sh
	@bash tests/reachability.sh
	@bash tests/admission-check.sh
	@bash tests/expected-check.sh
