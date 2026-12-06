SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

.PHONY: help up down baseline harden rbac-audit scan drops drift admission-audit attack report test lint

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

attack: ## (Phase 2+) Run the attack suite for the current state
	@echo "Not implemented yet: Phase 2"; exit 1

report: ## (Phase 6) Full cycle and report
	@echo "Not implemented yet: Phase 6"; exit 1

lint: ## shellcheck on scripts, yamllint on YAML (needs both installed)
	shellcheck -x -P SCRIPTDIR scripts/*.sh tests/*.sh attacks/*.sh
	yamllint cluster app hardening tests

test: lint ## Lint, verdict logic, kyverno test, audit log, RBAC, reachability, admission. Grows with each phase.
	@bash tests/lib-test.sh
	@bash tests/kyverno-check.sh
	@bash tests/audit-check.sh
	@bash tests/rbac-check.sh
	@bash tests/reachability.sh
	@bash tests/admission-check.sh
