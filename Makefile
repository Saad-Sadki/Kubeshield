SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

.PHONY: help up down baseline harden attack report test lint

help: ## List targets
	@grep -E '^[a-z]+:.*##' $(MAKEFILE_LIST) | sed 's/:.*##/ -/'

up: ## Create the kind cluster and install Cilium
	@bash scripts/up.sh

down: ## Delete the kind cluster
	@bash scripts/down.sh

baseline: ## Remove hardening and apply the insecure state
	@bash scripts/baseline.sh

harden: ## (Phase 2+) Apply the hardening layers
	@echo "Not implemented yet: Phase 2"; exit 1

attack: ## (Phase 2+) Run the attack suite for the current state
	@echo "Not implemented yet: Phase 2"; exit 1

report: ## (Phase 6) Full cycle and report
	@echo "Not implemented yet: Phase 6"; exit 1

lint: ## shellcheck on scripts, yamllint on YAML (needs both installed)
	shellcheck -x -P SCRIPTDIR scripts/*.sh tests/*.sh attacks/*.sh
	yamllint cluster app

test: lint ## Lint, verdict-logic self-test, then check the audit log. Grows with each phase.
	@bash tests/lib-test.sh
	@bash tests/audit-check.sh
