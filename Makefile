SHELL := /usr/bin/env bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

# Keep aligned with Dockerfile and packages/cbom-hlasm/pyproject.toml
ANTLR4_VERSION := 4.13.2
HLASM_GRAMMAR := packages/cbom-hlasm/grammar/HLASMCrypto.g4
HLASM_GEN_DIR := packages/cbom-hlasm/src/cbom_hlasm/generated
ANTLR_JAR ?= $(or $(XDG_CACHE_HOME),$(HOME)/.cache)/cbom-zos/antlr4-$(ANTLR4_VERSION)-complete.jar
ANTLR_PATH := org/antlr/antlr4/$(ANTLR4_VERSION)/antlr4-$(ANTLR4_VERSION)-complete.jar
ANTLR_URLS := https://repo1.maven.org/maven2/$(ANTLR_PATH) https://maven-central.storage-download.googleapis.com/maven2/$(ANTLR_PATH)
PYTEST_ARGS ?=
UV ?= uv
RUN := $(UV) run
APP ?=
OUT ?= cbom-out
SCAN_ARGS ?=
CONTAINER_OUT := .cbom-container-out
# Podman is preferred; fall back to Docker when Podman is not installed.
CONTAINER_ENGINE ?= $(if $(shell command -v podman 2>/dev/null),podman,docker)
CONTAINER_IMAGE ?= cbom-zos:local
# Rootless Podman needs keep-id for the non-root image user to write bind mounts.
CONTAINER_USERNS := $(if $(filter podman,$(CONTAINER_ENGINE)),--userns=keep-id)

.PHONY: help sync generate setup scanners hooks pre-commit lint format typecheck test test-fast cov-html doctest check lock-check upgrade audit scan sample smoke ci build container container-sample docker clean clean-generated

help: ## Show available make targets
	@awk 'BEGIN {FS = ":.*## "; printf "Usage: make <target>\n\nTargets:\n"} \
		/^[a-zA-Z0-9_-]+:.*## / {printf "  %-18s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

sync: ## Install all workspace packages and dev dependencies via uv
	$(UV) sync --all-packages

$(ANTLR_JAR):
	mkdir -p "$(dir $@)"
	for url in $(ANTLR_URLS); do \
		curl -fsSL --retry 5 --retry-all-errors -o "$@.tmp" "$$url" && break; \
	done
	mv "$@.tmp" "$@"

generate: $(ANTLR_JAR) ## Compile the ANTLR4 HLASM grammar (requires Java 17+)
	@test -f "$(HLASM_GRAMMAR)" || { echo "Error: grammar not found at $(HLASM_GRAMMAR)" >&2; exit 1; }
	java -jar "$(ANTLR_JAR)" \
		-Dlanguage=Python3 -no-visitor \
		-o "$(HLASM_GEN_DIR)" \
		"$(HLASM_GRAMMAR)"
	mv "$(HLASM_GEN_DIR)/packages/cbom-hlasm/grammar/"* "$(HLASM_GEN_DIR)/"
	rm -rf "$(HLASM_GEN_DIR)/packages"

setup: sync generate ## Sync workspace and generate the ANTLR4 HLASM parser

scanners: ## List the auto-discovered scanner plugins
	$(RUN) cbom-zos --list-scanners

hooks: ## Install the pre-commit git hooks
	$(UV)x pre-commit install

pre-commit: ## Run every pre-commit hook against all files
	$(UV)x pre-commit run --all-files

lint: ## Run ruff linter and format check
	$(RUN) ruff check src packages
	$(RUN) ruff format --check src packages

format: ## Auto-format and auto-fix lint issues with ruff
	$(RUN) ruff format src packages
	$(RUN) ruff check --fix src packages
	$(RUN) ruff format src packages

typecheck: ## Run strict mypy type-checking across all packages
	$(RUN) mypy src packages

test: ## Run full pytest suite with coverage gate (override with PYTEST_ARGS="...")
	$(RUN) pytest -v --cov $(PYTEST_ARGS)

test-fast: ## Run pytest without coverage for fast local iteration
	$(RUN) pytest -q --no-cov $(PYTEST_ARGS)

cov-html: ## Generate HTML coverage report in htmlcov/
	$(RUN) pytest --cov --cov-report=html $(PYTEST_ARGS)

doctest: ## Execute the README examples
	$(RUN) python -m doctest README.md

check: lint typecheck test doctest ## Run lint, typecheck, tests, coverage gate and README examples

lock-check: ## Verify uv.lock is up to date with the pyproject files
	$(UV) lock --check

upgrade: ## Upgrade locked dependencies (review the uv.lock diff, then run make check)
	$(UV) lock --upgrade

audit: ## Audit locked third-party dependencies for known vulnerabilities (pip-audit)
	$(UV) export --frozen --all-packages --no-emit-workspace --no-hashes -q -o "$${TMPDIR:-/tmp}/cbom-zos-requirements.txt"
	$(UV)x pip-audit -r "$${TMPDIR:-/tmp}/cbom-zos-requirements.txt" --no-deps --disable-pip

scan: ## Scan an application: make scan APP=path/to/app [OUT=cbom-out] [SCAN_ARGS="--fail-on high"]
	@test -n "$(APP)" || { echo "Usage: make scan APP=path/to/app [OUT=cbom-out] [SCAN_ARGS=...]" >&2; exit 2; }
	$(RUN) cbom-zos "$(APP)" --unit-hierarchy --deterministic --validate \
		--output-dir "$(OUT)" --emit cyclonedx,sarif,markdown,junit $(SCAN_ARGS)

sample: ## Run the PAYROLL-ZOS showcase and emit validated outputs to samples/outputs/
	$(RUN) cbom-zos samples/payroll-zos \
		--config samples/payroll-zos/cbom-zos.toml \
		--fail-on none \
		--app-name PAYROLL-ZOS \
		--app-version 2.4.0 \
		--unit-hierarchy \
		--deterministic \
		--validate \
		--output-dir samples/outputs \
		--emit cyclonedx,sarif,markdown,junit

smoke: build ## Install the built wheels in a fresh virtualenv and scan the sample
	scripts/smoke-wheels.sh

ci: check lock-check sample ## Run the CI verification pipeline locally (check, lock check, sample)

build: generate ## Generate the parser and build all workspace sdists and wheels
	$(UV) build --all-packages

container: ## Build the multi-stage runtime image (Podman preferred; override CONTAINER_ENGINE)
	$(CONTAINER_ENGINE) build -t "$(CONTAINER_IMAGE)" .

container-sample: container ## Scan the sample inside the image as a non-root user
	test "$$($(CONTAINER_ENGINE) run --rm --entrypoint id "$(CONTAINER_IMAGE)" -u)" = 10001
	rm -rf "$(CONTAINER_OUT)" && mkdir -p "$(CONTAINER_OUT)"
	$(CONTAINER_ENGINE) run --rm $(CONTAINER_USERNS) --user "$$(id -u):$$(id -g)" \
		-v "$(CURDIR)/samples/payroll-zos:/work:ro" -v "$(CURDIR)/$(CONTAINER_OUT):/out" \
		"$(CONTAINER_IMAGE)" /work --config /work/cbom-zos.toml --validate \
		--fail-on none --deterministic --output-dir /out
	test -s "$(CONTAINER_OUT)/cbom.json"

docker: container ## Alias for "make container"

clean: ## Remove build, test, lint, and cache artifacts across root and packages
	rm -rf build dist .cbom-container-out *.egg-info .pytest_cache .mypy_cache .ruff_cache .coverage htmlcov coverage.xml
	rm -rf packages/*/build packages/*/dist packages/*/*.egg-info packages/*/.pytest_cache packages/*/.mypy_cache packages/*/.ruff_cache
	find . -type d -name __pycache__ -exec rm -rf {} +

clean-generated: ## Remove generated ANTLR4 HLASM parser files (preserving __init__.py)
	rm -f "$(HLASM_GEN_DIR)"/HLASMCrypto*
