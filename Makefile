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
# Podman is preferred; fall back to Docker when Podman is not installed.
CONTAINER_ENGINE ?= $(if $(shell command -v podman 2>/dev/null),podman,docker)
CONTAINER_IMAGE ?= cbom-zos:local

.PHONY: help sync generate setup lint format typecheck test test-fast cov-html check audit sample ci build container docker clean clean-generated

help: ## Show available make targets
	@awk 'BEGIN {FS = ":.*## "; printf "Usage: make <target>\n\nTargets:\n"} \
		/^[a-zA-Z0-9_-]+:.*## / {printf "  %-18s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

sync: ## Install all workspace packages and dev dependencies via uv
	uv sync --all-packages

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

lint: ## Run ruff linter and format check
	uv run ruff check src packages
	uv run ruff format --check src packages

format: ## Auto-format and auto-fix lint issues with ruff
	uv run ruff format src packages
	uv run ruff check --fix src packages
	uv run ruff format src packages

typecheck: ## Run strict mypy type-checking across all packages
	uv run mypy src packages

test: ## Run full pytest suite with coverage gate (override with PYTEST_ARGS="...")
	uv run pytest -v --cov $(PYTEST_ARGS)

test-fast: ## Run pytest without coverage for fast local iteration
	uv run pytest -q --no-cov $(PYTEST_ARGS)

cov-html: ## Generate HTML coverage report in htmlcov/
	uv run pytest --cov --cov-report=html $(PYTEST_ARGS)

check: lint typecheck test ## Run lint, typecheck, tests, coverage gate and README examples
	uv run python -m doctest README.md

audit: ## Audit locked third-party dependencies for known vulnerabilities (pip-audit)
	uv export --frozen --all-packages --no-emit-workspace --no-hashes -q -o "$${TMPDIR:-/tmp}/cbom-zos-requirements.txt"
	uvx pip-audit -r "$${TMPDIR:-/tmp}/cbom-zos-requirements.txt" --no-deps --disable-pip

sample: ## Run the PAYROLL-ZOS showcase and emit validated outputs to samples/outputs/
	uv run cbom-zos samples/payroll-zos \
		--config samples/payroll-zos/cbom-zos.toml \
		--fail-on none \
		--app-name PAYROLL-ZOS \
		--app-version 2.4.0 \
		--unit-hierarchy \
		--deterministic \
		--validate \
		--output-dir samples/outputs \
		--emit cyclonedx,sarif,markdown,junit

ci: check sample ## Run the full CI verification pipeline locally (check + sample)

build: generate ## Generate the parser and build all workspace sdists and wheels
	uv build --all-packages

container: ## Build the multi-stage runtime image (Podman preferred; override CONTAINER_ENGINE)
	$(CONTAINER_ENGINE) build -t "$(CONTAINER_IMAGE)" .

docker: container ## Alias for "make container"

clean: ## Remove build, test, lint, and cache artifacts across root and packages
	rm -rf build dist *.egg-info .pytest_cache .mypy_cache .ruff_cache .coverage htmlcov coverage.xml
	rm -rf packages/*/build packages/*/dist packages/*/*.egg-info packages/*/.pytest_cache packages/*/.mypy_cache packages/*/.ruff_cache
	find . -type d -name __pycache__ -exec rm -rf {} +

clean-generated: ## Remove generated ANTLR4 HLASM parser files (preserving __init__.py)
	rm -f "$(HLASM_GEN_DIR)"/HLASMCrypto*
