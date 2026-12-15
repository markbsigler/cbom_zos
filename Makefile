ANTLR4_VERSION := 4.13.2

.PHONY: sync generate setup lint format typecheck test check sample clean

sync:
	uv sync --all-packages

generate:
	@if [ -f packages/cbom-hlasm/grammar/HLASMCrypto.g4 ]; then \
		ANTLR4_TOOLS_ANTLR_VERSION=$(ANTLR4_VERSION) uv run antlr4 \
			-Dlanguage=Python3 -no-visitor \
			-o packages/cbom-hlasm/src/cbom_hlasm/generated \
			packages/cbom-hlasm/grammar/HLASMCrypto.g4; \
		mv packages/cbom-hlasm/src/cbom_hlasm/generated/packages/cbom-hlasm/grammar/* \
			packages/cbom-hlasm/src/cbom_hlasm/generated/; \
		rm -rf packages/cbom-hlasm/src/cbom_hlasm/generated/packages; \
	fi

setup: sync generate

lint:
	uv run ruff check src packages
	uv run ruff format --check src packages

format:
	uv run ruff format src packages
	uv run ruff check --fix src packages
	uv run ruff format src packages

typecheck:
	uv run mypy src packages

test:
	uv run pytest -v --cov

check: lint typecheck test

sample:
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

clean:
	rm -rf build dist *.egg-info .pytest_cache .mypy_cache .ruff_cache .coverage htmlcov coverage.xml
	find . -type d -name __pycache__ -exec rm -rf {} +
