ANTLR4_VERSION := 4.13.2

.PHONY: sync generate setup lint format typecheck test check sample sample-sarif sample-markdown clean

sync:
	uv sync

generate:
	ANTLR4_TOOLS_ANTLR_VERSION=$(ANTLR4_VERSION) uv run antlr4 \
		-Dlanguage=Python3 -no-visitor -o src/cbom_hlasm/generated grammar/HLASMCrypto.g4
	mv src/cbom_hlasm/generated/grammar/* src/cbom_hlasm/generated/
	rmdir src/cbom_hlasm/generated/grammar

setup: sync generate

lint:
	uv run ruff check src tests
	uv run ruff format --check src tests

format:
	uv run ruff check --fix src tests
	uv run ruff format src tests

typecheck:
	uv run mypy src tests

test:
	uv run pytest -v --cov

check: lint typecheck test

sample:
	uv run cbom-hlasm samples/paycrypt.hlasm -I samples/maclib \
		--config samples/cbom-hlasm.toml --csect-hierarchy \
		--app-name PAYROLL-CRYPTO --app-version 2.4.0 --validate \
		-o samples/paycrypt.cbom.json

sample-sarif:
	uv run cbom-hlasm samples/paycrypt.hlasm -I samples/maclib \
		--config samples/cbom-hlasm.toml --output-format sarif \
		-o samples/paycrypt.sarif.json

sample-markdown:
	uv run cbom-hlasm samples/paycrypt.hlasm -I samples/maclib \
		--config samples/cbom-hlasm.toml --app-name PAYROLL-CRYPTO \
		--output-format markdown \
		-o samples/paycrypt.md

clean:
	rm -rf build dist *.egg-info .pytest_cache .mypy_cache .ruff_cache .coverage htmlcov coverage.xml
	find . -type d -name __pycache__ -exec rm -rf {} +

