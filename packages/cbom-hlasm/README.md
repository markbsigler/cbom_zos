# `cbom_hlasm`

ANTLR4-based static analysis tool for generating schema-validated **CycloneDX 1.6 Cryptography Bills of Materials (CBOM)**, **SARIF 2.1.0** security alerts, and **post-quantum readiness reports** from IBM z/OS **HLASM** source code.

## Features

- **Mainframe HLASM Normalizer (`normalizer.py`):** Supports `auto`, `fixed` (80-column card images with columns 73–80 sequence numbers and column-72 continuations including quoted strings), `free`, and IBM `ASMA90` `SYSPRINT` assembler **`listing`** (`.lst`) layouts while preserving exact original line mappings and EBCDIC (`cp037`, `cp500`, `cp1140`) encodings.
- **Tolerant ANTLR4 Grammar (`grammar/HLASMCrypto.g4`):** Parses labels, mnemonics, parenthesized/bitwise expressions, address literals (`=V(...)`, `=A(...)`), attribute references (`L'SYM`, `T'SYM`), EBCDIC `C'...'` self-defining terms, parenthesized DC duplication/length modifiers, `&VAR` macro operands, keyword macro operands (`EP=...`, `MF=(E,...)`), and inline remarks.
- **Deep Two-Pass & CFG HLASM Static Analysis (`listener.py`, `_cfg.py`, `_expr.py`):**
  - Intra-CSECT basic-block CFG fixed-point dataflow for registers and reentrant parameter lists (`LA`/`ST` into `MF=(E,PLIST)`, `MF=(E,(1))`, `MF=L`, `DC A(...)`, `CALL (15)`), supporting extended z/Arch operations (`LLILF`, `LLILL`, `NILL`/`NILH`/`NILF`/`NIHF`, `OIHF`/`OILF`/`OILH`/`OILL`, `AHI`/`AGHI`/`AFI`, `SLR`/`SGR`/`XGR`, `LARL`).
  - Resolves forward-referenced and arithmetic `EQU` expressions, `CSECT`/`RSECT`/`START` ownership, cached `COPY` member includes (`-I`), and `V-con`/`LOAD EP=`/`LINK EP=`/`BASR`/`BALR`/`BASSM` call targets.
  - Traces ICSF `RULEARY` `DC` definitions to resolve exact algorithms, modes, padding schemes, ECC curves, CKDS/PKDS key labels, and NIST post-quantum algorithms (`ML-DSA`, `ML-DSA-44/65/87`, `ML-KEM`, `ML-KEM-512/768/1024`).
  - Extracts hardcoded key/IV/salt `DC` material with exact bit-length computation and low false-positive heuristics.
- **Complete IBM z/OS Cryptographic Catalog (`knowledge_base.py`):**
  - All 13 CPACF hardware instructions (`KM`, `KMC`, `KMCTR`, `KMF`, `KMO`, `KMA`, `KIMD`, `KLMD`, `KMAC`, `PRNO`, `KDSA`, `PCC`, `PCKMO`) including `R0` encrypt/decrypt modifier bit `0x80`, protected-key variants, SHA-3/SHAKE, HMAC, ECDSA/EdDSA, and ECDH/X25519/X448.
  - 31-bit & 64-bit ICSF CCA (`CSNB*`/`CSNE*`, `CSND*`/`CSNF*`) and PKCS#11 (`CSFP*`/`CSFP*6`) services, RACF (`IRRSDL*`, `IRRSEQ00`, `IRRSPX*`, `IRRSGS*`), AT-TLS (`SIOCGPARTNERINFO`, `SIOCTTLSCTL`), and System SSL (`GSK*`) with TLS version and 2-/4-char cipher-suite (`GSK_V3_CIPHER_SPECS*`) decoding.
  - Populated OIDs, curves, padding, `parameterSetIdentifier`, `executionEnvironment`, classical security levels, and NIST quantum security levels.
- **CycloneDX 1.6 Schema Compliance (`cbom_builder.py`, `validation.py`):** Offline validation against the bundled official CycloneDX 1.6 JSON Schema (`--validate`), optional `--csect-hierarchy` (`application -> library CSECT -> cryptographic-asset` dependency graph), and scan completeness telemetry in `metadata.properties`.
- **Enterprise Policy, Config, Diff & Scale (`config.py`, `policy.py`, `reporters.py`, `scanner.py`):**
  - TOML policy configuration (`--config cbom-hlasm.toml`) supporting custom site crypto macros (`[[custom_macros]]`), rule severity overrides (`[policy.overrides]`), and audited time-bounded suppressions (`[[suppressions]]`).
  - Risk & PQC readiness policy engine with CI exit gating (`--fail-on {critical,high,medium}`) and baseline CBOM drift detection (`--diff baseline.cbom.json`).
  - Output formats: CycloneDX 1.6 JSON (`cyclonedx`), GitHub Code Scanning SARIF 2.1.0 (`sarif` with suppressions and parse-diagnostic notifications), and executive audit `markdown`.
  - Parallel multi-file scanning (`-j/--jobs`), extensionless PDS member scanning (`--include-extensionless`), and multi-CBOM portfolio merging (`--merge`).

## Quickstart

Requires Python 3.11+, [`uv`](https://docs.astral.sh/uv/), and Java 21 (for ANTLR4 parser generation).

```bash
# Install dependencies and generate the ANTLR4 parser (runs make sync + make generate)
make setup

# Scan the sample HLASM program and validate against the CycloneDX 1.6 schema
make sample

# Emit SARIF 2.1.0 or Markdown PQC readiness reports for the sample program
make sample-sarif
make sample-markdown

# Run lint, format check, strict type check, and tests with coverage
make check
```

## CLI Usage Examples

```bash
# Scan a z/OS PDS directory with COPY libraries in parallel, custom policy config, and CI gating
uv run cbom-hlasm ./pds_src -I ./maclib --include-extensionless -j 4 \
  --config cbom-hlasm.toml --output-format sarif --fail-on critical -o cbom.sarif.json

# Scan an IBM ASMA90 SYSPRINT listing with CSECT dependency hierarchy
uv run cbom-hlasm ./build/PAYCRYPT.lst --format listing --csect-hierarchy --validate -o paycrypt.cbom.json

# Diff a current scan against a baseline CycloneDX 1.6 CBOM for CI drift tracking
uv run cbom-hlasm ./pds_src --diff baseline.cbom.json --output-format markdown -o cbom-diff.md

# Merge multiple subsystem CBOMs into an enterprise CycloneDX 1.6 CBOM
uv run cbom-hlasm --merge --validate --app-name ENTERPRISE-ZOS \
  app1.cbom.json app2.cbom.json -o enterprise.cbom.json
```

### Example `cbom-hlasm.toml`

```toml
[policy.overrides]
"HLASM-CRYPTO-006" = "low"

[[custom_macros]]
opcode = "CORPENCR"
name = "AES-256-GCM"
primitive = "ae"
mode = "gcm"
parameter_set_id = "256"
oid = "2.16.840.1.101.3.4.1.46"
classical_security_level = 256
nist_quantum_security_level = 1
crypto_functions = ["encrypt", "decrypt"]

[[suppressions]]
reason = "Legacy payroll batch scheduled for AES-256 migration (CHG-4021)"
asset = "TDEA-*"
csect = "LEGACY1"
rule_id = "HLASM-CRYPTO-001"
expires = "2027-06-30"
```

## Make Targets

- `make setup` — Install dependencies (`make sync`) and generate the ANTLR4 parser (`make generate`)
- `make sync` — Sync dependencies from `uv.lock`
- `make generate` — Regenerate the ANTLR4 lexer/parser (`4.13.2`) into `src/cbom_hlasm/generated/`
- `make sample` — Scan `samples/paycrypt.hlasm` (with `samples/maclib`, `samples/cbom-hlasm.toml`, and `--csect-hierarchy`), validate the CycloneDX 1.6 CBOM, and write `samples/paycrypt.cbom.json`
- `make sample-sarif` — Emit a SARIF 2.1.0 report for the sample showcase (including policy overrides and audited suppressions) to `samples/paycrypt.sarif.json`
- `make sample-markdown` — Emit a Markdown PQC readiness report for the sample showcase to `samples/paycrypt.md`
- `make format` — Auto-fix lint issues and format with Ruff
- `make lint` — Run `ruff check` and `ruff format --check`
- `make typecheck` — Run `mypy` in strict mode
- `make test` — Run `pytest` with coverage
- `make check` — Run `lint`, `typecheck`, and `test`
- `make clean` — Remove build, cache, and coverage artifacts

## Author

Created by [Mark B. Sigler](https://www.linkedin.com/in/markbsigler/).

## License

Licensed under the [MIT License](LICENSE).

