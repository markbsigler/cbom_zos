# cbom-zos — IBM z/OS Multi-Language CycloneDX 1.6 CBOM Generator

[![CI](https://github.com/markbsigler/cbom_zos/actions/workflows/ci.yml/badge.svg)](https://github.com/markbsigler/cbom_zos/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![CycloneDX 1.6](https://img.shields.io/badge/CycloneDX-1.6%20CBOM-0f62fe.svg)](https://cyclonedx.org/capabilities/cbom/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](./LICENSE)

An extensible, polyglot **Cryptographic Bill of Materials (CBOM)** scanner and CI/CD policy-gate engine for **IBM z/OS** mainframe applications.

`cbom-zos` scans mixed z/OS application estates — **HLASM, COBOL, PL/I, REXX, RACF/RACDCERT, JCL, AT-TLS/PAGENT, Db2, CICS, and IMS** — and emits schema-validated **CycloneDX 1.6 CBOM JSON**, **SARIF 2.1.0**, **Markdown Executive Reports**, and **JUnit XML** for pipeline and test-automation gates.

The [EU Cyber Resilience Act (CRA) documentation roadmap](./roadmap.md) explains what these reports can demonstrate, where a product SBOM is needed, and how to link findings to release evidence.

---

## Architecture

`cbom-zos` is organized as a [`uv`](https://docs.astral.sh/uv/) Python workspace monorepo with a shared core engine and independently discoverable scanner plugins registered via standard `importlib.metadata` entry points (`cbom_zos.scanners` and `cbom_zos.embedded_scanners`).

```text
cbom-zos/
├── pyproject.toml                   # uv workspace root + unified cbom-zos CLI
├── Makefile                         # Developer & CI targets (run `make help` to list)
├── Dockerfile                       # Multi-stage build (zero-Java runtime)
├── LICENSE                          # MIT License
├── ci/                              # Reusable GitHub Actions, Jenkins, GitLab, Zowe/USS templates
├── src/cbom_zos/                    # Workspace root meta-package
├── samples/
│   ├── payroll-zos/                 # Polyglot PAYROLL-ZOS showcase covering all 9 scanners
│   └── outputs/                     # Retained validated CBOM, SARIF, Markdown, and JUnit outputs
└── packages/
    ├── cbom-core/                   # Plugin SDK, CycloneDX 1.6 builder & validator, SARIF/MD/JUnit,
    │                                # Policy engine, baseline diff, suppressions, EBCDIC/PDS ingest
    │   └── THIRD-PARTY-LICENSES.md  # Bundled schema notices shipped with cbom-core and cbom-zos
    ├── cbom-hlasm/                  # ANTLR4 HLASM grammar: CPACF, ICSF, System SSL, RACF, PQC, secrets
    ├── cbom-cobol/                  # Enterprise COBOL: ICSF/GSK/IRRSDL00 CALLs, FUNCTION RANDOM,
    │                                # embedded EXEC SQL / EXEC CICS / EXEC DLI delegation
    ├── cbom-pli/                    # Enterprise PL/I: ICSF/GSK/IRRSDL00, PLI HASH/RANDOM builtins,
    │                                # embedded EXEC SQL / EXEC CICS / EXEC DLI delegation
    ├── cbom-rexx/                   # z/OS REXX & TSO RACDCERT: ICSF/GSK, RSA/ECDSA/DSA certs & keyrings
    ├── cbom-jcl/                    # JCL (DSKEYLBL, CSFKGUP, IDCAMS, FTP, SYSTSIN RACDCERT) + AT-TLS
    ├── cbom-db2/                    # Db2 DDL/SQL & embedded EXEC SQL: ENCRYPT_*/DECRYPT_*, HASH, KEY LABEL
    ├── cbom-cics/                   # CICS CSD/SIT/ciphers.xml & embedded EXEC CICS WEB/VERIFY/EXTRACT
    └── cbom-ims/                    # IMS Connect HWSCFG (SSLPORT/GSK), DBDGEN exits/KEYLABEL, EXEC DLI
```

See [docs/parsing-strategy.md](docs/parsing-strategy.md) for where ANTLR4 is used and why most scanners stay in Python.

### Cross-Plugin Embedded Block Delegation

Mainframe source files frequently embed subsystem statements inside host languages. `cbom-zos` handles this cleanly with a two-tier plugin architecture:

- **Host-language plugins** (`cobol`, `pli`, `jcl`) extract embedded blocks (`exec-sql`, `exec-cics`, `exec-dli`, `tso-racdcert`, `sysin-attls`) with exact host file and line numbers.
- **Subsystem plugins** (`db2`, `cics`, `ims`, `rexx`, `attls`) implement `EmbeddedBlockScanner` and analyze those blocks once per block, attributing every finding to the host program unit (e.g., `PAYCOB01`, `PAYPLI01`, `PAYBATCH`).

---

## Supported Languages & Subsystems

Run `make scanners` to verify all auto-discovered plugins:

| Scanner | Extensions | Embedded Block Kinds | What It Detects |
| --- | --- | --- | --- |
| `hlasm` | `.asm`, `.hlasm`, `.s`, `.mac`, `.cpy`, `.lst`, `.sysprint` | — | CPACF instructions (`KM`/`KMC`/`KMCTR`/`KMA`/`KIMD`/`KLMD`/`KMAC`/`PCC`/`KDSA`/`PRNO`), ICSF `CSNB*`/`CSFP*`/`CSNE*` (including PQC ML-KEM/ML-DSA), System SSL `GSK*`, RACF `IRRSDL00`/`IRRSCH00`, hardcoded key literals |
| `cobol` | `.cbl`, `.cob`, `.cobol`, `.cpy` | delegates `exec-sql`, `exec-cics`, `exec-dli` | `CALL 'CSNB*'`/`'GSK*'`/`'IRRSDL00'`, CKDS/PKDS key labels in `WORKING-STORAGE`, weak `FUNCTION RANDOM`, embedded subsystem blocks |
| `pli` | `.pli`, `.pl1`, `.inc` | delegates `exec-sql`, `exec-cics`, `exec-dli` | `CALL CSNB*`/`GSK*`/`IRRSDL00`, PL/I cryptographic builtins (`SHA256DIGEST`, `MD5DIGEST`, `RANDOM`), CKDS/PKDS key labels, embedded blocks |
| `rexx` | `.rexx`, `.rex`, `.exec` | `tso-racdcert` | `ADDRESS LINKPGM`/`LINKMVS`/`ATTCHMVS` ICSF/GSK calls, TSO `RACDCERT GENCERT`/`REKEY`/`ADDRING`/`CONNECT` (RSA-1024/2048, ECDSA, DSA, keyrings) |
| `jcl` | `.jcl`, `.proc`, `.cntl` | delegates `tso-racdcert`, `sysin-attls` | Dataset pervasive encryption `DSKEYLBL=`/`KEYLABEL=`, `IDCAMS DEFINE CLUSTER`, `CSFKGUP` key generation (`DES`/`AES`), `GSKKYMAN`, plaintext `PGM=FTP`, inline `SYSTSIN RACDCERT` |
| `attls` | `.attls`, `.pagent` | `sysin-attls` | Policy Agent `TTLSEnvironmentAction` / `TTLSCipherParms`: TLSv1.0/1.1/1.2/1.3 toggles, weak/strong TLS cipher suites, `KeyRing` bindings |
| `db2` | `.sql`, `.ddl` | `exec-sql` | `ENCRYPT_TDES`, `ENCRYPT_AES`, `ENCRYPT_DATAKEY`, `DECRYPT_*`, `HASH(..., 0..3)`, `HASH_MD5`/`SHA256`, `KEY LABEL` on `STOGROUP`/`TABLE`, hardcoded `SET ENCRYPTION PASSWORD` |
| `cics` | `.csd`, `.sit`, `.xml` | `exec-cics` | `DEFINE TCPIPSERVICE`/`URIMAP`/`IPCONN` (`SSL(NO)` plaintext, `CIPHERS(...)`, `CERTIFICATE`), SIT `KEYRING`/`MINTLSLEVEL`/`MAXTLSLEVEL`/`ENCRYPTION=WEAK`, `ciphers.xml`, `EXEC CICS WEB OPEN`/`VERIFY`/`EXTRACT CERTIFICATE` |
| `ims` | `.ims`, `.dbd`, `.hwscfg` | `exec-dli` | IMS Connect `HWSCFG` (`SSLPORT`, plaintext `PORT`, `SSLENVAR`, `GSK_KEYRING_FILE`, `GSK_PROTOCOL_TLSV1`, `GSK_V3_CIPHER_SPECS`), `DBDGEN` segment crypto exits & `KEYLABEL=`, `EXEC DLI` sensitive segment access |

---

## Quick Start

### Prerequisites

- Python **3.11+**
- [`uv`](https://docs.astral.sh/uv/) (recommended workspace package manager)
- Java 17+ (only required once to compile the ANTLR4 HLASM grammar via `make generate`; **not** required at scan runtime or inside the runtime Docker image)
- Optional `validate` extra (`jsonschema>=4.23`) for `--validate` when installing without dev dependencies (`uv sync --all-packages --no-dev --extra validate`)

### Setup & Verification

```bash
git clone https://github.com/markbsigler/cbom_zos.git
cd cbom_zos

make setup        # install all workspace packages and generate the HLASM ANTLR4 parser
make help         # list every developer and CI target
make scanners     # list the auto-discovered language/subsystem plugins
make check        # Ruff, strict mypy, pytest (>=95% coverage) and the README examples
make audit        # audit locked dependencies for known vulnerabilities (pip-audit)
make sample       # run the polyglot PAYROLL-ZOS showcase into samples/outputs/
make ci           # check + lock check + sample: the same gates CI runs
make hooks        # optional: install the pre-commit hooks
```

Scan your own application with `make scan APP=/path/to/zos-app` (reports go to
`cbom-out/`; override with `OUT=...` and pass extra CLI options with
`SCAN_ARGS="--fail-on high --config cbom-zos.toml"`).

Use `make build` for releases. It generates the HLASM parser before building the
workspace wheels and source distributions. `make smoke` installs those wheels
into a fresh virtual environment and checks that all nine scanners process the
payroll sample; CI runs the same script. Other useful targets: `make format`,
`make test-fast`, `make cov-html`, `make lock-check`, `make upgrade`, and
`make clean`.

### Releasing

Bump `version` in the root and package `pyproject.toml` files, then push a
matching tag such as `v0.1.0`. [`release.yml`](./.github/workflows/release.yml)
verifies the tag, builds with `make build`, publishes to PyPI through trusted
publishing (configure a `pypi` environment and a trusted publisher for each
distribution), creates a GitHub release, and pushes
`ghcr.io/markbsigler/cbom-zos:<version>` with SBOM and build-provenance
attestations. Run the workflow manually (`workflow_dispatch`) for a dry run that
builds the distributions and image without publishing anything. The CI templates in `ci/` pin that versioned image; update the tag
(or pin the `@sha256` digest) when you adopt a new release.

### Container Usage (Zero-Java Runtime)

```bash
make container          # build the multi-stage image; Podman is preferred, Docker is the fallback
make container-sample   # scan the payroll sample in the image as a non-root user
```

Select the engine explicitly with `CONTAINER_ENGINE=docker`. To scan your own
application, mount it read-only and an output directory. The image runs as a
non-root user (uid 10001), so pass your own uid/gid to write into the bind mount
(`--userns=keep-id` is Podman's rootless equivalent; with Docker, drop it):

```bash
mkdir -p cbom-out
podman run --rm --userns=keep-id --user "$(id -u):$(id -g)" \
  -v "$(pwd)/samples/payroll-zos:/work:ro" -v "$(pwd)/cbom-out:/out" \
  cbom-zos:local /work \
    --config /work/cbom-zos.toml \
    --fail-on none \
    --deterministic \
    --validate \
    --output-dir /out \
    --emit cyclonedx,sarif,markdown,junit
```

### Scan an Application Directory

```bash
make scan APP=/path/to/zos-app OUT=cbom-out SCAN_ARGS="\
  --app-name PAYROLL-ZOS --app-version 2.4.0 --config cbom-zos.toml \
  -I /path/to/copybooks -I /path/to/maclib --jobs 4"
```

`make scan` always adds `--unit-hierarchy --deterministic --validate`, writes
CycloneDX, SARIF, Markdown and JUnit reports to `OUT`, and appends `SCAN_ARGS`,
so later options override these defaults. With the CLI installed, the same scan is
`cbom-zos /path/to/zos-app …` (or `uv run cbom-zos …` from the workspace).

Common additional CLI options (`make scan APP=. SCAN_ARGS=--help` or `cbom-zos --help`):

- **Single-report mode:** Use `--output-format {cyclonedx,sarif,markdown,junit}` and `-o <file>` (or stdout) instead of `--output-dir` + `--emit`. With a baseline, the default output is a JSON diff; `markdown` produces a Markdown diff. Explicit `cyclonedx`, `sarif`, and `junit` still emit the requested report.
- **Copybooks & includes:** Pass `-I` / `--include-path` (alias `--copybook-path`) repeatedly to resolve COBOL `COPY`, PL/I `%INCLUDE`, and HLASM `COPY`/MACLIB members.
- **Scanner & path filtering:** Pass `--scanners cobol,jcl,db2` to limit active plugins, `--exclude "<glob>"` (repeatable), or add a `.cbomignore` file to the target directory.
- **Merging CBOMs:** Pass `--merge cbom-a.json cbom-b.json -o merged.json` to combine multiple subsystem or LPAR CBOMs into one unified CycloneDX 1.6 CBOM.

### Mainframe / PDS / EBCDIC Ingestion

- **Extensionless PDS members:** Pass `--include-extensionless` to enable content-sniffing across extensionless PDS members downloaded via Zowe CLI, Endevor, or IBM DBB.
- **EBCDIC files:** The default `--encoding auto` reads UTF-8 and falls back to IBM-037 when a file looks like EBCDIC. Pass an explicit codec such as `cp037`, `cp1047` (provided by `cbom-core`), `cp500`, or `cp1140` for other code pages. A file that does not decode cleanly with the chosen encoding is reported as a scan error (exit `5`) instead of producing zero findings.
- **Source layout hints:** Pass `--format auto` (default), `fixed` (80-column card images), `free`, or `listing` (IBM `ASMA90` `SYSPRINT` assembler listings).
- **Delta / PR scans:** Pass `--file-list changed.txt` (one path per line) for advisory feedback. The list does not fall back to configured targets or automatically use the application's baseline. Use `--diff` only with a baseline covering the same files. Run the full application gate to include unchanged callers of modified copybooks.

### Retained Sample Outputs

Inspect the validated outputs generated from [samples/payroll-zos](./samples/payroll-zos) using [samples/payroll-zos/cbom-zos.toml](./samples/payroll-zos/cbom-zos.toml):

- [samples/outputs/cbom.json](./samples/outputs/cbom.json) — CycloneDX 1.6 CBOM JSON
- [samples/outputs/cbom.sarif.json](./samples/outputs/cbom.sarif.json) — SARIF 2.1.0 for GitHub Code Scanning / IDE diagnostics
- [samples/outputs/cbom-report.md](./samples/outputs/cbom-report.md) — Markdown Executive Report
- [samples/outputs/cbom-junit.xml](./samples/outputs/cbom-junit.xml) — JUnit XML for Jenkins / GitLab / Azure DevOps test trends

The sample intentionally contains policy violations. `make sample` uses
`--fail-on none` to record findings without failing the build. A TLS 1.2 or
1.3 setting can meet the transport policy while still requiring review for
post-quantum readiness; the protocol version alone is not evidence of a
post-quantum key exchange.

---

## CI/CD Pipeline & Test Automation

`cbom-zos` is designed to drop directly into any mainframe or distributed CI/CD orchestrator (**GitHub Actions**, **Jenkins**, **GitLab CI**, **Azure DevOps**, **IBM DBB**, **Zowe CLI / z/OS USS**).

### Policy Gates & Exit Codes

| Exit Code | Constant | Meaning |
| ---: | --- | --- |
| `0` | `EXIT_OK` | Scan succeeded and all policy, schema, and governance gates passed |
| `1` | `EXIT_POLICY_FAILURE` | Active finding met or exceeded `--fail-on` (or `[policy].fail_on`) risk threshold |
| `2` | `EXIT_CLI_ERROR` | Invalid input, unknown scanner, no files scanned, or a baseline/output conflict |
| `3` | `EXIT_SCHEMA_ERROR` | CycloneDX 1.6 `--validate` schema failure (or missing `jsonschema` extra) |
| `4` | `EXIT_GOVERNANCE_FAILURE` | Regression detected (`--fail-on-regression`) or expired suppression (`--fail-on-expired-suppressions`) |
| `5` | `EXIT_SCAN_INCOMPLETE` | A file could not be read or decoded, a scanner failed, or an internal error occurred; reports are still written, but the inventory is incomplete |

JUnit failures reflect the enabled gates, not every reported risk. `--fail-on none`
disables only the risk threshold, not schema or governance checks. A source file
with zero findings is a valid scan; zero files scanned is not.

### Baseline Regression Gating

File paths in reports are relative to `--source-root` (default: the current
directory), so absolute checkout locations never leak into CBOMs and the same
sources compare equal from any workspace. Pass `--source-root <app dir>` when
the baseline and PR jobs scan from different directories.

Compare the same application scope on both revisions. Capture the approved
baseline once on the base revision, then supply it as a read-only artifact to
the PR or release job. Do not regenerate it from the revision being evaluated.

```bash
# On the approved revision
make scan APP=samples/payroll-zos OUT=baseline SCAN_ARGS="\
  --config samples/payroll-zos/cbom-zos.toml --fail-on none --emit cyclonedx"

# On the candidate revision, allow pre-existing findings but gate on regressions
make scan APP=samples/payroll-zos OUT=cbom-out SCAN_ARGS="\
  --config samples/payroll-zos/cbom-zos.toml --fail-on none \
  --diff baseline/cbom.json --fail-on-regression --fail-on-expired-suppressions"
```

`--fail-on-regression` requires `--diff` or `[app].baseline_cbom` for a full
scan. Supply a CycloneDX 1.6 baseline with a `components` array (empty if
there are no assets). Keep reports separate from it: the CLI checks all
requested output paths, including the automatically generated `cbom-diff.json`
and `cbom-diff.md`, before writing. A newly added risky asset, a lower classical
security level, or an added weak cipher suite can trigger this gate. A location
change alone does not.

### Policy & Scan Configuration (`cbom-zos.toml`)

```toml
[app]
name = "PAYROLL-ZOS"
version = "2.4.0"
baseline_cbom = "baseline/cbom.json"

[scan]
targets = ["src/cobol", "src/hlasm", "jcl"]
include_paths = ["copybooks", "maclib"]
exclude = ["**/archive/**"]
encoding = "utf-8"

[policy]
fail_on = "critical"

[[suppressions]]
rule_id = "ZOS-CRYPTO-005"
asset = "RSA-2048*"
reason = "Approved transitional RACDCERT certificate pending ML-DSA migration (CHG-48219)"
expires = "2027-12-31"
```

Expired suppressions trigger exit code `4` whenever `--fail-on-expired-suppressions` is set.

### SARIF Rule Reference

| Rule | Name | Default level | Meaning |
| --- | --- | --- | --- |
| `ZOS-CRYPTO-001` | `WeakOrDeprecatedAlgorithm` | error | DES, 3DES, RC4, MD5, SHA-1 or another broken/deprecated algorithm |
| `ZOS-CRYPTO-002` | `InsecureCipherMode` | error | ECB or another insecure block cipher mode |
| `ZOS-CRYPTO-003` | `HardcodedCryptographicMaterial` | error | Key, IV or password embedded in source |
| `ZOS-CRYPTO-004` | `DeprecatedTLSProtocol` | error | SSL/TLS versions below 1.2 or plaintext transport |
| `ZOS-CRYPTO-005` | `QuantumVulnerableAsymmetric` | warning | RSA/ECC/DH usage that a quantum computer could break |
| `ZOS-CRYPTO-006` | `UnresolvedCryptoCallSite` | warning | Function code or rule array that could not be resolved statically |
| `ZOS-CRYPTO-007` | `CryptographicAssetInventory` | note | Approved asset recorded for inventory |

Each result carries a line-independent `partialFingerprints` entry so GitHub code
scanning keeps alerts stable when code moves, and each rule exposes
`security-severity` for severity filtering.

### Pytest Test-Automation Helpers

Run these examples from the repository root with `make doctest`.
The IMS database definition passes the critical threshold. The HLASM fixture
intentionally fails it, so the second test expects an assertion.

```pycon
>>> from pathlib import Path
>>> import pytest
>>> from cbom_core import (
...     RiskLevel, build_cyclonedx_cbom, evaluate_findings, load_policy_config, scan_paths,
... )
>>> from cbom_core.testing import (
...     assert_cbom_schema_valid, assert_no_expired_suppressions, assert_no_findings_at_or_above,
... )
>>> sample = Path("samples/payroll-zos")
>>> policy = load_policy_config(sample / "cbom-zos.toml")
>>> assert_no_expired_suppressions(policy)
>>> def check_source(path):
...     report = scan_paths([path], config=policy)
...     assert report.files_scanned > 0
...     assert_cbom_schema_valid(build_cyclonedx_cbom(report.findings, deterministic=True))
...     assessments = evaluate_findings(report.findings, config=policy)
...     assert_no_findings_at_or_above(assessments, RiskLevel.CRITICAL)
>>> check_source(sample / "ims/PAYEMPDB.dbd")
>>> with pytest.raises(AssertionError, match="active crypto finding"):
...     check_source(sample / "hlasm/PAYCRYPT.asm")

```

### Ready-to-Use CI Templates & Container

- [`Dockerfile`](./Dockerfile) — Multi-stage image compiling ANTLR4 in the builder stage and shipping a slim Python runtime with **zero Java**.
- [`ci/github-actions.yml`](./ci/github-actions.yml) — Advisory PR preview plus a full-application gate on PRs and pushes, SARIF upload, Markdown summary, and artifact archival.
- [`ci/Jenkinsfile`](./ci/Jenkinsfile) — Declarative Jenkins pipeline with JUnit XML test-trend publishing and exit-code gate.
- [`ci/gitlab-ci.yml`](./ci/gitlab-ci.yml) — GitLab CI job with JUnit report integration.
- [`ci/zos-uss-zowe.sh`](./ci/zos-uss-zowe.sh) — Zowe CLI PDS member extraction + extensionless/EBCDIC scan helper.

### Legacy `cbom-hlasm` Compatibility

For teams migrating from standalone `cbom-hlasm`, the `cbom-hlasm` CLI entry point, `cbom-hlasm.toml` config files, and `HLASM-CRYPTO-*` suppression rule-ID aliases remain supported alongside `cbom-zos` and `ZOS-CRYPTO-*`.

---

## Authoring a New Language or Subsystem Plugin

Any third-party or internal Python package can register a new scanner without modifying `cbom-core`:

1. Implement `ScannerPlugin` (and optionally `EmbeddedBlockScanner`) from `cbom_core.plugins`.
2. Declare entry points in your package's `pyproject.toml`:

```toml
[project.entry-points."cbom_zos.scanners"]
my_lang = "my_pkg.scanner:MyLangScannerPlugin"

[project.entry-points."cbom_zos.embedded_scanners"]
my_lang = "my_pkg.scanner:MyLangScannerPlugin"
```

3. Install the package into the environment — `cbom-zos --list-scanners` automatically discovers and activates it.

The plugin contract is versioned by `cbom_core.plugins.PLUGIN_API_VERSION` (currently `1`). A plugin may declare a `plugin_api_version` class attribute; discovery fails closed with `PluginAPIError` when it does not match, rather than running a scanner against an interface it was not written for. Breaking protocol changes bump the version and are listed in the [changelog](./CHANGELOG.md). Packages in this workspace constrain `cbom-core` to the same minor series (`>=0.1.0,<0.2`).

---

## Author

Created and maintained by **Mark B. Sigler** ([LinkedIn](https://www.linkedin.com/in/markbsigler/)).

## License

Licensed under the [MIT License](./LICENSE). Bundled CycloneDX 1.6, JSON Signature Format (JSF), and SPDX JSON schemas used for offline validation are licensed under the Apache License 2.0 — see [THIRD-PARTY-LICENSES.md](./packages/cbom-core/THIRD-PARTY-LICENSES.md).
