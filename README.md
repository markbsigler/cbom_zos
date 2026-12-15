# cbom-zos — IBM z/OS Multi-Language CycloneDX 1.6 CBOM Generator

An extensible, polyglot **Cryptographic Bill of Materials (CBOM)** scanner and CI/CD policy-gate engine for **IBM z/OS** mainframe applications.

`cbom-zos` scans mixed z/OS application estates — **HLASM, COBOL, PL/I, REXX, RACF/RACDCERT, JCL, AT-TLS/PAGENT, Db2, CICS, and IMS** — and emits schema-validated **CycloneDX 1.6 CBOM JSON**, **SARIF 2.1.0**, **Markdown Executive Reports**, and **JUnit XML** for pipeline and test-automation gates.

---

## Architecture

`cbom-zos` is organized as a [`uv`](https://docs.astral.sh/uv/) Python workspace monorepo with a shared core engine and independently discoverable scanner plugins registered via standard `importlib.metadata` entry points (`cbom_zos.scanners` and `cbom_zos.embedded_scanners`).

```text
cbom-zos/
├── pyproject.toml                   # uv workspace root + unified cbom-zos CLI
├── Makefile                         # setup, lint, typecheck, test, check, sample
├── Dockerfile                       # Multi-stage build (zero-Java runtime)
├── ci/                              # Reusable GitHub Actions, Jenkins, GitLab, Zowe/USS templates
├── samples/
│   ├── payroll-zos/                 # Polyglot PAYROLL-ZOS showcase covering all 9 scanners
│   └── outputs/                     # Retained validated CBOM, SARIF, Markdown, and JUnit outputs
└── packages/
    ├── cbom-core/                   # Plugin SDK, CycloneDX 1.6 builder & validator, SARIF/MD/JUnit,
    │                                # Policy engine, baseline diff, suppressions, EBCDIC/PDS ingest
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

### Cross-Plugin Embedded Block Delegation

Mainframe source files frequently embed subsystem statements inside host languages. `cbom-zos` handles this cleanly with a two-tier plugin architecture:

- **Host-language plugins** (`cobol`, `pli`, `jcl`) extract embedded blocks (`exec-sql`, `exec-cics`, `exec-dli`, `tso-racdcert`, `sysin-attls`) with exact host file and line numbers.
- **Subsystem plugins** (`db2`, `cics`, `ims`, `rexx`, `attls`) implement `EmbeddedBlockScanner` and analyze those blocks once per block, attributing every finding to the host program unit (e.g., `PAYCOB01`, `PAYPLI01`, `PAYBATCH`).

---

## Supported Languages & Subsystems

Run `uv run cbom-zos --list-scanners` to verify all auto-discovered plugins:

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

### Setup & Verification

```bash
# Install all workspace packages and generate the HLASM ANTLR4 parser
make setup

# List all discovered language/subsystem plugins
uv run cbom-zos --list-scanners

# Run linter (ruff), strict type-checker (mypy --strict), and full pytest suite
make check

# Run the polyglot PAYROLL-ZOS showcase (emits validated outputs to samples/outputs/)
make sample
```

### Scan an Application Directory

```bash
uv run cbom-zos /path/to/zos-app \
  --app-name PAYROLL-ZOS \
  --app-version 2.4.0 \
  --config cbom-zos.toml \
  --unit-hierarchy \
  --deterministic \
  --validate \
  --output-dir cbom-out \
  --emit cyclonedx,sarif,markdown,junit
```

### Mainframe / PDS / EBCDIC Ingestion

- **Extensionless PDS members:** Pass `--include-extensionless` to enable content-sniffing across extensionless PDS members downloaded via Zowe CLI, Endevor, or IBM DBB.
- **EBCDIC files:** Pass `--encoding cp037` or `--encoding cp1047` (or `--encoding auto` for automatic UTF-8/EBCDIC detection).
- **Delta / PR scans:** Pass `--changed-files-from changed.txt` (one path per line) to scan only modified source members.

---

## CI/CD Pipeline & Test Automation

`cbom-zos` is designed to drop directly into any mainframe or distributed CI/CD orchestrator (**GitHub Actions**, **Jenkins**, **GitLab CI**, **Azure DevOps**, **IBM DBB**, **Zowe CLI / z/OS USS**).

### Policy Gates & Exit Codes

| Exit Code | Meaning |
| ---: | --- |
| `0` | Scan succeeded and all policy/regression gates passed |
| `1` | Policy gate failure (`--fail-on`, `--fail-on-regression`, or `--fail-on-expired-suppressions`) |
| `2` | CLI usage, configuration, or CycloneDX schema validation error |

### Baseline Regression Gating

Avoid breaking legacy mainframe builds on pre-existing debt while blocking any **new** weak cryptography or **severity regressions**:

```bash
# 1. Capture an approved baseline CBOM on main
cbom-zos . --deterministic --output-dir baseline --emit cyclonedx

# 2. Gate PRs / releases against regressions only
cbom-zos . \
  --config cbom-zos.toml \
  --diff baseline/cbom.json \
  --fail-on-regression \
  --fail-on-expired-suppressions \
  --output-dir cbom-out \
  --emit cyclonedx,sarif,markdown,junit
```

### Time-Bounded Suppressions (`cbom-zos.toml`)

```toml
[scan]
app_name = "PAYROLL-ZOS"
fail_on = "critical"

[[suppressions]]
asset = "RSA-2048*"
reason = "Approved transitional RACDCERT certificate pending ML-DSA migration (CHG-48219)"
expires = "2027-12-31"
```

Expired suppressions are flagged as policy violations whenever `--fail-on-expired-suppressions` is set.

### Ready-to-Use CI Templates & Container

- [`Dockerfile`](./Dockerfile) — Multi-stage image compiling ANTLR4 in the builder stage and shipping a slim Python runtime with **zero Java**.
- [`ci/github-actions.yml`](./ci/github-actions.yml) — PR delta scanning, SARIF upload to GitHub Code Scanning, Markdown job summary, and artifact archival.
- [`ci/Jenkinsfile`](./ci/Jenkinsfile) — Declarative Jenkins pipeline with JUnit XML test-trend publishing and exit-code gate.
- [`ci/gitlab-ci.yml`](./ci/gitlab-ci.yml) — GitLab CI job with JUnit report integration.
- [`ci/zos-uss-zowe.sh`](./ci/zos-uss-zowe.sh) — Zowe CLI PDS member extraction + extensionless/EBCDIC scan helper.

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

---

## Author

Created and maintained by **Mark B. Sigler** ([LinkedIn](https://www.linkedin.com/in/markbsigler/)).

## License

MIT
