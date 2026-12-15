# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres
to [Semantic Versioning](https://semver.org/). Plugin API changes are called out
explicitly.

## [Unreleased]

### Added
- Make targets for every documented workflow: `scanners`, `scan` (`APP`, `OUT`,
  `SCAN_ARGS`), `doctest`, `hooks`, `pre-commit`, `lock-check`, `upgrade`,
  `smoke` (wheel smoke test, shared with CI via `scripts/smoke-wheels.sh`) and
  `container-sample`; `UV` can be overridden.
- Exit code `5` (scan incomplete) when a file cannot be read or decoded, a
  scanner crashes, or an internal error occurs; reports are still written.
- `--encoding auto` (default) with a built-in `cp1047` codec and EBCDIC
  detection; undecodable input fails closed.
- `--source-root` for portable, repository-relative paths in all reports.
- SARIF `partialFingerprints`, rule help/help URIs, `security-severity`, and
  tool execution notifications for scan errors.
- Regression detection for new usage of an already-risky cryptographic asset.
- Shared baseline protection for the legacy `cbom-hlasm` CLI.
- Plugin API versioning (`PLUGIN_API_VERSION = 1`) enforced during discovery.
- Release workflow (PyPI trusted publishing, GitHub release, versioned GHCR
  image with SBOM and provenance), CodeQL, Dependabot, `make audit`, and
  pre-commit configuration.

### Changed
- `make generate` runs the ANTLR jar directly, downloaded once with retries into
  the user cache, instead of through `antlr4-tools`.
- Container image runs as non-root uid `10001`; CI templates pin a versioned
  image instead of `:latest` and pass `--user`.
- CI tests Python 3.11 through 3.14; workflow actions are pinned by SHA.
- Inter-package dependencies are constrained to `>=0.1.0,<0.2`.

### Performance
- Removed quadratic occurrence merging in the CBOM builder and per-match line
  counting in scanners (20k-finding scans: ~3.8s to ~0.3s).

### Fixed
- COBOL and PL/I embedded `EXEC` blocks are no longer truncated by an
  `END-EXEC` or `;` inside a quoted literal, and `FUNCTION RANDOM` / PL/I
  built-in names inside string literals are no longer reported.
- PL/I comment stripping no longer treats `/*` inside a string literal as a
  comment.
- Diagnostics from embedded scanners (COBOL, PL/I, JCL hosts) now reach reports
  and `parse_errors` instead of being discarded.
- A malformed *labeled* HLASM statement now produces a parse diagnostic instead
  of being silently accepted.
- Db2 scanning is string-literal aware: `--` or `/*` inside a literal no longer
  hides later calls, call text inside literals or quoted identifiers is ignored,
  and `HASH(expr, n)` now matches nested-call first arguments. See
  `docs/parsing-strategy.md` for the measured ANTLR4 comparison.
- AT-TLS findings are attributed to the `TTLSRule` that references the
  containing action or parameter block (through `...Ref` statements) instead of
  always the first rule in the file; findings in blocks shared by several rules
  carry a `cbom:zos:attls:rules` property.
- CICS `ciphers.xml` is parsed with a real (expat) XML parser, so namespaces, CDATA and non-hex values are handled; DOCTYPE declarations are rejected and malformed XML is reported as a diagnostic with regex recovery of the suites found.
