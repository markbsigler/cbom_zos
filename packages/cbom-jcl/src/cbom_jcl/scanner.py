"""Minimal Viable Detectors (MVDs) for z/OS JCL and AT-TLS Policy Agent files."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from cbom_core.knowledge_base import parse_gsk_cipher_specs
from cbom_core.models import (
    AssetType,
    CipherSuiteSpec,
    CryptoFinding,
    CryptoPrimitive,
    EmbeddedBlock,
    ExecutionEnvironment,
    MaterialType,
    ParseDiagnostic,
)
from cbom_core.plugins import PluginRegistry, PluginScanResult, ScanContext
from cbom_core.zos_catalog_helpers import build_key_label_finding

from ._attls import line_owners

# --- JCL patterns ---
_JCL_JOB_RE: Final[re.Pattern[str]] = re.compile(
    r"^//([A-Z@#$][A-Z0-9@#$]{0,7})\s+(JOB|PROC)\b", re.IGNORECASE
)
_JCL_EXEC_PGM_RE: Final[re.Pattern[str]] = re.compile(
    r"^//([A-Z@#$][A-Z0-9@#$]{0,7})?\s+EXEC\s+.*?\bPGM=([A-Z0-9@#$]+)",
    re.IGNORECASE,
)
_JCL_DD_INLINE_RE: Final[re.Pattern[str]] = re.compile(
    r"^//([A-Z@#$][A-Z0-9@#$]{0,7})\s+DD\s+(?:DATA|\*)", re.IGNORECASE
)
_JCL_KEYLBL_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:DSKEYLBL|KEYLABEL)\s*=\s*['\"]?([A-Z0-9@#$._-]+)['\"]?",
    re.IGNORECASE,
)
_IDCAMS_KEYLBL_RE: Final[re.Pattern[str]] = re.compile(
    r"\bKEYLABEL\s*\(\s*['\"]?([A-Z0-9@#$._-]+)['\"]?\s*\)", re.IGNORECASE
)
_KGUP_LABEL_RE: Final[re.Pattern[str]] = re.compile(
    r"\bLABEL\s*\(\s*([A-Z0-9@#$._-]+)\s*\)", re.IGNORECASE
)
_KGUP_TYPE_RE: Final[re.Pattern[str]] = re.compile(
    r"\bTYPE\s*\(\s*([A-Z0-9_-]+)\s*\)", re.IGNORECASE
)
_KGUP_ALG_RE: Final[re.Pattern[str]] = re.compile(
    r"\bALGORITHM\s*\(\s*(AES|DES|TDES|RSA|ECC)\s*\)", re.IGNORECASE
)
_JCL_SNIFF_RE: Final[re.Pattern[str]] = re.compile(
    r"^//[A-Z@#$][A-Z0-9@#$]{0,7}\s+(?:JOB|EXEC|DD|PROC)\b",
    re.IGNORECASE | re.MULTILINE,
)

# --- AT-TLS Policy Agent patterns ---
_ATTLS_SNIFF_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:TTLSRule|TTLSGroupAction|TTLSEnvironmentAction|TTLSCipherParms|"
    r"TTLSKeyringParms|TTLSEnvironmentAdvancedParms)\b",
    re.IGNORECASE,
)
_ATTLS_RULE_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s*TTLSRule\s+([A-Z0-9_.-]+)", re.IGNORECASE | re.MULTILINE
)
_ATTLS_TLS_FLAG_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(SSLv2|SSLv3|TLSv1(?:\.[123])?)\s+(On|Off)\b", re.IGNORECASE
)
_ATTLS_CIPHER_RE: Final[re.Pattern[str]] = re.compile(
    r"\bV3CipherSuites(?:4Char)?\s+([A-Z0-9_]+)", re.IGNORECASE
)
_ATTLS_KEYRING_RE: Final[re.Pattern[str]] = re.compile(
    r"\bKeyring\s+([^\s#{}]+)", re.IGNORECASE
)

_TLS_VERSION_MAP: Final[dict[str, str]] = {
    "SSLV2": "SSLv2",
    "SSLV3": "SSLv3",
    "TLSV1": "1.0",
    "TLSV1.1": "1.1",
    "TLSV1.2": "1.2",
    "TLSV1.3": "1.3",
}
_UNCONDITIONAL_WEAK_TOKENS: Final[tuple[str, ...]] = (
    "3DES",
    "DES",
    "RC4",
    "NULL",
    "EXPORT",
    "MD5",
    "ANON",
)


@dataclass(frozen=True, slots=True)
class _InlineBlock:
    dd_name: str
    step_name: str | None
    pgm_name: str | None
    start_line: int
    body: str


def _parse_attls_cipher(token: str) -> CipherSuiteSpec:
    """Parse a 2-hex/4-hex GSK cipher spec or an IANA/AT-TLS suite name."""
    upper = token.upper()
    if re.fullmatch(r"[0-9A-F]{4}", upper):
        parsed = parse_gsk_cipher_specs(upper, expanded=True)
        if parsed:
            return parsed[0]
    elif re.fullmatch(r"[0-9A-F]{2}", upper):
        parsed = parse_gsk_cipher_specs(upper, expanded=False)
        if parsed:
            return parsed[0]
    has_weak_cipher = any(tok in upper for tok in _UNCONDITIONAL_WEAK_TOKENS)
    has_sha1_mac = upper.endswith("_SHA") or "_SHA_" in upper
    return CipherSuiteSpec(
        name=upper,
        identifiers=(upper,),
        weak=has_weak_cipher or has_sha1_mac,
    )


def _attls_attribution(
    rules: tuple[str, ...], default_unit: str
) -> tuple[str, tuple[tuple[str, str], ...]]:
    """Return the unit for a line and, if shared by several rules, a property."""
    if not rules:
        return default_unit, ()
    if len(rules) == 1:
        return rules[0], ()
    return rules[0], (("cbom:zos:attls:rules", ",".join(rules)),)


def scan_attls_source(
    text: str,
    *,
    file_path: str = "<memory>",
    start_line: int = 1,
    unit_name: str | None = None,
    unit_type: str | None = None,
) -> list[CryptoFinding]:
    """Scan IBM z/OS Policy Agent AT-TLS configuration text.

    Findings are attributed to the ``TTLSRule`` that references the action or
    parameter block containing them. An explicit ``unit_name`` overrides this,
    and content outside any referenced block falls back to the first rule.
    """
    lines = text.splitlines()
    owners = line_owners(lines) if unit_name is None else [() for _ in lines]
    rule_match = _ATTLS_RULE_RE.search(text)
    default_unit = (
        unit_name
        or (rule_match.group(1) if rule_match else None)
        or Path(file_path).stem.upper()
    )
    resolved_type = unit_type or "attls-rule"

    findings: list[CryptoFinding] = []
    suites: dict[str, tuple[list[CipherSuiteSpec], int, tuple[tuple[str, str], ...]]]
    suites = {}

    for offset, raw_line in enumerate(lines):
        line_no = start_line + offset
        stripped = raw_line.split("#", 1)[0].strip()
        if not stripped:
            continue
        resolved_unit, extra = _attls_attribution(owners[offset], default_unit)

        tls_match = _ATTLS_TLS_FLAG_RE.search(stripped)
        if tls_match is not None and tls_match.group(2).upper() == "ON":
            ver = _TLS_VERSION_MAP[tls_match.group(1).upper()]
            findings.append(
                CryptoFinding(
                    asset_type=AssetType.PROTOCOL,
                    name=f"AT-TLS ({tls_match.group(1)})",
                    protocol_version=ver,
                    execution_environment=ExecutionEnvironment.HARDWARE,
                    unit_name=resolved_unit,
                    unit_type=resolved_type,
                    language="attls",
                    properties=(
                        ("cbom:zos:language", "attls"),
                        ("cbom:zos:provider", "AT-TLS"),
                        *extra,
                    ),
                    file_path=file_path,
                    line_numbers=(line_no,),
                    symbols=(tls_match.group(1),),
                    context_snippet=stripped,
                )
            )

        ciph_match = _ATTLS_CIPHER_RE.search(stripped)
        if ciph_match is not None:
            entry = suites.setdefault(resolved_unit, ([], line_no, extra))
            entry[0].append(_parse_attls_cipher(ciph_match.group(1)))

        ring_match = _ATTLS_KEYRING_RE.search(stripped)
        if ring_match is not None:
            ring_name = ring_match.group(1)
            findings.append(
                CryptoFinding(
                    asset_type=AssetType.CERTIFICATE,
                    name=f"RACF-Keyring:{ring_name}",
                    material_type=MaterialType.CREDENTIAL,
                    material_id=ring_name,
                    secured_by_mechanism="RACF Keyring (AT-TLS)",
                    unit_name=resolved_unit,
                    unit_type=resolved_type,
                    language="attls",
                    properties=(
                        ("cbom:zos:language", "attls"),
                        ("cbom:zos:provider", "AT-TLS"),
                        ("cbom:zos:keyring", ring_name),
                        *extra,
                    ),
                    file_path=file_path,
                    line_numbers=(line_no,),
                    symbols=(ring_name,),
                    context_snippet=stripped,
                )
            )

    for unit, (unit_suites, suite_line, extra) in suites.items():
        findings.append(
            CryptoFinding(
                asset_type=AssetType.PROTOCOL,
                name="AT-TLS Cipher Suites",
                cipher_suites=tuple(unit_suites),
                unit_name=unit,
                unit_type=resolved_type,
                language="attls",
                properties=(
                    ("cbom:zos:language", "attls"),
                    ("cbom:zos:provider", "AT-TLS"),
                    *extra,
                ),
                file_path=file_path,
                line_numbers=(suite_line,),
                symbols=tuple(s.name for s in unit_suites[:5]),
                context_snippet=f"V3CipherSuites ({len(unit_suites)} configured)",
            )
        )

    return findings


def _join_kgup_statements(block: _InlineBlock) -> list[tuple[int, str]]:
    """Join `-`-continued CSFKGUP control statements, preserving start lines."""
    statements: list[tuple[int, str]] = []
    start_line: int | None = None
    parts: list[str] = []

    for offset, line in enumerate(block.body.splitlines()):
        stripped = line.strip()
        if not stripped or stripped.startswith(("/*", "*")):
            continue
        if start_line is None:
            start_line = block.start_line + offset
        continued = stripped.endswith("-")
        fragment = stripped[:-1].rstrip() if continued else stripped
        if fragment:
            parts.append(fragment)
        if not continued:
            statements.append((start_line, " ".join(parts)))
            start_line = None
            parts = []

    if start_line is not None and parts:
        statements.append((start_line, " ".join(parts)))
    return statements


def _scan_kgup_block(
    block: _InlineBlock,
    *,
    file_path: str,
    unit_name: str,
    unit_type: str,
) -> list[CryptoFinding]:
    """Scan inline CSFKGUP control statements for key types and labels."""
    findings: list[CryptoFinding] = []
    for line_no, stripped in _join_kgup_statements(block):
        for lbl_m in _KGUP_LABEL_RE.finditer(stripped):
            findings.append(
                build_key_label_finding(
                    lbl_m.group(1).upper(),
                    key_store="CKDS",
                    file_path=file_path,
                    line_no=line_no,
                    language="jcl",
                    unit_name=unit_name,
                    unit_type=unit_type,
                    symbol="CSFKGUP",
                    context_snippet=stripped,
                )
            )
        alg_m = _KGUP_ALG_RE.search(stripped)
        type_m = _KGUP_TYPE_RE.search(stripped)
        alg = alg_m.group(1).upper() if alg_m else None
        ktype = type_m.group(1).upper() if type_m else None
        is_des_default = ktype in {"DATA", "EXPORTER", "IMPORTER"} and alg is None
        if alg in {"DES", "TDES"} or is_des_default:
            label = f"{alg or 'DES'} (CSFKGUP)"
            findings.append(
                CryptoFinding(
                    asset_type=AssetType.ALGORITHM,
                    name=label,
                    primitive=CryptoPrimitive.BLOCK_CIPHER,
                    classical_security_level=56 if (alg or "DES") == "DES" else 112,
                    nist_quantum_security_level=0,
                    crypto_functions=("keygen",),
                    execution_environment=ExecutionEnvironment.HARDWARE,
                    unit_name=unit_name,
                    unit_type=unit_type,
                    language="jcl",
                    properties=(
                        ("cbom:zos:language", "jcl"),
                        ("cbom:zos:provider", "ICSF"),
                        ("cbom:zos:utility", "CSFKGUP"),
                    ),
                    file_path=file_path,
                    line_numbers=(line_no,),
                    symbols=("CSFKGUP",),
                    context_snippet=stripped,
                )
            )
    return findings


def _scan_inline_blocks(  # noqa: PLR0913
    blocks: Sequence[_InlineBlock],
    *,
    file_path: str,
    unit_name: str,
    unit_type: str,
    ctx: ScanContext | None,
    registry: PluginRegistry | None,
    diagnostics: list[ParseDiagnostic],
) -> list[CryptoFinding]:
    """Scan inline JCL DD * blocks (CSFKGUP, IDCAMS, RACDCERT, AT-TLS)."""
    findings: list[CryptoFinding] = []
    for block in blocks:
        pgm = (block.pgm_name or "").upper()
        dd = block.dd_name.upper()
        upper_body = block.body.upper()

        if pgm == "CSFKGUP" or dd == "CSFIN":
            findings.extend(
                _scan_kgup_block(
                    block,
                    file_path=file_path,
                    unit_name=unit_name,
                    unit_type=unit_type,
                )
            )

        if pgm == "IDCAMS" or "KEYLABEL(" in upper_body:
            for offset, line in enumerate(block.body.splitlines()):
                for m in _IDCAMS_KEYLBL_RE.finditer(line):
                    findings.append(
                        build_key_label_finding(
                            m.group(1).upper(),
                            key_store="CKDS",
                            file_path=file_path,
                            line_no=block.start_line + offset,
                            language="jcl",
                            unit_name=unit_name,
                            unit_type=unit_type,
                            symbol=pgm or "IDCAMS",
                            context_snippet=line.strip(),
                        )
                    )

        if "RACDCERT" in upper_body and registry is not None and ctx is not None:
            end_ln = block.start_line + block.body.count("\n")
            eb = EmbeddedBlock(
                block_kind="sysin-racdcert",
                text=block.body,
                file_path=file_path,
                start_line=block.start_line,
                end_line=end_ln,
                host_language="jcl",
                unit_name=unit_name,
                unit_type=unit_type,
            )
            sub = registry.scan_embedded(eb, ctx)
            findings.extend(sub.findings)
            diagnostics.extend(sub.diagnostics)

        if _ATTLS_SNIFF_RE.search(block.body):
            findings.extend(
                scan_attls_source(
                    block.body,
                    file_path=file_path,
                    start_line=block.start_line,
                    unit_name=unit_name,
                    unit_type=unit_type,
                )
            )
    return findings


def _scan_jcl_pgm_step(  # noqa: PLR0913
    pgm: str,
    *,
    line_no: int,
    raw_line: str,
    file_path: str,
    unit_name: str,
    unit_type: str,
) -> CryptoFinding | None:
    """Emit findings for cryptographic or plaintext utility EXEC PGM= steps."""
    if pgm == "CSFKGUP":
        return CryptoFinding(
            asset_type=AssetType.ALGORITHM,
            name="ICSF-KGUP (CSFKGUP)",
            primitive=CryptoPrimitive.OTHER,
            crypto_functions=("keygen",),
            execution_environment=ExecutionEnvironment.HARDWARE,
            unit_name=unit_name,
            unit_type=unit_type,
            language="jcl",
            properties=(
                ("cbom:zos:language", "jcl"),
                ("cbom:zos:provider", "ICSF"),
                ("cbom:zos:utility", "CSFKGUP"),
            ),
            file_path=file_path,
            line_numbers=(line_no,),
            symbols=("CSFKGUP",),
            context_snippet=raw_line.strip(),
        )
    if pgm == "GSKKYMAN":
        return CryptoFinding(
            asset_type=AssetType.PROTOCOL,
            name="System-SSL (GSKKYMAN)",
            unit_name=unit_name,
            unit_type=unit_type,
            language="jcl",
            properties=(
                ("cbom:zos:language", "jcl"),
                ("cbom:zos:provider", "System-SSL"),
                ("cbom:zos:utility", "GSKKYMAN"),
            ),
            file_path=file_path,
            line_numbers=(line_no,),
            symbols=("GSKKYMAN",),
            context_snippet=raw_line.strip(),
        )
    return None


def _evaluate_ftp_steps(
    ftp_steps: Sequence[tuple[str, int, str, list[str]]],
    *,
    file_path: str,
    unit_name: str,
    unit_type: str,
) -> list[CryptoFinding]:
    """Emit plaintext FTP findings for FTP steps lacking step-scoped TLS directives."""
    findings: list[CryptoFinding] = []
    for pgm, line_no, raw_line, step_lines in ftp_steps:
        step_upper = "\n".join(step_lines).upper()
        has_ftp_tls = (
            "SECURE_MECHANISM" in step_upper
            or "TLSMECHANISM" in step_upper
            or "(TLS" in step_upper
        )
        if not has_ftp_tls:
            findings.append(
                CryptoFinding(
                    asset_type=AssetType.PROTOCOL,
                    name="FTP (Plaintext JCL Step)",
                    unit_name=unit_name,
                    unit_type=unit_type,
                    language="jcl",
                    properties=(
                        ("cbom:zos:language", "jcl"),
                        ("cbom:zos:plaintext-protocol", "true"),
                        ("cbom:zos:utility", pgm),
                    ),
                    file_path=file_path,
                    line_numbers=(line_no,),
                    symbols=(pgm,),
                    context_snippet=raw_line.strip(),
                )
            )
    return findings


def _extract_jcl_unit(lines: Sequence[str], file_path: str) -> tuple[str, str]:
    for line in lines:
        m = _JCL_JOB_RE.match(line)
        if m is not None:
            utype = "jcl-proc" if m.group(2).upper() == "PROC" else "jcl-job"
            return m.group(1).upper(), utype
    return Path(file_path).stem.upper(), "jcl-job"


def _collect_card_keylabels(
    raw_line: str,
    *,
    file_path: str,
    line_no: int,
    unit_name: str,
    unit_type: str,
) -> list[CryptoFinding]:
    return [
        build_key_label_finding(
            lbl_m.group(1).upper(),
            key_store="CKDS",
            file_path=file_path,
            line_no=line_no,
            language="jcl",
            unit_name=unit_name,
            unit_type=unit_type,
            symbol="DSKEYLBL",
            context_snippet=raw_line.strip(),
        )
        for lbl_m in _JCL_KEYLBL_RE.finditer(raw_line)
    ]


def _append_inline_ftp_line(active_ftp_lines: list[str] | None, raw_line: str) -> None:
    if active_ftp_lines is not None and not raw_line.lstrip().startswith(";"):
        active_ftp_lines.append(raw_line)


def _register_ftp_step(
    pgm: str,
    line_no: int,
    raw_line: str,
    ftp_steps: list[tuple[str, int, str, list[str]]],
) -> list[str] | None:
    if pgm not in {"FTP", "EZAFTP"}:
        return None
    step_lines = [raw_line]
    ftp_steps.append((pgm, line_no, raw_line, step_lines))
    return step_lines


def _append_finding(findings: list[CryptoFinding], item: CryptoFinding | None) -> None:
    if item is not None:
        findings.append(item)


def _scan_jcl_cards(
    lines: Sequence[str],
    *,
    file_path: str,
    unit_name: str,
    unit_type: str,
) -> tuple[list[CryptoFinding], list[_InlineBlock]]:
    findings: list[CryptoFinding] = []
    inline_blocks: list[_InlineBlock] = []
    ftp_steps: list[tuple[str, int, str, list[str]]] = []
    active_ftp_lines: list[str] | None = None
    cur_step: str | None = None
    cur_pgm: str | None = None
    in_inline: tuple[str, int, list[str]] | None = None

    for line_no, raw_line in enumerate(lines, start=1):
        if in_inline is not None:
            if not raw_line.startswith(("/*", "//")):
                in_inline[2].append(raw_line)
                _append_inline_ftp_line(active_ftp_lines, raw_line)
                continue
            dd_name, start_ln, buf = in_inline
            inline_blocks.append(
                _InlineBlock(dd_name, cur_step, cur_pgm, start_ln, "\n".join(buf))
            )
            in_inline = None
            if raw_line.startswith("/*"):
                continue

        if raw_line.startswith("//*"):
            continue

        exec_m = _JCL_EXEC_PGM_RE.match(raw_line)
        if exec_m is not None:
            cur_step = (exec_m.group(1) or "").upper() or None
            cur_pgm = exec_m.group(2).upper()
            active_ftp_lines = _register_ftp_step(cur_pgm, line_no, raw_line, ftp_steps)
            _append_finding(
                findings,
                _scan_jcl_pgm_step(
                    cur_pgm,
                    line_no=line_no,
                    raw_line=raw_line,
                    file_path=file_path,
                    unit_name=unit_name,
                    unit_type=unit_type,
                ),
            )
        elif active_ftp_lines is not None:
            active_ftp_lines.append(raw_line)

        dd_m = _JCL_DD_INLINE_RE.match(raw_line)
        if dd_m is not None:
            in_inline = (dd_m.group(1).upper(), line_no + 1, [])

        findings.extend(
            _collect_card_keylabels(
                raw_line,
                file_path=file_path,
                line_no=line_no,
                unit_name=unit_name,
                unit_type=unit_type,
            )
        )

    if in_inline is not None:
        dd_name, start_ln, buf = in_inline
        inline_blocks.append(
            _InlineBlock(dd_name, cur_step, cur_pgm, start_ln, "\n".join(buf))
        )
    findings.extend(
        _evaluate_ftp_steps(
            ftp_steps,
            file_path=file_path,
            unit_name=unit_name,
            unit_type=unit_type,
        )
    )
    return findings, inline_blocks


def _scan_jcl_detailed(
    text: str,
    *,
    file_path: str,
    ctx: ScanContext | None,
    registry: PluginRegistry | None,
) -> PluginScanResult:
    lines = text.splitlines()
    unit_name, unit_type = _extract_jcl_unit(lines, file_path)
    findings, inline_blocks = _scan_jcl_cards(
        lines,
        file_path=file_path,
        unit_name=unit_name,
        unit_type=unit_type,
    )
    diagnostics: list[ParseDiagnostic] = []
    findings.extend(
        _scan_inline_blocks(
            inline_blocks,
            file_path=file_path,
            unit_name=unit_name,
            unit_type=unit_type,
            ctx=ctx,
            registry=registry,
            diagnostics=diagnostics,
        )
    )
    return PluginScanResult(findings=tuple(findings), diagnostics=tuple(diagnostics))


def scan_jcl_source(
    text: str,
    *,
    file_path: str = "<memory>",
    ctx: ScanContext | None = None,
    registry: PluginRegistry | None = None,
) -> list[CryptoFinding]:
    """Scan IBM z/OS JCL / PROC source text and return cryptographic findings."""
    return list(
        _scan_jcl_detailed(
            text, file_path=file_path, ctx=ctx, registry=registry
        ).findings
    )


class JclScannerPlugin:
    """ScannerPlugin implementation for IBM z/OS JCL and PROCs."""

    name: str = "jcl"
    language: str = "jcl"
    supported_extensions: frozenset[str] = frozenset({".jcl", ".proc", ".cntl"})

    def sniff_confidence(self, path: Path, head_text: str) -> float:
        if path.suffix.lower() in self.supported_extensions:
            return 0.95
        matches = len(_JCL_SNIFF_RE.findall(head_text))
        if matches >= 2:  # noqa: PLR2004
            return 0.90
        if matches == 1:
            return 0.65
        return 0.0

    def scan_file(self, ctx: ScanContext) -> PluginScanResult:
        return _scan_jcl_detailed(
            ctx.text,
            file_path=str(ctx.file_path),
            ctx=ctx,
            registry=ctx.registry,
        )


class AttlsScannerPlugin:
    """ScannerPlugin and EmbeddedBlockScanner for z/OS AT-TLS Policy Agent."""

    name: str = "attls"
    language: str = "attls"
    supported_extensions: frozenset[str] = frozenset({".attls", ".pagent"})
    block_kinds: frozenset[str] = frozenset({"sysin-attls"})

    def sniff_confidence(self, path: Path, head_text: str) -> float:
        if path.suffix.lower() in self.supported_extensions:
            return 0.95
        if _ATTLS_SNIFF_RE.search(head_text):
            return 0.85
        return 0.0

    def scan_file(self, ctx: ScanContext) -> PluginScanResult:
        findings = scan_attls_source(ctx.text, file_path=str(ctx.file_path))
        return PluginScanResult(findings=tuple(findings))

    def scan_block(
        self,
        block: EmbeddedBlock,
        ctx: ScanContext,  # noqa: ARG002
    ) -> PluginScanResult:
        findings = scan_attls_source(
            block.text,
            file_path=block.file_path,
            start_line=block.start_line,
            unit_name=block.unit_name,
            unit_type=block.unit_type,
        )
        return PluginScanResult(findings=tuple(findings))
