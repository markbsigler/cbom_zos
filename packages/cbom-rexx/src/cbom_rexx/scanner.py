"""Minimal Viable Detector (MVD) for z/OS TSO/E REXX execs and RACDCERT commands."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Final

from cbom_core.models import (
    AssetType,
    CryptoFinding,
    CryptoPrimitive,
    EmbeddedBlock,
    ExecutionEnvironment,
    MaterialType,
)
from cbom_core.plugins import PluginScanResult, ScanContext
from cbom_core.textpos import newlines_before
from cbom_core.zos_catalog_helpers import (
    HARDCODED_MATERIAL_NAME_RE,
    build_gsk_or_racf_finding,
    build_hardcoded_material_finding,
    build_icsf_finding,
    build_key_label_finding,
)

_REXX_FIRST_LINE_RE: Final[re.Pattern[str]] = re.compile(
    r"/\*.*\bREXX\b.*\*/", re.IGNORECASE
)
_REXX_SNIFF_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:ADDRESS\s+(?:TSO|LINKPGM|LINKMVS|ATTACHPGM|SYSCALL|ISPEXEC)|"
    r"PARSE\s+ARG|SAY\s+|CALL\s+BPXWDYN)\b",
    re.IGNORECASE,
)
_COMMENT_RE: Final[re.Pattern[str]] = re.compile(r"/\*.*?\*/", re.DOTALL)
_ASSIGN_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s*([A-Z@#$][A-Z0-9@#$_.]*)\s*=\s*['\"]([^'\"]+)['\"]([XB])?",
    re.IGNORECASE | re.MULTILINE,
)
_ADDRESS_PGM_RE: Final[re.Pattern[str]] = re.compile(
    r"\bADDRESS\s+(?:LINKPGM|LINKMVS|ATTACHPGM|ATTACHMVS)\s+"
    r"['\"]([A-Z0-9@#$_]+)(?:\s+([^'\"]*))?['\"]",
    re.IGNORECASE,
)
_CALL_RE: Final[re.Pattern[str]] = re.compile(
    r"\bCALL\s+([A-Z@#$][A-Z0-9@#$_]*)\b([^\n;]*)",
    re.IGNORECASE,
)
_GSK_TOKEN_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(GSK_[A-Z0-9_]+)\b", re.IGNORECASE
)
_KEYLABEL_RE: Final[re.Pattern[str]] = re.compile(
    r"\bKEYLABEL\s*\(\s*['\"]?([A-Z0-9@#$._-]+)['\"]?\s*\)", re.IGNORECASE
)
_REXX_COMMA_CONT_RE: Final[re.Pattern[str]] = re.compile(
    r"(?P<q>[\"'])[ \t]*,[ \t]*\n[ \t]*(?P=q)"
)
_RACDCERT_RE: Final[re.Pattern[str]] = re.compile(
    r"\bRACDCERT\b(?:[^\n\"]*?[+-][ \t]*\n)*[^\n\"]*", re.IGNORECASE
)
_RACDCERT_KEYSIZE_RE: Final[re.Pattern[str]] = re.compile(
    r"\bSIZE\s*\(\s*(\d+)\s*\)", re.IGNORECASE
)
_RACDCERT_RING_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:ADD)?RING\s*\(\s*['\"]?([^)'\"\s]+)['\"]?\s*\)", re.IGNORECASE
)
_FTP_PLAIN_RE: Final[re.Pattern[str]] = re.compile(
    r"\bADDRESS\s+TSO\s+['\"][^'\"]*\bFTP\b(?![^'\"]*(?:TLS|SSL|-r\s+TLS))[^'\"]*['\"]",
    re.IGNORECASE,
)


def _strip_comments(text: str) -> str:
    return _COMMENT_RE.sub(lambda m: "\n" * m.group(0).count("\n"), text)


def scan_racdcert_commands(  # noqa: PLR0913
    text: str,
    *,
    file_path: str,
    start_line: int = 1,
    language: str = "rexx",
    unit_name: str | None = None,
    unit_type: str | None = None,
) -> list[CryptoFinding]:
    """Extract certificate, keyring, and key-generation findings from RACDCERT."""
    normalized = _REXX_COMMA_CONT_RE.sub(" +\n ", text)
    findings: list[CryptoFinding] = []
    for match in _RACDCERT_RE.finditer(normalized):
        cmd = match.group(0)
        upper = cmd.upper()
        line_no = start_line + newlines_before(normalized, match.start())
        snippet = cmd.strip().splitlines()[0]

        size_match = _RACDCERT_KEYSIZE_RE.search(upper)
        key_bits = int(size_match.group(1)) if size_match else None

        if any(kw in upper for kw in ("GENCERT", "GENREQ", "REKEY")):
            if "NISTECC" in upper or "BPECC" in upper or "ECC" in upper:
                algo_name = f"ECDSA-{key_bits or 256} (RACDCERT)"
                prim = CryptoPrimitive.SIGNATURE
                csec = (key_bits or 256) // 2
            else:
                bits = key_bits or 2048
                algo_name = f"RSA-{bits} (RACDCERT)"
                prim = CryptoPrimitive.PKE
                csec = 80 if bits < 2048 else 112  # noqa: PLR2004
            findings.append(
                CryptoFinding(
                    asset_type=AssetType.ALGORITHM,
                    name=algo_name,
                    primitive=prim,
                    parameter_set_id=str(key_bits) if key_bits else None,
                    classical_security_level=csec,
                    nist_quantum_security_level=0,
                    crypto_functions=("keygen", "sign"),
                    execution_environment=ExecutionEnvironment.SOFTWARE_PLAIN_RAM,
                    unit_name=unit_name,
                    unit_type=unit_type,
                    language=language,
                    properties=(
                        ("cbom:zos:language", language),
                        ("cbom:zos:provider", "RACF"),
                        ("cbom:zos:command", "RACDCERT"),
                    ),
                    file_path=file_path,
                    line_numbers=(line_no,),
                    symbols=("RACDCERT",),
                    context_snippet=snippet,
                )
            )

        ring_match = _RACDCERT_RING_RE.search(cmd)
        if ring_match is not None:
            ring_name = ring_match.group(1)
            findings.append(
                CryptoFinding(
                    asset_type=AssetType.CERTIFICATE,
                    name=f"RACF-Keyring:{ring_name}",
                    material_type=MaterialType.CREDENTIAL,
                    material_id=ring_name,
                    secured_by_mechanism="RACF Keyring",
                    unit_name=unit_name,
                    unit_type=unit_type,
                    language=language,
                    properties=(
                        ("cbom:zos:language", language),
                        ("cbom:zos:provider", "RACF"),
                        ("cbom:zos:keyring", ring_name),
                    ),
                    file_path=file_path,
                    line_numbers=(line_no,),
                    symbols=("RACDCERT", ring_name),
                    context_snippet=snippet,
                )
            )
    return findings


def _collect_assignments(
    cleaned: str,
    *,
    file_path: str,
    unit_name: str,
    findings: list[CryptoFinding],
) -> dict[str, str]:
    values: dict[str, str] = {}
    for match in _ASSIGN_RE.finditer(cleaned):
        var_name = match.group(1).upper()
        lit_val = match.group(2)
        suffix = (match.group(3) or "").upper()
        is_hex = suffix == "X"
        line_no = newlines_before(cleaned, match.start()) + 1
        values[var_name] = lit_val

        if (
            HARDCODED_MATERIAL_NAME_RE.search(var_name)
            and "LABEL" not in var_name
            and "CKDS" not in var_name
            and "PKDS" not in var_name
        ):
            size_bits = len(lit_val) * 4 if is_hex else len(lit_val) * 8
            if size_bits >= 32:  # noqa: PLR2004
                findings.append(
                    build_hardcoded_material_finding(
                        var_name,
                        size_bits=size_bits,
                        file_path=file_path,
                        line_no=line_no,
                        language="rexx",
                        unit_name=unit_name,
                        unit_type="rexx-exec",
                        context_snippet=match.group(0).strip(),
                    )
                )
    return values


def _tokens_from_args(args_text: str, values: dict[str, str]) -> list[str]:
    tokens: list[str] = []
    for ident in re.findall(r"\b([A-Z@#$][A-Z0-9@#$_.]*)\b", args_text.upper()):
        val = values.get(ident)
        if val is not None:
            tokens.extend(re.findall(r"[A-Z0-9-]+", val.upper()))
    return tokens


def scan_rexx_source(text: str, *, file_path: str = "<memory>") -> list[CryptoFinding]:
    """Scan a z/OS TSO/E REXX exec and return cryptographic findings."""
    unit_name = Path(file_path).stem.upper()
    cleaned = _strip_comments(text)
    findings: list[CryptoFinding] = []

    values = _collect_assignments(
        cleaned, file_path=file_path, unit_name=unit_name, findings=findings
    )

    for match in _ADDRESS_PGM_RE.finditer(cleaned):
        svc = match.group(1).upper()
        arg_str = match.group(2) or ""
        line_no = newlines_before(cleaned, match.start()) + 1
        tokens = _tokens_from_args(arg_str, values)
        snippet = match.group(0).strip()

        icsf = build_icsf_finding(
            svc,
            file_path=file_path,
            line_no=line_no,
            language="rexx",
            unit_name=unit_name,
            unit_type="rexx-exec",
            rule_tokens=tokens,
            context_snippet=snippet,
        )
        if icsf is not None:
            findings.append(icsf)
            continue

        gsk_racf = build_gsk_or_racf_finding(
            svc,
            file_path=file_path,
            line_no=line_no,
            language="rexx",
            unit_name=unit_name,
            unit_type="rexx-exec",
            context_snippet=snippet,
        )
        if gsk_racf is not None:
            findings.append(gsk_racf)

    for call_match in _CALL_RE.finditer(cleaned):
        svc = call_match.group(1).upper()
        arg_str = call_match.group(2) or ""
        line_no = newlines_before(cleaned, call_match.start()) + 1
        icsf = build_icsf_finding(
            svc,
            file_path=file_path,
            line_no=line_no,
            language="rexx",
            unit_name=unit_name,
            unit_type="rexx-exec",
            rule_tokens=_tokens_from_args(arg_str, values),
            context_snippet=call_match.group(0).strip(),
        )
        if icsf is not None:
            findings.append(icsf)

    for gsk_match in _GSK_TOKEN_RE.finditer(cleaned):
        sym = gsk_match.group(1).upper()
        line_no = newlines_before(cleaned, gsk_match.start()) + 1
        gsk = build_gsk_or_racf_finding(
            sym,
            file_path=file_path,
            line_no=line_no,
            language="rexx",
            unit_name=unit_name,
            unit_type="rexx-exec",
            context_snippet=sym,
        )
        if gsk is not None:
            findings.append(gsk)

    for kl_match in _KEYLABEL_RE.finditer(cleaned):
        line_no = newlines_before(cleaned, kl_match.start()) + 1
        findings.append(
            build_key_label_finding(
                kl_match.group(1),
                key_store="CKDS",
                file_path=file_path,
                line_no=line_no,
                language="rexx",
                unit_name=unit_name,
                unit_type="rexx-exec",
                symbol="KEYLABEL",
                context_snippet=kl_match.group(0),
            )
        )

    for ftp_match in _FTP_PLAIN_RE.finditer(cleaned):
        line_no = newlines_before(cleaned, ftp_match.start()) + 1
        findings.append(
            CryptoFinding(
                asset_type=AssetType.PROTOCOL,
                name="FTP (Plaintext)",
                protocol_version="none",
                unit_name=unit_name,
                unit_type="rexx-exec",
                language="rexx",
                properties=(
                    ("cbom:zos:language", "rexx"),
                    ("cbom:zos:plaintext-protocol", "true"),
                ),
                file_path=file_path,
                line_numbers=(line_no,),
                symbols=("FTP",),
                context_snippet=ftp_match.group(0).strip(),
            )
        )

    findings.extend(
        scan_racdcert_commands(
            cleaned,
            file_path=file_path,
            language="rexx",
            unit_name=unit_name,
            unit_type="rexx-exec",
        )
    )
    return findings


class RexxScannerPlugin:
    """IBM z/OS TSO/E REXX file scanner and RACDCERT embedded block scanner."""

    name: str = "rexx"
    language: str = "rexx"
    supported_extensions: frozenset[str] = frozenset({".rexx", ".rex", ".exec"})
    block_kinds: frozenset[str] = frozenset({"sysin-racdcert"})

    def sniff_confidence(self, path: Path, head_text: str) -> float:
        suffix = path.suffix.lower()
        is_rexx_ext = suffix in self.supported_extensions or suffix == ""
        first_line = head_text.splitlines()[0] if head_text else ""
        if _REXX_FIRST_LINE_RE.search(first_line):
            return 0.98 if is_rexx_ext else 0.5
        if suffix in {".rexx", ".rex"}:
            return 0.9
        if _REXX_SNIFF_RE.search(head_text):
            return 0.8 if is_rexx_ext else 0.4
        return 0.0

    def scan_file(self, ctx: ScanContext) -> PluginScanResult:
        findings = scan_rexx_source(ctx.text, file_path=str(ctx.file_path))
        return PluginScanResult(findings=tuple(findings))

    def scan_block(
        self,
        block: EmbeddedBlock,
        ctx: ScanContext,  # noqa: ARG002
    ) -> PluginScanResult:
        findings = scan_racdcert_commands(
            block.text,
            file_path=block.file_path,
            start_line=block.start_line,
            language="racf",
            unit_name=block.unit_name,
            unit_type=block.unit_type,
        )
        return PluginScanResult(findings=tuple(findings))


__all__ = ["RexxScannerPlugin", "scan_racdcert_commands", "scan_rexx_source"]
