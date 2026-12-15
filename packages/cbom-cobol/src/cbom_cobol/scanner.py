"""Minimal Viable Detector (MVD) for IBM Enterprise COBOL on z/OS."""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from cbom_core.models import (
    AssetType,
    CryptoFinding,
    CryptoPrimitive,
    EmbeddedBlock,
    ExecutionEnvironment,
    ParseDiagnostic,
)
from cbom_core.plugins import PluginRegistry, PluginScanResult, ScanContext
from cbom_core.textmask import mask_literals
from cbom_core.textpos import newlines_before
from cbom_core.zos_catalog_helpers import (
    HARDCODED_MATERIAL_NAME_RE,
    build_gsk_or_racf_finding,
    build_hardcoded_material_finding,
    build_icsf_finding,
    build_key_label_finding,
)

_COBOL_SNIFF_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:IDENTIFICATION\s+DIVISION|PROGRAM-ID|WORKING-STORAGE\s+SECTION|"
    r"PROCEDURE\s+DIVISION|DATA\s+DIVISION|EXEC\s+(?:SQL|CICS|DLI))\b",
    re.IGNORECASE,
)
_PROGRAM_ID_RE: Final[re.Pattern[str]] = re.compile(
    r"\bPROGRAM-ID\.?\s+([A-Z0-9][A-Z0-9_-]*)", re.IGNORECASE
)
_COPY_RE: Final[re.Pattern[str]] = re.compile(
    r"\bCOPY\s+['\"]?([A-Z0-9@#$_-]+)['\"]?", re.IGNORECASE
)
_VALUE_LIT_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s*(?:0?\d{1,2})\s+([A-Z0-9][A-Z0-9_-]*)\b.*?"
    r"\bVALUE\s+(?:IS\s+)?(X)?['\"]([^'\"]+)['\"]",
    re.IGNORECASE,
)
_COBOL_STMT_STOP: Final[str] = (
    r"\.|"
    r"(?<![A-Z0-9_-])(?:END-CALL|END-IF|END-PERFORM|END-EVALUATE|END-READ|"
    r"END-WRITE|ON\s+OVERFLOW|ON\s+EXCEPTION|NOT\s+ON\s+EXCEPTION|RETURNING|"
    r"CALL|EXEC|MOVE|COMPUTE|IF|ELSE|PERFORM|EVALUATE|WHEN|SET|ADD|"
    r"SUBTRACT|MULTIPLY|DIVIDE|DISPLAY|ACCEPT|READ|WRITE|OPEN|CLOSE|"
    r"STOP|GOBACK|EXIT|GO\s+TO|CONTINUE|STRING|UNSTRING|INSPECT|"
    r"INITIALIZE|SEARCH)(?![A-Z0-9_-])"
)
_CALL_STMT_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Z0-9_-])CALL\s+(?:['\"]([A-Z0-9_@#$-]+)['\"]|([A-Z0-9][A-Z0-9_-]*))"
    rf"(?:\s+USING\s+(.+?)(?=(?:{_COBOL_STMT_STOP})|\Z))?",
    re.IGNORECASE | re.DOTALL,
)
_FUNC_RANDOM_RE: Final[re.Pattern[str]] = re.compile(
    r"\bFUNCTION\s+RANDOM\b", re.IGNORECASE
)
_EXEC_BLOCK_RE: Final[re.Pattern[str]] = re.compile(
    r"\bEXEC\s+(SQL|CICS|DLI)\b(.*?)\bEND-EXEC\b",
    re.IGNORECASE | re.DOTALL,
)
_KEY_LABEL_VAR_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:KEY[_-]?LABEL|KEYLBL|CKDS|PKDS)", re.IGNORECASE
)
_CIPHER_VAR_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:CIPHER|GSK[_-]?SPEC)", re.IGNORECASE
)
_FIXED_SEQ_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9 ]{6}[ */Dd-]")


def _strip_cobol_line(raw_line: str, *, source_format: str = "fixed") -> str:
    """Strip fixed-format COBOL columns (unless free-format) and comment lines."""
    if source_format.lower() == "free":
        return "" if raw_line.lstrip().startswith("*>") else raw_line.split("*>", 1)[0]
    if len(raw_line) >= 7 and _FIXED_SEQ_RE.match(raw_line):  # noqa: PLR2004
        return "" if raw_line[6] in {"*", "/"} else raw_line[7:72]
    stripped = raw_line.lstrip()
    return "" if stripped.startswith(("*>", "*")) else raw_line


def _load_copybook_text(
    member: str, include_paths: Sequence[Path], encoding: str
) -> tuple[Path, str] | None:
    stem = member.upper()
    for base in include_paths:
        if not base.is_dir():
            continue
        for candidate_name in (
            member,
            stem,
            member.lower(),
            f"{member}.cpy",
            f"{stem}.cpy",
            f"{member.lower()}.cpy",
            f"{member}.cbl",
            f"{member.lower()}.cbl",
        ):
            cand = base / candidate_name
            if cand.is_file():
                return cand, cand.read_text(encoding=encoding, errors="replace")
    return None


def _collect_data_values(
    cleaned_lines: Sequence[str],
    *,
    file_path: str,
    unit_name: str | None,
    findings: list[CryptoFinding],
) -> tuple[dict[str, str], dict[str, tuple[str, bool, int]]]:
    """Track WORKING-STORAGE VALUE literals and emit key-label/hardcoded findings."""
    str_values: dict[str, str] = {}
    meta_values: dict[str, tuple[str, bool, int]] = {}
    for line_no, line in enumerate(cleaned_lines, start=1):
        match = _VALUE_LIT_RE.match(line)
        if match is None:
            continue
        var_name = match.group(1).upper()
        is_hex = bool(match.group(2))
        lit_val = match.group(3)
        str_values[var_name] = lit_val
        meta_values[var_name] = (lit_val, is_hex, line_no)

        if _KEY_LABEL_VAR_RE.search(var_name) and not is_hex and "." in lit_val:
            store = "PKDS" if "PKDS" in var_name else "CKDS"
            findings.append(
                build_key_label_finding(
                    lit_val.strip(),
                    key_store=store,
                    file_path=file_path,
                    line_no=line_no,
                    language="cobol",
                    unit_name=unit_name,
                    unit_type="cobol-program",
                    symbol=var_name,
                    context_snippet=line.strip(),
                )
            )
        elif HARDCODED_MATERIAL_NAME_RE.search(
            var_name
        ) and not _KEY_LABEL_VAR_RE.search(var_name):
            size_bits = len(lit_val) * 4 if is_hex else len(lit_val) * 8
            if size_bits >= 32:  # noqa: PLR2004
                findings.append(
                    build_hardcoded_material_finding(
                        var_name,
                        size_bits=size_bits,
                        file_path=file_path,
                        line_no=line_no,
                        language="cobol",
                        unit_name=unit_name,
                        unit_type="cobol-program",
                        context_snippet=line.strip(),
                    )
                )
    return str_values, meta_values


def _extract_rule_and_cipher_args(
    using_clause: str, str_values: dict[str, str]
) -> tuple[list[str], str | None]:
    tokens: list[str] = []
    cipher_spec: str | None = None
    for ident in re.findall(r"[A-Z0-9][A-Z0-9_-]*", using_clause.upper()):
        val = str_values.get(ident)
        if val is None:
            continue
        if _CIPHER_VAR_RE.search(ident):
            cipher_spec = val.strip()
        else:
            tokens.extend(re.findall(r"[A-Z0-9-]+", val.upper()))
    return tokens, cipher_spec


def _scan_calls(
    joined: str,
    *,
    str_values: dict[str, str],
    file_path: str,
    unit_name: str | None,
    findings: list[CryptoFinding],
) -> None:
    for match in _CALL_STMT_RE.finditer(joined):
        line_no = newlines_before(joined, match.start()) + 1
        literal_target = match.group(1)
        var_target = match.group(2)
        target = literal_target or (
            str_values.get(var_target.upper(), "").strip() if var_target else ""
        )
        if not target:
            continue
        target_upper = target.upper()
        using_clause = match.group(3) or ""
        rule_tokens, cipher_spec = _extract_rule_and_cipher_args(
            using_clause, str_values
        )
        snippet = match.group(0).strip().splitlines()[0]

        icsf = build_icsf_finding(
            target_upper,
            file_path=file_path,
            line_no=line_no,
            language="cobol",
            unit_name=unit_name,
            unit_type="cobol-program",
            rule_tokens=rule_tokens,
            context_snippet=snippet,
        )
        if icsf is not None:
            findings.append(icsf)
            continue

        gsk_racf = build_gsk_or_racf_finding(
            target_upper,
            file_path=file_path,
            line_no=line_no,
            language="cobol",
            unit_name=unit_name,
            unit_type="cobol-program",
            cipher_spec_string=cipher_spec,
            context_snippet=snippet,
        )
        if gsk_racf is not None:
            findings.append(gsk_racf)
            continue

        if target_upper in {"CEE5RND", "CEERAN0"}:
            findings.append(
                CryptoFinding(
                    asset_type=AssetType.ALGORITHM,
                    name=f"LE-PRNG ({target_upper})",
                    primitive=CryptoPrimitive.DRBG,
                    execution_environment=ExecutionEnvironment.SOFTWARE_PLAIN_RAM,
                    crypto_functions=("generate",),
                    unit_name=unit_name,
                    unit_type="cobol-program",
                    language="cobol",
                    properties=(
                        ("cbom:zos:language", "cobol"),
                        ("cbom:zos:service", target_upper),
                    ),
                    file_path=file_path,
                    line_numbers=(line_no,),
                    symbols=(target_upper,),
                    context_snippet=snippet,
                )
            )


def _scan_embedded_blocks(  # noqa: PLR0913
    joined: str,
    masked: str,
    *,
    file_path: str,
    unit_name: str | None,
    ctx: ScanContext | None,
    registry: PluginRegistry | None,
    findings: list[CryptoFinding],
    diagnostics: list[ParseDiagnostic],
) -> None:
    """Delegate EXEC blocks to embedded scanners, ignoring literal terminators."""
    if registry is None or ctx is None:
        return
    for match in _EXEC_BLOCK_RE.finditer(masked):
        kind = f"exec-{match.group(1).lower()}"
        start_line = newlines_before(joined, match.start()) + 1
        end_line = newlines_before(joined, match.end()) + 1
        block = EmbeddedBlock(
            block_kind=kind,
            text=joined[match.start(2) : match.end(2)],
            file_path=file_path,
            start_line=start_line,
            end_line=end_line,
            unit_name=unit_name,
            unit_type="cobol-program",
            host_language="cobol",
        )
        sub = registry.scan_embedded(block, ctx)
        findings.extend(sub.findings)
        diagnostics.extend(sub.diagnostics)


def _scan_cobol_detailed(  # noqa: PLR0913
    text: str,
    *,
    file_path: str,
    include_paths: Sequence[Path],
    encoding: str,
    source_format: str | None,
    ctx: ScanContext | None,
    registry: PluginRegistry | None,
) -> PluginScanResult:
    effective_format = (
        source_format
        if source_format is not None
        else (ctx.source_format if ctx is not None else "fixed")
    )
    cleaned_lines = [
        _strip_cobol_line(ln, source_format=effective_format)
        for ln in text.splitlines()
    ]
    joined = "\n".join(cleaned_lines)
    masked = mask_literals(joined)

    prog_match = _PROGRAM_ID_RE.search(joined)
    unit_name = (
        prog_match.group(1).upper() if prog_match else Path(file_path).stem.upper()
    )

    findings: list[CryptoFinding] = []
    copy_values: dict[str, str] = {}
    for copy_match in _COPY_RE.finditer(joined):
        loaded = _load_copybook_text(copy_match.group(1), include_paths, encoding)
        if loaded is not None:
            cb_path, cb_text = loaded
            cb_lines = [
                _strip_cobol_line(ln, source_format=effective_format)
                for ln in cb_text.splitlines()
            ]
            cb_vals, _ = _collect_data_values(
                cb_lines,
                file_path=str(cb_path),
                unit_name=unit_name,
                findings=findings,
            )
            copy_values.update(cb_vals)

    own_values, _ = _collect_data_values(
        cleaned_lines,
        file_path=file_path,
        unit_name=unit_name,
        findings=findings,
    )
    str_values = {**copy_values, **own_values}

    _scan_calls(
        joined,
        str_values=str_values,
        file_path=file_path,
        unit_name=unit_name,
        findings=findings,
    )

    for rand_match in _FUNC_RANDOM_RE.finditer(masked):
        line_no = newlines_before(joined, rand_match.start()) + 1
        findings.append(
            CryptoFinding(
                asset_type=AssetType.ALGORITHM,
                name="COBOL-FUNCTION-RANDOM",
                primitive=CryptoPrimitive.DRBG,
                execution_environment=ExecutionEnvironment.SOFTWARE_PLAIN_RAM,
                crypto_functions=("generate",),
                unit_name=unit_name,
                unit_type="cobol-program",
                language="cobol",
                unresolved=True,
                properties=(("cbom:zos:language", "cobol"),),
                file_path=file_path,
                line_numbers=(line_no,),
                symbols=("FUNCTION RANDOM",),
                context_snippet="FUNCTION RANDOM",
            )
        )

    diagnostics: list[ParseDiagnostic] = []
    _scan_embedded_blocks(
        joined,
        masked,
        file_path=file_path,
        unit_name=unit_name,
        ctx=ctx,
        registry=registry,
        findings=findings,
        diagnostics=diagnostics,
    )
    return PluginScanResult(findings=tuple(findings), diagnostics=tuple(diagnostics))


def scan_cobol_source(  # noqa: PLR0913
    text: str,
    *,
    file_path: str = "<memory>",
    include_paths: Sequence[Path] = (),
    encoding: str = "utf-8",
    source_format: str | None = None,
    ctx: ScanContext | None = None,
    registry: PluginRegistry | None = None,
) -> list[CryptoFinding]:
    """Scan Enterprise COBOL source text and return cryptographic findings."""
    return list(
        _scan_cobol_detailed(
            text,
            file_path=file_path,
            include_paths=include_paths,
            encoding=encoding,
            source_format=source_format,
            ctx=ctx,
            registry=registry,
        ).findings
    )


class CobolScannerPlugin:
    """Enterprise COBOL for z/OS cryptographic scanner plugin."""

    name: str = "cobol"
    language: str = "cobol"
    supported_extensions: frozenset[str] = frozenset({".cbl", ".cob", ".cobol", ".cpy"})

    def sniff_confidence(self, path: Path, head_text: str) -> float:
        suffix = path.suffix.lower()
        if suffix in {".cbl", ".cob", ".cobol"}:
            return 0.95
        matches = _COBOL_SNIFF_RE.findall(head_text)
        if len(matches) >= 2:  # noqa: PLR2004
            return 0.85
        if suffix == ".cpy" and re.search(
            r"^\s*(?:01|05|77)\s+[A-Z0-9-]+\s+PIC\b",
            head_text,
            re.IGNORECASE | re.MULTILINE,
        ):
            return 0.85
        return 0.0

    def scan_file(self, ctx: ScanContext) -> PluginScanResult:
        return _scan_cobol_detailed(
            ctx.text,
            file_path=str(ctx.file_path),
            include_paths=ctx.include_paths,
            encoding=ctx.encoding,
            source_format=ctx.source_format,
            ctx=ctx,
            registry=ctx.registry,
        )


__all__ = ["CobolScannerPlugin", "scan_cobol_source"]
