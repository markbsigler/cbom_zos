"""Minimal Viable Detector (MVD) for IBM Enterprise PL/I on z/OS."""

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
from cbom_core.textmask import mask_literals, strip_comments
from cbom_core.textpos import newlines_before
from cbom_core.zos_catalog_helpers import (
    HARDCODED_MATERIAL_NAME_RE,
    build_gsk_or_racf_finding,
    build_hardcoded_material_finding,
    build_icsf_finding,
    build_key_label_finding,
)

_PLI_SNIFF_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:PROC(?:EDURE)?\s+OPTIONS\s*\(|DCL\s+|DECLARE\s+|%INCLUDE\s+|"
    r"FIXED\s+BIN|CHAR\s*\(\d+\))\b",
    re.IGNORECASE,
)
_PROC_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s*([A-Z@#$][A-Z0-9@#$]*)\s*:\s*PROC(?:EDURE)?\b",
    re.IGNORECASE | re.MULTILINE,
)
_INCLUDE_RE: Final[re.Pattern[str]] = re.compile(
    r"%INCLUDE\s+([A-Z0-9@#$_]+)\s*;", re.IGNORECASE
)
_DCL_STMT_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:DCL|DECLARE)\b(.*?);",
    re.IGNORECASE | re.DOTALL,
)
_DCL_ITEM_INIT_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s*(?:\d+\s+)?([A-Z@#$][A-Z0-9@#$_]*)\b.*?"
    r"\bINIT(?:IAL)?\s*\(\s*['\"]([^'\"]+)['\"]([XB])?\s*\)",
    re.IGNORECASE | re.DOTALL,
)
_CALL_RE: Final[re.Pattern[str]] = re.compile(
    r"\bCALL\s+([A-Z@#$][A-Z0-9@#$_]*)\s*(?:\(([^;]*?)\))?\s*;",
    re.IGNORECASE | re.DOTALL,
)
_BUILTIN_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(SHA256DIGEST|SHA512DIGEST|SHA384DIGEST|SHA1DIGEST|MD5DIGEST|"
    r"HMACSHA256|HMACSHA512|RANDOM)\s*\(",
    re.IGNORECASE,
)
_EXEC_BLOCK_RE: Final[re.Pattern[str]] = re.compile(
    r"\bEXEC\s+(SQL|CICS|DLI)\b(.*?);",
    re.IGNORECASE | re.DOTALL,
)
_KEY_LABEL_VAR_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:KEY[_-]?LABEL|KEYLBL|CKDS|PKDS)", re.IGNORECASE
)
_CIPHER_VAR_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:CIPHER|GSK[_-]?SPEC)", re.IGNORECASE
)

_BuiltinEntry = tuple[
    str, CryptoPrimitive, str | None, int | None, int | None, str | None
]

_BUILTIN_SPECS: Final[dict[str, _BuiltinEntry]] = {
    "SHA256DIGEST": (
        "SHA-256",
        CryptoPrimitive.HASH,
        "256",
        128,
        2,
        "2.16.840.1.101.3.4.2.1",
    ),
    "SHA384DIGEST": (
        "SHA-384",
        CryptoPrimitive.HASH,
        "384",
        192,
        4,
        "2.16.840.1.101.3.4.2.2",
    ),
    "SHA512DIGEST": (
        "SHA-512",
        CryptoPrimitive.HASH,
        "512",
        256,
        5,
        "2.16.840.1.101.3.4.2.3",
    ),
    "SHA1DIGEST": ("SHA-1", CryptoPrimitive.HASH, "160", 80, 0, "1.3.14.3.2.26"),
    "MD5DIGEST": ("MD5", CryptoPrimitive.HASH, "128", 64, 0, "1.2.840.113549.2.5"),
    "HMACSHA256": (
        "HMAC-SHA-256",
        CryptoPrimitive.MAC,
        "256",
        256,
        1,
        "1.2.840.113549.2.9",
    ),
    "HMACSHA512": (
        "HMAC-SHA-512",
        CryptoPrimitive.MAC,
        "512",
        512,
        3,
        "1.2.840.113549.2.11",
    ),
    "RANDOM": ("PLI-BUILTIN-RANDOM", CryptoPrimitive.DRBG, None, None, None, None),
}


def _strip_comments_preserve_lines(text: str) -> str:
    return strip_comments(text, block=True)


def _load_include_text(
    member: str, include_paths: Sequence[Path], encoding: str
) -> tuple[Path, str] | None:
    for base in include_paths:
        if not base.is_dir():
            continue
        for name in (
            member,
            member.upper(),
            member.lower(),
            f"{member}.inc",
            f"{member.lower()}.inc",
            f"{member}.pli",
            f"{member.lower()}.pli",
        ):
            cand = base / name
            if cand.is_file():
                return cand, cand.read_text(encoding=encoding, errors="replace")
    return None


def _split_top_level_commas(body: str, base_offset: int) -> list[tuple[int, str]]:
    """Split a PL/I DCL body on top-level commas outside quotes and parens."""
    items: list[tuple[int, str]] = []
    depth = 0
    quote: str | None = None
    start = 0
    for idx, ch in enumerate(body):
        if quote is not None:
            if ch == quote:
                quote = None
            continue
        if ch in {"'", '"'}:
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        elif ch == "," and depth == 0:
            items.append((base_offset + start, body[start:idx]))
            start = idx + 1
    items.append((base_offset + start, body[start:]))
    return items


def _collect_dcls(
    cleaned: str,
    *,
    file_path: str,
    unit_name: str,
    findings: list[CryptoFinding],
) -> dict[str, str]:
    values: dict[str, str] = {}
    for stmt in _DCL_STMT_RE.finditer(cleaned):
        for item_offset, item_text in _split_top_level_commas(
            stmt.group(1), stmt.start(1)
        ):
            match = _DCL_ITEM_INIT_RE.match(item_text)
            if match is None:
                continue
            var_name = match.group(1).upper()
            lit_val = match.group(2)
            suffix = (match.group(3) or "").upper()
            is_hex = suffix == "X"
            line_no = newlines_before(cleaned, item_offset + match.start(1)) + 1
            values[var_name] = lit_val
            snippet = item_text.strip().splitlines()[0]

            if _KEY_LABEL_VAR_RE.search(var_name) and not is_hex and "." in lit_val:
                store = "PKDS" if "PKDS" in var_name else "CKDS"
                findings.append(
                    build_key_label_finding(
                        lit_val.strip(),
                        key_store=store,
                        file_path=file_path,
                        line_no=line_no,
                        language="pli",
                        unit_name=unit_name,
                        unit_type="pli-procedure",
                        symbol=var_name,
                        context_snippet=snippet,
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
                            language="pli",
                            unit_name=unit_name,
                            unit_type="pli-procedure",
                            context_snippet=snippet,
                        )
                    )
    return values


def _extract_call_tokens(
    args_str: str, values: dict[str, str]
) -> tuple[list[str], str | None]:
    tokens: list[str] = []
    cipher_spec: str | None = None
    for lit in re.findall(r"['\"]([^'\"]+)['\"]", args_str):
        tokens.extend(re.findall(r"[A-Z0-9-]+", lit.upper()))
    for ident in re.findall(r"\b([A-Z@#$][A-Z0-9@#$_]*)\b", args_str.upper()):
        val = values.get(ident)
        if val is None:
            continue
        if _CIPHER_VAR_RE.search(ident):
            cipher_spec = val.strip()
        else:
            tokens.extend(re.findall(r"[A-Z0-9-]+", val.upper()))
    return tokens, cipher_spec


def _scan_pli_detailed(  # noqa: PLR0913
    text: str,
    *,
    file_path: str,
    include_paths: Sequence[Path],
    encoding: str,
    ctx: ScanContext | None,
    registry: PluginRegistry | None,
) -> PluginScanResult:
    cleaned = _strip_comments_preserve_lines(text)
    masked = mask_literals(cleaned)
    proc_match = _PROC_RE.search(cleaned)
    unit_name = (
        proc_match.group(1).upper() if proc_match else Path(file_path).stem.upper()
    )

    findings: list[CryptoFinding] = []
    inc_values: dict[str, str] = {}
    for inc_match in _INCLUDE_RE.finditer(cleaned):
        loaded = _load_include_text(inc_match.group(1), include_paths, encoding)
        if loaded is not None:
            inc_path, inc_text = loaded
            inc_clean = _strip_comments_preserve_lines(inc_text)
            inc_values.update(
                _collect_dcls(
                    inc_clean,
                    file_path=str(inc_path),
                    unit_name=unit_name,
                    findings=findings,
                )
            )

    own_values = _collect_dcls(
        cleaned, file_path=file_path, unit_name=unit_name, findings=findings
    )
    values = {**inc_values, **own_values}

    for call_match in _CALL_RE.finditer(cleaned):
        target = call_match.group(1).upper()
        args_str = call_match.group(2) or ""
        line_no = newlines_before(cleaned, call_match.start()) + 1
        tokens, cipher_spec = _extract_call_tokens(args_str, values)
        snippet = call_match.group(0).strip().splitlines()[0]

        icsf = build_icsf_finding(
            target,
            file_path=file_path,
            line_no=line_no,
            language="pli",
            unit_name=unit_name,
            unit_type="pli-procedure",
            rule_tokens=tokens,
            context_snippet=snippet,
        )
        if icsf is not None:
            findings.append(icsf)
            continue

        gsk_racf = build_gsk_or_racf_finding(
            target,
            file_path=file_path,
            line_no=line_no,
            language="pli",
            unit_name=unit_name,
            unit_type="pli-procedure",
            cipher_spec_string=cipher_spec,
            context_snippet=snippet,
        )
        if gsk_racf is not None:
            findings.append(gsk_racf)

    for bi_match in _BUILTIN_RE.finditer(masked):
        fn = bi_match.group(1).upper()
        name, prim, pset, csec, qsec, oid = _BUILTIN_SPECS[fn]
        line_no = newlines_before(cleaned, bi_match.start()) + 1
        findings.append(
            CryptoFinding(
                asset_type=AssetType.ALGORITHM,
                name=name,
                primitive=prim,
                parameter_set_id=pset,
                classical_security_level=csec,
                nist_quantum_security_level=qsec,
                oid=oid,
                crypto_functions=("generate",) if fn == "RANDOM" else ("digest",),
                execution_environment=ExecutionEnvironment.SOFTWARE_PLAIN_RAM,
                unit_name=unit_name,
                unit_type="pli-procedure",
                language="pli",
                unresolved=(fn == "RANDOM"),
                properties=(
                    ("cbom:zos:language", "pli"),
                    ("cbom:zos:builtin", fn),
                ),
                file_path=file_path,
                line_numbers=(line_no,),
                symbols=(fn,),
                context_snippet=f"{fn}(...)",
            )
        )

    diagnostics: list[ParseDiagnostic] = []
    if registry is not None and ctx is not None:
        for exec_match in _EXEC_BLOCK_RE.finditer(masked):
            kind = f"exec-{exec_match.group(1).lower()}"
            start_line = newlines_before(cleaned, exec_match.start()) + 1
            end_line = newlines_before(cleaned, exec_match.end()) + 1
            block = EmbeddedBlock(
                block_kind=kind,
                text=cleaned[exec_match.start(2) : exec_match.end(2)],
                file_path=file_path,
                start_line=start_line,
                end_line=end_line,
                unit_name=unit_name,
                unit_type="pli-procedure",
                host_language="pli",
            )
            sub = registry.scan_embedded(block, ctx)
            findings.extend(sub.findings)
            diagnostics.extend(sub.diagnostics)

    return PluginScanResult(findings=tuple(findings), diagnostics=tuple(diagnostics))


def scan_pli_source(  # noqa: PLR0913
    text: str,
    *,
    file_path: str = "<memory>",
    include_paths: Sequence[Path] = (),
    encoding: str = "utf-8",
    ctx: ScanContext | None = None,
    registry: PluginRegistry | None = None,
) -> list[CryptoFinding]:
    """Scan Enterprise PL/I source text and return cryptographic findings."""
    return list(
        _scan_pli_detailed(
            text,
            file_path=file_path,
            include_paths=include_paths,
            encoding=encoding,
            ctx=ctx,
            registry=registry,
        ).findings
    )


class PliScannerPlugin:
    """Enterprise PL/I for z/OS cryptographic scanner plugin."""

    name: str = "pli"
    language: str = "pli"
    supported_extensions: frozenset[str] = frozenset({".pli", ".pl1", ".inc"})

    def sniff_confidence(self, path: Path, head_text: str) -> float:
        suffix = path.suffix.lower()
        if suffix in {".pli", ".pl1"}:
            return 0.95
        matches = _PLI_SNIFF_RE.findall(head_text)
        if len(matches) >= 2:  # noqa: PLR2004
            return 0.85
        if suffix == ".inc" and matches:
            return 0.75
        return 0.0

    def scan_file(self, ctx: ScanContext) -> PluginScanResult:
        return _scan_pli_detailed(
            ctx.text,
            file_path=str(ctx.file_path),
            include_paths=ctx.include_paths,
            encoding=ctx.encoding,
            ctx=ctx,
            registry=ctx.registry,
        )


__all__ = ["PliScannerPlugin", "scan_pli_source"]
