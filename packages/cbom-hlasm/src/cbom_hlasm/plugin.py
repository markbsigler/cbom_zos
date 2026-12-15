"""ScannerPlugin entry point integrating cbom-hlasm into cbom-zos."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Final

from cbom_core.models import CryptoFinding, ParseDiagnostic
from cbom_core.plugins import PluginScanResult, ScanContext

from .normalizer import SourceFormat
from .scanner import _scan_source_detailed

_HLASM_SNIFF_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:^\s*[A-Z@#$][A-Z0-9@#$]*\s+(?:CSECT|RSECT|DSECT|START|MACRO)\b|"
    r"\b(?:USING|DROP|BALR|BASR|STM|LM|LA|LHI|CSNB[A-Z0-9]{2,4}|"
    r"CSFP[A-Z0-9]{2,4}|HIGH\s+LEVEL\s+ASSEMBLER)\b)",
    re.IGNORECASE | re.MULTILINE,
)

_FORMAT_MAP: Final[dict[str, SourceFormat]] = {
    "auto": SourceFormat.AUTO,
    "fixed": SourceFormat.FIXED,
    "free": SourceFormat.FREE,
    "listing": SourceFormat.LISTING,
}


class HLASMScannerPlugin:
    """ANTLR4-based IBM HLASM cryptographic scanner plugin for cbom-zos."""

    name: str = "hlasm"
    language: str = "hlasm"
    supported_extensions: frozenset[str] = frozenset(
        {".asm", ".hlasm", ".s", ".mac", ".cpy", ".lst", ".sysprint"}
    )

    def sniff_confidence(self, path: Path, head_text: str) -> float:
        suffix = path.suffix.lower()
        if suffix in {".asm", ".hlasm", ".lst", ".sysprint"}:
            return 0.95
        if suffix in {".s", ".mac"}:
            return 0.85
        matches = _HLASM_SNIFF_RE.findall(head_text)
        if len(matches) >= 2:  # noqa: PLR2004
            return 0.8
        if len(matches) == 1 and suffix == ".cpy":
            return 0.65
        return 0.0

    def scan_file(self, ctx: ScanContext) -> PluginScanResult:
        src_fmt = _FORMAT_MAP.get(ctx.source_format.lower(), SourceFormat.AUTO)
        own_findings, parse_diags, copy_results = _scan_source_detailed(
            ctx.text,
            file_path=str(ctx.file_path),
            source_format=src_fmt,
            copybook_paths=ctx.include_paths,
            encoding=ctx.encoding,
            config=ctx.config,
        )
        all_findings: list[CryptoFinding] = []
        all_diags: list[ParseDiagnostic] = []
        for _, cb_findings, cb_diags in copy_results:
            all_findings.extend(cb_findings)
            all_diags.extend(cb_diags)
        all_findings.extend(own_findings)
        all_diags.extend(parse_diags)
        return PluginScanResult(
            findings=tuple(all_findings),
            diagnostics=tuple(all_diags),
        )


__all__ = ["HLASMScannerPlugin"]
