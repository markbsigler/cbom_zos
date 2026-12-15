"""Minimal Viable Detector (MVD) for IBM IMS Connect, DBDGEN, and EXEC DLI."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Final

from cbom_core.knowledge_base import GSK_TLS_VERSION_TOKENS, parse_gsk_cipher_specs
from cbom_core.models import (
    AssetType,
    CryptoFinding,
    CryptoPrimitive,
    EmbeddedBlock,
    MaterialType,
)
from cbom_core.plugins import PluginScanResult, ScanContext
from cbom_core.textpos import newlines_before
from cbom_core.zos_catalog_helpers import build_key_label_finding

_IMS_SNIFF_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:HWS\s*=\s*\(|TCPIP\s*=\s*\(|SSLPORT\s*=|SSLENVAR\s*=|"
    r"DBD\s+NAME=|SEGM\s+NAME=|DBDGEN)\b",
    re.IGNORECASE,
)
_HWS_ID_RE: Final[re.Pattern[str]] = re.compile(
    r"\bHWS\s*=\s*\([^)]*\bID\s*=\s*([A-Z0-9@#$]+)", re.IGNORECASE
)
_DBD_NAME_RE: Final[re.Pattern[str]] = re.compile(
    r"\bDBD\s+NAME\s*=\s*([A-Z0-9@#$]+)", re.IGNORECASE
)
_SSLPORT_RE: Final[re.Pattern[str]] = re.compile(
    r"\bSSLPORT\s*=\s*\(?([^)\n]+)\)?", re.IGNORECASE
)
_PLAIN_PORT_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<!SSL)\bPORT\s*=\s*\(?([^)\n]+)\)?", re.IGNORECASE
)
_SSLENVAR_RE: Final[re.Pattern[str]] = re.compile(
    r"\bSSLENVAR\s*=\s*([A-Z0-9@#$_.-]+)", re.IGNORECASE
)
_GSK_CIPHER_KV_RE: Final[re.Pattern[str]] = re.compile(
    r"\bGSK_V3_CIPHER_SPECS(?:_EXPANDED)?\s*=\s*['\"]?([0-9A-Fa-f]+)['\"]?",
    re.IGNORECASE,
)
_GSK_TLS_KV_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(GSK_PROTOCOL_(?:SSLV2|SSLV3|TLSV1(?:_[123])?))\s*=\s*(ON|1|TRUE)\b",
    re.IGNORECASE,
)
_GSK_KEYRING_KV_RE: Final[re.Pattern[str]] = re.compile(
    r"\bGSK_KEYRING_FILE\s*=\s*['\"]?([^\s'\"]+)['\"]?", re.IGNORECASE
)
_EXIT_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:EXIT|COMPRTN)\s*=\s*\(?\s*([A-Z0-9@#$]+)", re.IGNORECASE
)
_CRYPTO_EXIT_HINT_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:DFSCMPX0|ENCR|CRYPT|AES|DES|ICSF|CIPH|SEC)", re.IGNORECASE
)
_KEYLABEL_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:KEYLABEL|DSKEYLBL)\s*=\s*['\"]?([A-Z0-9@#$._-]+)['\"]?",
    re.IGNORECASE,
)
_DLI_SEG_RE: Final[re.Pattern[str]] = re.compile(
    r"\bSEGMENT\s*\(\s*([A-Z0-9@#$_-]+)\s*\)", re.IGNORECASE
)
_SENSITIVE_SEG_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:KEY|CRYPT|ENCR|SEC|TOKEN|CERT|PASS|PIN|SSN)", re.IGNORECASE
)


def _strip_ims_comments(text: str) -> str:
    """Blank column-1 `*` and `#` comment lines while preserving line numbers."""
    return "\n".join(
        "" if ln.startswith(("*", "#")) else ln for ln in text.splitlines()
    )


def _scan_ims_hwscfg(
    text: str,
    *,
    file_path: str,
    unit_name: str,
    unit_type: str,
) -> list[CryptoFinding]:
    """Scan IMS Connect HWSCFG and SSLENVAR TLS settings."""
    findings: list[CryptoFinding] = []

    for m in _SSLPORT_RE.finditer(text):
        line_no = newlines_before(text, m.start()) + 1
        findings.append(
            CryptoFinding(
                asset_type=AssetType.PROTOCOL,
                name="TLS (IMS Connect SSLPORT)",
                unit_name=unit_name,
                unit_type=unit_type,
                language="ims",
                properties=(
                    ("cbom:zos:language", "ims"),
                    ("cbom:zos:provider", "IMS-Connect"),
                    ("cbom:zos:sslport", m.group(1).strip()),
                ),
                file_path=file_path,
                line_numbers=(line_no,),
                symbols=("SSLPORT",),
                context_snippet=m.group(0).strip(),
            )
        )

    for m in _PLAIN_PORT_RE.finditer(text):
        line_no = newlines_before(text, m.start()) + 1
        findings.append(
            CryptoFinding(
                asset_type=AssetType.PROTOCOL,
                name="IMS Connect Plaintext TCP PORT",
                unit_name=unit_name,
                unit_type=unit_type,
                language="ims",
                properties=(
                    ("cbom:zos:language", "ims"),
                    ("cbom:zos:provider", "IMS-Connect"),
                    ("cbom:zos:plaintext-protocol", "true"),
                ),
                file_path=file_path,
                line_numbers=(line_no,),
                symbols=("PORT",),
                context_snippet=m.group(0).strip(),
            )
        )

    for m in _SSLENVAR_RE.finditer(text):
        line_no = newlines_before(text, m.start()) + 1
        member = m.group(1)
        findings.append(
            CryptoFinding(
                asset_type=AssetType.PROTOCOL,
                name=f"IMS Connect SSLENVAR ({member})",
                unit_name=unit_name,
                unit_type=unit_type,
                language="ims",
                properties=(
                    ("cbom:zos:language", "ims"),
                    ("cbom:zos:provider", "IMS-Connect"),
                    ("cbom:zos:sslenvar-member", member),
                ),
                file_path=file_path,
                line_numbers=(line_no,),
                symbols=("SSLENVAR", member),
                context_snippet=m.group(0).strip(),
            )
        )

    for m in _GSK_CIPHER_KV_RE.finditer(text):
        line_no = newlines_before(text, m.start()) + 1
        suites = parse_gsk_cipher_specs(
            m.group(1), expanded=True
        ) or parse_gsk_cipher_specs(m.group(1), expanded=False)
        findings.append(
            CryptoFinding(
                asset_type=AssetType.PROTOCOL,
                name="IMS Connect GSK Cipher Suites",
                cipher_suites=suites,
                unit_name=unit_name,
                unit_type=unit_type,
                language="ims",
                properties=(
                    ("cbom:zos:language", "ims"),
                    ("cbom:zos:provider", "IMS-Connect"),
                ),
                file_path=file_path,
                line_numbers=(line_no,),
                symbols=("GSK_V3_CIPHER_SPECS",),
                context_snippet=m.group(0).strip(),
            )
        )

    for m in _GSK_TLS_KV_RE.finditer(text):
        tok = m.group(1).upper()
        ver = GSK_TLS_VERSION_TOKENS.get(tok)
        if ver is None:
            continue
        line_no = newlines_before(text, m.start()) + 1
        findings.append(
            CryptoFinding(
                asset_type=AssetType.PROTOCOL,
                name=f"IMS Connect TLS ({tok})",
                protocol_version=ver,
                unit_name=unit_name,
                unit_type=unit_type,
                language="ims",
                properties=(
                    ("cbom:zos:language", "ims"),
                    ("cbom:zos:provider", "IMS-Connect"),
                ),
                file_path=file_path,
                line_numbers=(line_no,),
                symbols=(tok,),
                context_snippet=m.group(0).strip(),
            )
        )

    for m in _GSK_KEYRING_KV_RE.finditer(text):
        ring = m.group(1)
        line_no = newlines_before(text, m.start()) + 1
        findings.append(
            CryptoFinding(
                asset_type=AssetType.CERTIFICATE,
                name=f"RACF-Keyring:{ring}",
                material_type=MaterialType.CREDENTIAL,
                material_id=ring,
                secured_by_mechanism="RACF Keyring (IMS Connect)",
                unit_name=unit_name,
                unit_type=unit_type,
                language="ims",
                properties=(
                    ("cbom:zos:language", "ims"),
                    ("cbom:zos:provider", "IMS-Connect"),
                    ("cbom:zos:keyring", ring),
                ),
                file_path=file_path,
                line_numbers=(line_no,),
                symbols=("GSK_KEYRING_FILE", ring),
                context_snippet=m.group(0).strip(),
            )
        )
    return findings


def scan_ims_source(
    text: str,
    *,
    file_path: str = "<memory>",
) -> list[CryptoFinding]:
    """Scan standalone IMS Connect HWSCFG, SSLENVAR, or DBDGEN files."""
    cleaned = _strip_ims_comments(text)
    hws_m = _HWS_ID_RE.search(cleaned)
    dbd_m = _DBD_NAME_RE.search(cleaned)
    if dbd_m is not None:
        unit_name = dbd_m.group(1).upper()
        unit_type = "ims-dbd"
    elif hws_m is not None:
        unit_name = hws_m.group(1).upper()
        unit_type = "ims-connect"
    else:
        unit_name = Path(file_path).stem.upper()
        unit_type = "ims-config"

    findings = _scan_ims_hwscfg(
        cleaned, file_path=file_path, unit_name=unit_name, unit_type=unit_type
    )

    for m in _EXIT_RE.finditer(cleaned):
        exit_name = m.group(1).upper()
        if _CRYPTO_EXIT_HINT_RE.search(exit_name):
            line_no = newlines_before(cleaned, m.start()) + 1
            findings.append(
                CryptoFinding(
                    asset_type=AssetType.ALGORITHM,
                    name=f"IMS-Segment-Crypto-Exit ({exit_name})",
                    primitive=CryptoPrimitive.OTHER,
                    crypto_functions=("encrypt", "decrypt"),
                    unit_name=unit_name,
                    unit_type=unit_type,
                    language="ims",
                    properties=(
                        ("cbom:zos:language", "ims"),
                        ("cbom:zos:provider", "IMS-DB"),
                        ("cbom:zos:exit", exit_name),
                    ),
                    file_path=file_path,
                    line_numbers=(line_no,),
                    symbols=(exit_name,),
                    context_snippet=m.group(0).strip(),
                )
            )

    for m in _KEYLABEL_RE.finditer(cleaned):
        line_no = newlines_before(cleaned, m.start()) + 1
        findings.append(
            build_key_label_finding(
                m.group(1).upper(),
                key_store="CKDS",
                file_path=file_path,
                line_no=line_no,
                language="ims",
                unit_name=unit_name,
                unit_type=unit_type,
                symbol="KEYLABEL",
                context_snippet=m.group(0).strip(),
            )
        )

    return findings


def scan_ims_dli(
    text: str,
    *,
    file_path: str,
    start_line: int = 1,
    unit_name: str | None = None,
    unit_type: str | None = None,
) -> list[CryptoFinding]:
    """Scan an embedded EXEC DLI block for crypto/sensitive segment access."""
    resolved_unit = unit_name or Path(file_path).stem.upper()
    resolved_type = unit_type or "ims-dli"
    findings: list[CryptoFinding] = []
    snippet = " ".join(text.strip().split())[:120]

    for m in _DLI_SEG_RE.finditer(text):
        seg = m.group(1).upper()
        if _SENSITIVE_SEG_RE.search(seg):
            findings.append(
                CryptoFinding(
                    asset_type=AssetType.RELATED_CRYPTO_MATERIAL,
                    name=f"IMS-DLI-Protected-Segment ({seg})",
                    material_type=MaterialType.OTHER,
                    material_id=seg,
                    unit_name=resolved_unit,
                    unit_type=resolved_type,
                    language="ims",
                    properties=(
                        ("cbom:zos:language", "ims"),
                        ("cbom:zos:provider", "IMS-DB"),
                        ("cbom:zos:segment", seg),
                    ),
                    file_path=file_path,
                    line_numbers=(start_line,),
                    symbols=(seg,),
                    context_snippet=snippet,
                )
            )
    return findings


class ImsScannerPlugin:
    """ScannerPlugin and EmbeddedBlockScanner for IBM IMS Connect & IMS DB."""

    name: str = "ims"
    language: str = "ims"
    supported_extensions: frozenset[str] = frozenset({".ims", ".dbd", ".hwscfg"})
    block_kinds: frozenset[str] = frozenset({"exec-dli"})

    def sniff_confidence(self, path: Path, head_text: str) -> float:
        if path.suffix.lower() in self.supported_extensions:
            return 0.95
        if _IMS_SNIFF_RE.search(head_text):
            return 0.85
        return 0.0

    def scan_file(self, ctx: ScanContext) -> PluginScanResult:
        findings = scan_ims_source(ctx.text, file_path=str(ctx.file_path))
        return PluginScanResult(findings=tuple(findings))

    def scan_block(
        self,
        block: EmbeddedBlock,
        ctx: ScanContext,  # noqa: ARG002
    ) -> PluginScanResult:
        findings = scan_ims_dli(
            block.text,
            file_path=block.file_path,
            start_line=block.start_line,
            unit_name=block.unit_name,
            unit_type=block.unit_type,
        )
        return PluginScanResult(findings=tuple(findings))
