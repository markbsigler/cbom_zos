"""Minimal Viable Detector (MVD) for IBM CICS TS CSD, SIT, ciphers.xml, EXEC CICS."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Final
from xml.parsers import expat

from cbom_core.knowledge_base import parse_gsk_cipher_specs
from cbom_core.models import (
    AssetType,
    CryptoFinding,
    CryptoPrimitive,
    EmbeddedBlock,
    MaterialType,
    ParseDiagnostic,
)
from cbom_core.plugins import PluginScanResult, ScanContext
from cbom_core.textpos import newlines_before

_CICS_SNIFF_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:DEFINE\s+(?:TCPIPSERVICE|URIMAP|IPCONN)|"
    r"(?:MINTLSLEVEL|MAXTLSLEVEL|NISTSP800131A)\s*=)\b|"
    r"<ciphers\b",
    re.IGNORECASE,
)
_CSD_DEFINE_RE: Final[re.Pattern[str]] = re.compile(
    r"\bDEFINE\s+(TCPIPSERVICE|URIMAP|IPCONN)\s*\(\s*([A-Z0-9@#$_-]+)\s*\)"
    r"((?:(?!\bDEFINE\s+).)*)",
    re.IGNORECASE | re.DOTALL,
)
_CSD_PARAM_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(SSL|SCHEME|CIPHERS|CERTIFICATE|AUTHENTICATE)\s*\(\s*([^)]+)\s*\)",
    re.IGNORECASE,
)
_SIT_KV_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(KEYRING|MINTLSLEVEL|MAXTLSLEVEL|NISTSP800131A|ENCRYPTION)\s*=\s*"
    r"([A-Z0-9@#$_./-]+)",
    re.IGNORECASE,
)
_XML_CIPHER_RE: Final[re.Pattern[str]] = re.compile(
    r"<cipher>\s*([0-9A-Fa-f]{4})\s*</cipher>", re.IGNORECASE
)
_CIPHERS_ROOT_RE: Final[re.Pattern[str]] = re.compile(r"<ciphers\b", re.IGNORECASE)
_CIPHER_HEX_RE: Final[re.Pattern[str]] = re.compile(r"[0-9A-Fa-f]{4}")
_EXEC_WEB_OPEN_RE: Final[re.Pattern[str]] = re.compile(
    r"\bWEB\s+OPEN\b(.*)", re.IGNORECASE | re.DOTALL
)
_EXEC_VERIFY_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:VERIFY\s+(?:PASSWORD|PHRASE)|SIGNON)\b", re.IGNORECASE
)
_EXEC_CERT_RE: Final[re.Pattern[str]] = re.compile(
    r"\bEXTRACT\s+CERTIFICATE\b", re.IGNORECASE
)

_SIT_TLS_MAP: Final[dict[str, str]] = {
    "TLS10": "1.0",
    "TLS11": "1.1",
    "TLS12": "1.2",
    "TLS13": "1.3",
}


def _scan_csd_defines(
    text: str,
    *,
    file_path: str,
    unit_name: str,
    unit_type: str,
) -> list[CryptoFinding]:
    """Scan CICS CSD DEFINE TCPIPSERVICE/URIMAP/IPCONN definitions."""
    findings: list[CryptoFinding] = []
    for m in _CSD_DEFINE_RE.finditer(text):
        res_kind = m.group(1).upper()
        res_name = m.group(2).upper()
        body = m.group(3)
        line_no = newlines_before(text, m.start()) + 1
        params = {
            pm.group(1).upper(): pm.group(2).strip()
            for pm in _CSD_PARAM_RE.finditer(body)
        }
        snippet = f"DEFINE {res_kind}({res_name})"

        ssl_val = params.get("SSL", "").upper()
        scheme_val = params.get("SCHEME", "").upper()
        ciphers_val = params.get("CIPHERS", "")
        cert_val = params.get("CERTIFICATE", "")

        if ssl_val == "NO" or scheme_val == "HTTP":
            findings.append(
                CryptoFinding(
                    asset_type=AssetType.PROTOCOL,
                    name=f"CICS-{res_kind} Plaintext ({res_name})",
                    unit_name=res_name,
                    unit_type=f"cics-{res_kind.lower()}",
                    language="cics",
                    properties=(
                        ("cbom:zos:language", "cics"),
                        ("cbom:zos:provider", "CICS-TS"),
                        ("cbom:zos:plaintext-protocol", "true"),
                    ),
                    file_path=file_path,
                    line_numbers=(line_no,),
                    symbols=(res_kind, res_name),
                    context_snippet=snippet,
                )
            )
        elif ssl_val in {"YES", "CLIENTAUTH", "ATTLSAWARE"} or scheme_val == "HTTPS":
            parsed_suites = (
                parse_gsk_cipher_specs(ciphers_val, expanded=True)
                or parse_gsk_cipher_specs(ciphers_val, expanded=False)
                if re.fullmatch(r"[0-9A-Fa-f]{2,}", ciphers_val)
                else ()
            )
            props: list[tuple[str, str]] = [
                ("cbom:zos:language", "cics"),
                ("cbom:zos:provider", "CICS-TS"),
                ("cbom:zos:cics-resource", f"{res_kind}:{res_name}"),
            ]
            if ciphers_val and not parsed_suites:
                props.append(("cbom:zos:cipher-file", ciphers_val))
            findings.append(
                CryptoFinding(
                    asset_type=AssetType.PROTOCOL,
                    name=f"TLS (CICS {res_kind} {res_name})",
                    cipher_suites=parsed_suites,
                    unit_name=res_name,
                    unit_type=f"cics-{res_kind.lower()}",
                    language="cics",
                    properties=tuple(props),
                    file_path=file_path,
                    line_numbers=(line_no,),
                    symbols=(res_kind, res_name),
                    context_snippet=snippet,
                )
            )

        if cert_val:
            findings.append(
                CryptoFinding(
                    asset_type=AssetType.CERTIFICATE,
                    name=f"CICS-Certificate:{cert_val}",
                    material_type=MaterialType.CREDENTIAL,
                    material_id=cert_val,
                    secured_by_mechanism="RACF Keyring (CICS)",
                    unit_name=res_name or unit_name,
                    unit_type=f"cics-{res_kind.lower()}" if res_name else unit_type,
                    language="cics",
                    properties=(
                        ("cbom:zos:language", "cics"),
                        ("cbom:zos:provider", "CICS-TS"),
                    ),
                    file_path=file_path,
                    line_numbers=(line_no,),
                    symbols=(cert_val,),
                    context_snippet=f"CERTIFICATE({cert_val})",
                )
            )
    return findings


class _DoctypeRejectedError(Exception):
    """Raised to stop parsing XML that declares a DOCTYPE (entity expansion)."""


class _CipherCollector:
    """Expat handlers that collect ``(hex, line)`` for ``<cipher>`` elements."""

    def __init__(self) -> None:
        self.found: list[tuple[str, int]] = []
        self._buffer: list[str] | None = None
        self._line = 0
        self.parser = expat.ParserCreate()
        self.parser.StartDoctypeDeclHandler = self._reject_doctype
        self.parser.StartElementHandler = self._start
        self.parser.CharacterDataHandler = self._data
        self.parser.EndElementHandler = self._end

    @staticmethod
    def _is_cipher(name: str) -> bool:
        return name.rsplit(":", 1)[-1].lower() == "cipher"

    @staticmethod
    def _reject_doctype(*_args: object) -> None:
        raise _DoctypeRejectedError

    def _start(self, name: str, _attrs: dict[str, str]) -> None:
        if self._is_cipher(name):
            self._buffer, self._line = [], self.parser.CurrentLineNumber

    def _data(self, chunk: str) -> None:
        if self._buffer is not None:
            self._buffer.append(chunk)

    def _end(self, name: str) -> None:
        if self._buffer is None or not self._is_cipher(name):
            return
        value = "".join(self._buffer).strip()
        if _CIPHER_HEX_RE.fullmatch(value):
            self.found.append((value.upper(), self._line))
        self._buffer = None


def _xml_cipher_values(
    text: str, file_path: str
) -> tuple[list[tuple[str, int]], ParseDiagnostic | None]:
    """Return ``(hex, line)`` for each ``<cipher>`` element and any XML problem.

    Uses a real XML parser so namespaces, CDATA, entities and attributes are
    handled. If the document is not well-formed, the regex fallback keeps the
    findings that are recoverable and the problem is reported as a diagnostic.
    """
    collector = _CipherCollector()
    parser = collector.parser
    try:
        parser.Parse(text, True)
    except _DoctypeRejectedError:
        problem = "DOCTYPE declarations are not supported in ciphers XML"
    except expat.ExpatError as exc:
        problem = f"Malformed ciphers XML: {expat.ErrorString(exc.code)}"
    else:
        return collector.found, None
    recovered = [
        (m.group(1).upper(), newlines_before(text, m.start()) + 1)
        for m in _XML_CIPHER_RE.finditer(text)
    ]
    diagnostic = ParseDiagnostic(
        file_path=file_path,
        line=parser.ErrorLineNumber,
        column=parser.ErrorColumnNumber,
        message=problem,
    )
    return recovered, diagnostic


def _scan_sit_and_ciphers_xml(
    text: str,
    *,
    file_path: str,
    unit_name: str,
    unit_type: str,
    diagnostics: list[ParseDiagnostic],
) -> list[CryptoFinding]:
    """Scan CICS SIT parameters and ciphers.xml cipher suite files."""
    findings: list[CryptoFinding] = []
    for m in _SIT_KV_RE.finditer(text):
        key = m.group(1).upper()
        val = m.group(2).strip()
        line_no = newlines_before(text, m.start()) + 1
        snippet = m.group(0)
        if key == "KEYRING":
            findings.append(
                CryptoFinding(
                    asset_type=AssetType.CERTIFICATE,
                    name=f"RACF-Keyring:{val}",
                    material_type=MaterialType.CREDENTIAL,
                    material_id=val,
                    secured_by_mechanism="RACF Keyring (CICS SIT)",
                    unit_name=unit_name,
                    unit_type=unit_type,
                    language="cics",
                    properties=(
                        ("cbom:zos:language", "cics"),
                        ("cbom:zos:provider", "CICS-TS"),
                        ("cbom:zos:keyring", val),
                    ),
                    file_path=file_path,
                    line_numbers=(line_no,),
                    symbols=(key, val),
                    context_snippet=snippet,
                )
            )
        elif key in {"MINTLSLEVEL", "MAXTLSLEVEL"}:
            ver = _SIT_TLS_MAP.get(val.upper(), val)
            findings.append(
                CryptoFinding(
                    asset_type=AssetType.PROTOCOL,
                    name=f"CICS SIT {key} ({val})",
                    protocol_version=ver,
                    unit_name=unit_name,
                    unit_type=unit_type,
                    language="cics",
                    properties=(
                        ("cbom:zos:language", "cics"),
                        ("cbom:zos:provider", "CICS-TS"),
                    ),
                    file_path=file_path,
                    line_numbers=(line_no,),
                    symbols=(key, val),
                    context_snippet=snippet,
                )
            )
        elif key == "ENCRYPTION" and val.upper() == "WEAK":
            findings.append(
                CryptoFinding(
                    asset_type=AssetType.PROTOCOL,
                    name="CICS SIT ENCRYPTION=WEAK (DES/RC4)",
                    protocol_version="1.0",
                    unit_name=unit_name,
                    unit_type=unit_type,
                    language="cics",
                    properties=(
                        ("cbom:zos:language", "cics"),
                        ("cbom:zos:provider", "CICS-TS"),
                    ),
                    file_path=file_path,
                    line_numbers=(line_no,),
                    symbols=(key, val),
                    context_snippet=snippet,
                )
            )

    ciphers: list[tuple[str, int]] = []
    if _CIPHERS_ROOT_RE.search(text):
        ciphers, problem = _xml_cipher_values(text, file_path)
        if problem:
            diagnostics.append(problem)
    if ciphers:
        xml_hex = [value for value, _ in ciphers]
        line_no = ciphers[0][1]
        suites = parse_gsk_cipher_specs("".join(xml_hex), expanded=True)
        findings.append(
            CryptoFinding(
                asset_type=AssetType.PROTOCOL,
                name=f"CICS ciphers.xml ({Path(file_path).name})",
                cipher_suites=suites,
                unit_name=unit_name,
                unit_type="cics-ciphers",
                language="cics",
                properties=(
                    ("cbom:zos:language", "cics"),
                    ("cbom:zos:provider", "CICS-TS"),
                ),
                file_path=file_path,
                line_numbers=(line_no,),
                symbols=tuple(xml_hex[:6]),
                context_snippet=f"<ciphers> ({len(xml_hex)} suites)",
            )
        )
    return findings


_XML_COMMENT_RE: Final[re.Pattern[str]] = re.compile(r"<!--.*?-->", re.DOTALL)


def _strip_cics_comments(text: str) -> str:
    """Strip XML comments and column-1 `*` lines while preserving line numbers."""
    without_xml = _XML_COMMENT_RE.sub(
        lambda m: "\n" * m.group(0).count("\n"),
        text,
    )
    return "\n".join(
        "" if ln.startswith("*") else ln for ln in without_xml.splitlines()
    )


def _scan_cics_detailed(
    text: str, *, file_path: str
) -> tuple[list[CryptoFinding], list[ParseDiagnostic]]:
    diagnostics: list[ParseDiagnostic] = []
    cleaned = _strip_cics_comments(text)
    unit_name = Path(file_path).stem.upper()
    unit_type = "cics-config"
    findings = _scan_csd_defines(
        cleaned, file_path=file_path, unit_name=unit_name, unit_type=unit_type
    )
    findings.extend(
        _scan_sit_and_ciphers_xml(
            cleaned,
            file_path=file_path,
            unit_name=unit_name,
            unit_type=unit_type,
            diagnostics=diagnostics,
        )
    )
    return findings, diagnostics


def scan_cics_source(
    text: str,
    *,
    file_path: str = "<memory>",
) -> list[CryptoFinding]:
    """Scan standalone CICS CSD, SIT, or ciphers.xml configuration."""
    return _scan_cics_detailed(text, file_path=file_path)[0]


def scan_cics_exec(
    text: str,
    *,
    file_path: str,
    start_line: int = 1,
    unit_name: str | None = None,
    unit_type: str | None = None,
) -> list[CryptoFinding]:
    """Scan an embedded EXEC CICS block from COBOL, PL/I, or HLASM."""
    resolved_unit = unit_name or Path(file_path).stem.upper()
    resolved_type = unit_type or "cics-exec"
    findings: list[CryptoFinding] = []
    snippet = " ".join(text.strip().split())[:120]

    web_m = _EXEC_WEB_OPEN_RE.search(text)
    if web_m is not None:
        args = web_m.group(1)
        params = {
            pm.group(1).upper(): pm.group(2).strip()
            for pm in _CSD_PARAM_RE.finditer(args)
        }
        scheme = params.get("SCHEME", "").upper()
        ciphers = params.get("CIPHERS", "")
        if scheme == "HTTP":
            findings.append(
                CryptoFinding(
                    asset_type=AssetType.PROTOCOL,
                    name="HTTP (EXEC CICS WEB OPEN Plaintext)",
                    unit_name=resolved_unit,
                    unit_type=resolved_type,
                    language="cics",
                    properties=(
                        ("cbom:zos:language", "cics"),
                        ("cbom:zos:provider", "CICS-TS"),
                        ("cbom:zos:plaintext-protocol", "true"),
                    ),
                    file_path=file_path,
                    line_numbers=(start_line,),
                    symbols=("WEB OPEN",),
                    context_snippet=snippet,
                )
            )
        elif scheme == "HTTPS" or ciphers:
            suites = (
                parse_gsk_cipher_specs(ciphers, expanded=True)
                or parse_gsk_cipher_specs(ciphers, expanded=False)
                if re.fullmatch(r"[0-9A-Fa-f]{2,}", ciphers)
                else ()
            )
            findings.append(
                CryptoFinding(
                    asset_type=AssetType.PROTOCOL,
                    name="HTTPS (EXEC CICS WEB OPEN)",
                    cipher_suites=suites,
                    unit_name=resolved_unit,
                    unit_type=resolved_type,
                    language="cics",
                    properties=(
                        ("cbom:zos:language", "cics"),
                        ("cbom:zos:provider", "CICS-TS"),
                    ),
                    file_path=file_path,
                    line_numbers=(start_line,),
                    symbols=("WEB OPEN",),
                    context_snippet=snippet,
                )
            )

    if _EXEC_VERIFY_RE.search(text):
        findings.append(
            CryptoFinding(
                asset_type=AssetType.ALGORITHM,
                name="CICS-RACF-Auth (EXEC CICS VERIFY)",
                primitive=CryptoPrimitive.OTHER,
                crypto_functions=("verify",),
                unit_name=resolved_unit,
                unit_type=resolved_type,
                language="cics",
                properties=(
                    ("cbom:zos:language", "cics"),
                    ("cbom:zos:provider", "CICS-TS"),
                ),
                file_path=file_path,
                line_numbers=(start_line,),
                symbols=("VERIFY",),
                context_snippet=snippet,
            )
        )

    if _EXEC_CERT_RE.search(text):
        findings.append(
            CryptoFinding(
                asset_type=AssetType.CERTIFICATE,
                name="CICS-Client-Certificate (EXTRACT CERTIFICATE)",
                material_type=MaterialType.CREDENTIAL,
                unit_name=resolved_unit,
                unit_type=resolved_type,
                language="cics",
                properties=(
                    ("cbom:zos:language", "cics"),
                    ("cbom:zos:provider", "CICS-TS"),
                ),
                file_path=file_path,
                line_numbers=(start_line,),
                symbols=("EXTRACT CERTIFICATE",),
                context_snippet=snippet,
            )
        )

    return findings


class CicsScannerPlugin:
    """ScannerPlugin and EmbeddedBlockScanner for IBM CICS TS."""

    name: str = "cics"
    language: str = "cics"
    supported_extensions: frozenset[str] = frozenset({".csd", ".sit", ".xml"})
    block_kinds: frozenset[str] = frozenset({"exec-cics"})

    def sniff_confidence(self, path: Path, head_text: str) -> float:
        suffix = path.suffix.lower()
        if suffix in {".csd", ".sit"}:
            return 0.95
        if suffix == ".xml" and "<ciphers" in head_text.lower():
            return 0.95
        if _CICS_SNIFF_RE.search(head_text):
            return 0.85
        return 0.0

    def scan_file(self, ctx: ScanContext) -> PluginScanResult:
        findings, diagnostics = _scan_cics_detailed(
            ctx.text, file_path=str(ctx.file_path)
        )
        return PluginScanResult(
            findings=tuple(findings), diagnostics=tuple(diagnostics)
        )

    def scan_block(
        self,
        block: EmbeddedBlock,
        ctx: ScanContext,  # noqa: ARG002
    ) -> PluginScanResult:
        findings = scan_cics_exec(
            block.text,
            file_path=block.file_path,
            start_line=block.start_line,
            unit_name=block.unit_name,
            unit_type=block.unit_type,
        )
        return PluginScanResult(findings=tuple(findings))
