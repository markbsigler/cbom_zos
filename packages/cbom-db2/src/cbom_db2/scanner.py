"""Minimal Viable Detector (MVD) for IBM Db2 for z/OS SQL/DDL and EXEC SQL."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Final

from cbom_core.models import (
    AssetType,
    CipherMode,
    CryptoFinding,
    CryptoPrimitive,
    EmbeddedBlock,
    ExecutionEnvironment,
)
from cbom_core.plugins import PluginScanResult, ScanContext
from cbom_core.textmask import mask_literals, strip_comments
from cbom_core.textpos import newlines_before
from cbom_core.zos_catalog_helpers import (
    build_hardcoded_material_finding,
    build_key_label_finding,
)

_DB2_SNIFF_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:CREATE\s+(?:STOGROUP|TABLESPACE|TABLE)|ENCRYPT_(?:TDES|AES|DATAKEY)|"
    r"DECRYPT_(?:CHAR|BIN|DB|BIT)|SET\s+ENCRYPTION\s+PASSWORD|KEY\s+LABEL)\b",
    re.IGNORECASE,
)
_ENCRYPT_FUNC_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(ENCRYPT_TDES|ENCRYPT_AES|ENCRYPT_DATAKEY|"
    r"DECRYPT_CHAR|DECRYPT_BIN|DECRYPT_DB|DECRYPT_BIT)\s*\(",
    re.IGNORECASE,
)
_HASH_NAMED_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(HASH_MD5|HASH_SHA1|HASH_SHA256|HASH_SHA512)\s*\(", re.IGNORECASE
)
_HASH_CALL_RE: Final[re.Pattern[str]] = re.compile(r"\bHASH\s*\(", re.IGNORECASE)
_HASH_ALGORITHM_ARG_RE: Final[re.Pattern[str]] = re.compile(r"\s*([0-3])\s*")
_KEY_LABEL_RE: Final[re.Pattern[str]] = re.compile(
    r"\bKEY\s+LABEL\s+['\"]?([A-Z0-9@#$._-]+)['\"]?", re.IGNORECASE
)
_SET_ENC_PWD_RE: Final[re.Pattern[str]] = re.compile(
    r"\bSET\s+ENCRYPTION\s+PASSWORD\s*=\s*'([^']+)'", re.IGNORECASE
)

_HashEntry = tuple[str, str, int, int, str]
_HASH_SPECS: Final[dict[str, _HashEntry]] = {
    "0": ("MD5", "128", 64, 0, "1.2.840.113549.2.5"),
    "1": ("SHA-1", "160", 80, 0, "1.3.14.3.2.26"),
    "2": ("SHA-256", "256", 128, 2, "2.16.840.1.101.3.4.2.1"),
    "3": ("SHA-512", "512", 256, 5, "2.16.840.1.101.3.4.2.3"),
    "HASH_MD5": ("MD5", "128", 64, 0, "1.2.840.113549.2.5"),
    "HASH_SHA1": ("SHA-1", "160", 80, 0, "1.3.14.3.2.26"),
    "HASH_SHA256": ("SHA-256", "256", 128, 2, "2.16.840.1.101.3.4.2.1"),
    "HASH_SHA512": ("SHA-512", "512", 256, 5, "2.16.840.1.101.3.4.2.3"),
}


def _hash_algorithm_arg(masked: str, open_paren: int) -> str | None:
    """Return the numeric algorithm of ``HASH(expr, n)`` or ``None``.

    ``masked`` has literals blanked, so only real parentheses and commas count.
    The first argument may be any expression, including nested calls.
    """
    depth = 0
    comma = -1
    for pos in range(open_paren, len(masked)):
        char = masked[pos]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                if comma < 0:
                    return None
                arg = _HASH_ALGORITHM_ARG_RE.fullmatch(masked, comma + 1, pos)
                return arg.group(1) if arg else None
        elif char == "," and depth == 1:
            if comma >= 0:
                return None
            comma = pos
    return None


def _line_snippet(text: str, pos: int) -> str:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    if end == -1:
        end = len(text)
    return text[start:end].strip()


def _build_encrypt_finding(  # noqa: PLR0913
    func: str,
    *,
    file_path: str,
    line_no: int,
    unit_name: str,
    unit_type: str,
    snippet: str,
) -> CryptoFinding:
    upper = func.upper()
    if upper == "ENCRYPT_TDES":
        return CryptoFinding(
            asset_type=AssetType.ALGORITHM,
            name="3DES-CBC (Db2 ENCRYPT_TDES)",
            primitive=CryptoPrimitive.BLOCK_CIPHER,
            mode=CipherMode.CBC,
            parameter_set_id="168",
            classical_security_level=112,
            nist_quantum_security_level=0,
            oid="1.2.840.113549.3.7",
            crypto_functions=("encrypt",),
            execution_environment=ExecutionEnvironment.HARDWARE,
            unit_name=unit_name,
            unit_type=unit_type,
            language="db2",
            properties=(
                ("cbom:zos:language", "db2"),
                ("cbom:zos:provider", "Db2"),
                ("cbom:zos:function", upper),
            ),
            file_path=file_path,
            line_numbers=(line_no,),
            symbols=(upper,),
            context_snippet=snippet,
        )
    if upper in {"ENCRYPT_AES", "ENCRYPT_DATAKEY"}:
        return CryptoFinding(
            asset_type=AssetType.ALGORITHM,
            name=f"AES-256 (Db2 {upper})",
            primitive=CryptoPrimitive.BLOCK_CIPHER,
            mode=CipherMode.CBC,
            parameter_set_id="256",
            classical_security_level=256,
            nist_quantum_security_level=1,
            oid="2.16.840.1.101.3.4.1.42",
            crypto_functions=("encrypt",),
            execution_environment=ExecutionEnvironment.HARDWARE,
            unit_name=unit_name,
            unit_type=unit_type,
            language="db2",
            properties=(
                ("cbom:zos:language", "db2"),
                ("cbom:zos:provider", "Db2"),
                ("cbom:zos:function", upper),
            ),
            file_path=file_path,
            line_numbers=(line_no,),
            symbols=(upper,),
            context_snippet=snippet,
        )
    return CryptoFinding(
        asset_type=AssetType.ALGORITHM,
        name=f"Db2-DECRYPT ({upper})",
        primitive=CryptoPrimitive.BLOCK_CIPHER,
        crypto_functions=("decrypt",),
        execution_environment=ExecutionEnvironment.HARDWARE,
        unit_name=unit_name,
        unit_type=unit_type,
        language="db2",
        properties=(
            ("cbom:zos:language", "db2"),
            ("cbom:zos:provider", "Db2"),
            ("cbom:zos:function", upper),
        ),
        file_path=file_path,
        line_numbers=(line_no,),
        symbols=(upper,),
        context_snippet=snippet,
    )


def scan_db2_sql(
    text: str,
    *,
    file_path: str = "<memory>",
    start_line: int = 1,
    unit_name: str | None = None,
    unit_type: str | None = None,
) -> list[CryptoFinding]:
    """Scan IBM Db2 for z/OS SQL/DDL or embedded EXEC SQL text."""
    cleaned = strip_comments(text, block=True, line_marker="--")
    masked = mask_literals(cleaned)
    resolved_unit = unit_name or Path(file_path).stem.upper()
    resolved_type = unit_type or "db2-ddl"
    findings: list[CryptoFinding] = []

    for m in _ENCRYPT_FUNC_RE.finditer(masked):
        line_no = start_line + newlines_before(cleaned, m.start())
        findings.append(
            _build_encrypt_finding(
                m.group(1),
                file_path=file_path,
                line_no=line_no,
                unit_name=resolved_unit,
                unit_type=resolved_type,
                snippet=_line_snippet(cleaned, m.start()),
            )
        )

    for m in _HASH_NAMED_RE.finditer(masked):
        key = m.group(1).upper()
        alg, param, csec, qsec, oid = _HASH_SPECS[key]
        line_no = start_line + newlines_before(cleaned, m.start())
        findings.append(
            CryptoFinding(
                asset_type=AssetType.ALGORITHM,
                name=f"{alg} (Db2 {key})",
                primitive=CryptoPrimitive.HASH,
                parameter_set_id=param,
                classical_security_level=csec,
                nist_quantum_security_level=qsec,
                oid=oid,
                crypto_functions=("digest",),
                execution_environment=ExecutionEnvironment.HARDWARE,
                unit_name=resolved_unit,
                unit_type=resolved_type,
                language="db2",
                properties=(
                    ("cbom:zos:language", "db2"),
                    ("cbom:zos:provider", "Db2"),
                    ("cbom:zos:function", key),
                ),
                file_path=file_path,
                line_numbers=(line_no,),
                symbols=(key,),
                context_snippet=_line_snippet(cleaned, m.start()),
            )
        )

    for m in _HASH_CALL_RE.finditer(masked):
        algorithm = _hash_algorithm_arg(masked, m.end() - 1)
        if algorithm is None:
            continue
        alg, param, csec, qsec, oid = _HASH_SPECS[algorithm]
        line_no = start_line + newlines_before(cleaned, m.start())
        findings.append(
            CryptoFinding(
                asset_type=AssetType.ALGORITHM,
                name=f"{alg} (Db2 HASH)",
                primitive=CryptoPrimitive.HASH,
                parameter_set_id=param,
                classical_security_level=csec,
                nist_quantum_security_level=qsec,
                oid=oid,
                crypto_functions=("digest",),
                execution_environment=ExecutionEnvironment.HARDWARE,
                unit_name=resolved_unit,
                unit_type=resolved_type,
                language="db2",
                properties=(
                    ("cbom:zos:language", "db2"),
                    ("cbom:zos:provider", "Db2"),
                    ("cbom:zos:function", "HASH"),
                ),
                file_path=file_path,
                line_numbers=(line_no,),
                symbols=("HASH",),
                context_snippet=_line_snippet(cleaned, m.start()),
            )
        )

    for m in _KEY_LABEL_RE.finditer(cleaned):
        line_no = start_line + newlines_before(cleaned, m.start())
        findings.append(
            build_key_label_finding(
                m.group(1).upper(),
                key_store="CKDS",
                file_path=file_path,
                line_no=line_no,
                language="db2",
                unit_name=resolved_unit,
                unit_type=resolved_type,
                symbol="KEY_LABEL",
                context_snippet=_line_snippet(cleaned, m.start()),
            )
        )

    for m in _SET_ENC_PWD_RE.finditer(cleaned):
        line_no = start_line + newlines_before(cleaned, m.start())
        findings.append(
            build_hardcoded_material_finding(
                "DB2_ENCRYPTION_PASSWORD",
                size_bits=len(m.group(1)) * 8,
                file_path=file_path,
                line_no=line_no,
                language="db2",
                unit_name=resolved_unit,
                unit_type=resolved_type,
                context_snippet=_line_snippet(cleaned, m.start()),
            )
        )

    return findings


class Db2ScannerPlugin:
    """ScannerPlugin and EmbeddedBlockScanner for IBM Db2 for z/OS."""

    name: str = "db2"
    language: str = "db2"
    supported_extensions: frozenset[str] = frozenset({".sql", ".ddl"})
    block_kinds: frozenset[str] = frozenset({"exec-sql"})

    def sniff_confidence(self, path: Path, head_text: str) -> float:
        if path.suffix.lower() in self.supported_extensions:
            return 0.95
        if _DB2_SNIFF_RE.search(head_text):
            return 0.80
        return 0.0

    def scan_file(self, ctx: ScanContext) -> PluginScanResult:
        findings = scan_db2_sql(ctx.text, file_path=str(ctx.file_path))
        return PluginScanResult(findings=tuple(findings))

    def scan_block(
        self,
        block: EmbeddedBlock,
        ctx: ScanContext,  # noqa: ARG002
    ) -> PluginScanResult:
        findings = scan_db2_sql(
            block.text,
            file_path=block.file_path,
            start_line=block.start_line,
            unit_name=block.unit_name,
            unit_type=block.unit_type,
        )
        return PluginScanResult(findings=tuple(findings))
