"""Unit tests for the Enterprise COBOL z/OS CBOM scanner plugin."""

from pathlib import Path

import pytest
from cbom_cobol import CobolScannerPlugin, scan_cobol_source
from cbom_core import CipherMode, PolicyRuleId, evaluate_findings
from cbom_core.models import (
    AssetType,
    CryptoFinding,
    EmbeddedBlock,
    ParseDiagnostic,
)
from cbom_core.plugins import PluginRegistry, PluginScanResult, ScanContext
from cbom_db2 import Db2ScannerPlugin

_SAMPLE_COBOL = """000100 IDENTIFICATION DIVISION.
000200 PROGRAM-ID. PAYCOB01.
000300 DATA DIVISION.
000400 WORKING-STORAGE SECTION.
000500 01  WS-RULE-ARRAY   PIC X(24) VALUE 'AES     CBC     PKCS-PAD'.
000600 01  WS-KEY-LABEL    PIC X(64) VALUE 'PAYROLL.AES256.KEY'.
000700 01 WS-AES-KEY PIC X(16) VALUE '0011223344556677'.
000800 01  WS-CIPHER-SPEC  PIC X(08) VALUE '1301C02F'.
000900*01  WS-COMMENT-KEY  PIC X(16) VALUE X'DEADBEEFDEADBEEFDEADBEEFDEADBEEF'.
001000 PROCEDURE DIVISION.
001100     CALL 'CSNBSYE' USING WS-RULE-ARRAY WS-KEY-LABEL.
001200     CALL 'GSK_ENVIRONMENT_OPEN' USING WS-CIPHER-SPEC.
001300     CALL 'IRRSDL00'.
001400     COMPUTE WS-R = FUNCTION RANDOM.
001500     EXEC SQL
001600         SELECT ENCRYPT_TDES(SSN, :WS-PWD) FROM EMP
001700     END-EXEC.
001800     STOP RUN.
"""


class _FakeSqlScanner:
    name = "fake-sql"
    block_kinds = frozenset({"exec-sql"})

    def scan_block(
        self,
        block: EmbeddedBlock,
        ctx: ScanContext,  # noqa: ARG002
    ) -> PluginScanResult:
        return PluginScanResult(
            findings=(
                CryptoFinding(
                    asset_type=AssetType.ALGORITHM,
                    name="Db2-ENCRYPT_TDES",
                    unit_name=block.unit_name,
                    unit_type=block.unit_type,
                    language="db2",
                    file_path=block.file_path,
                    line_numbers=(block.start_line,),
                ),
            )
        )


def test_cobol_icsf_gsk_racf_hardcoded_key_label_and_embedded(tmp_path: Path) -> None:
    p = tmp_path / "PAYCOB01.cbl"
    p.write_text(_SAMPLE_COBOL, encoding="utf-8")

    reg = PluginRegistry()
    plugin = CobolScannerPlugin()
    reg.register(plugin)
    reg.register_embedded(_FakeSqlScanner())

    assert plugin.sniff_confidence(p, _SAMPLE_COBOL) >= 0.9
    ctx = ScanContext(file_path=p, text=_SAMPLE_COBOL, registry=reg)
    result = plugin.scan_file(ctx)

    names = {f.name for f in result.findings}
    assert "AES (CSNBSYE)" in names
    assert "CKDS-KeyLabel:PAYROLL.AES256.KEY" in names
    assert "WS-AES-KEY" in names
    assert "WS-COMMENT-KEY" not in names
    assert "Db2-ENCRYPT_TDES" in names
    assert "COBOL-FUNCTION-RANDOM" in names
    assert any("RACF" in n or "R_datalib" in n for n in names)

    icsf = next(f for f in result.findings if f.name == "AES (CSNBSYE)")
    assert icsf.mode is CipherMode.CBC
    assert icsf.padding == "pkcs7"
    assert icsf.unit_name == "PAYCOB01"

    assessments = evaluate_findings(result.findings)
    assert any(a.rule_id is PolicyRuleId.HARDCODED_MATERIAL for a in assessments)


def test_cobol_copybook_resolution(tmp_path: Path) -> None:
    (tmp_path / "CRYPTCPY.cpy").write_text(
        "       01  CPY-RULE PIC X(16) VALUE 'DES     ECB'.\n", encoding="utf-8"
    )
    src = (
        "       IDENTIFICATION DIVISION.\n"
        "       PROGRAM-ID. CPYTEST.\n"
        "       DATA DIVISION.\n"
        "       WORKING-STORAGE SECTION.\n"
        "       COPY CRYPTCPY.\n"
        "       PROCEDURE DIVISION.\n"
        "           CALL 'CSNBSYE' USING CPY-RULE.\n"
    )
    findings = scan_cobol_source(src, include_paths=(tmp_path,))
    assert any("DEA" in f.name or "DES" in f.name for f in findings)


def test_cobol_structured_end_call_without_periods_detects_all_calls() -> None:
    src = (
        "       IDENTIFICATION DIVISION.\n"
        "       PROGRAM-ID. STRUCT01.\n"
        "       DATA DIVISION.\n"
        "       WORKING-STORAGE SECTION.\n"
        "       01  WS-CALL-RULE1 PIC X(16) VALUE 'AES     CBC     '.\n"
        "       01  WS-RULE2      PIC X(16) VALUE 'DES     ECB     '.\n"
        "       PROCEDURE DIVISION.\n"
        "           IF WS-FLAG = 'Y'\n"
        "               CALL 'CSNBSYE' USING WS-CALL-RULE1\n"
        "               END-CALL\n"
        "               CALL 'CSNBSYE' USING WS-RULE2\n"
        "               END-CALL\n"
        "           END-IF.\n"
    )
    findings = scan_cobol_source(src)
    names = [f.name for f in findings]
    assert "AES (CSNBSYE)" in names
    assert any("DES" in n or "DEA" in n for n in names)


def test_cobol_free_format_preserves_columns_past_72(tmp_path: Path) -> None:
    src = (
        "        IDENTIFICATION DIVISION.\n"
        "        PROGRAM-ID. FREEFMT1.\n"
        "        DATA DIVISION.\n"
        "        WORKING-STORAGE SECTION.\n"
        "        01  WS-LONG-VERY-DESCRIPTIVE-KEY-LABEL PIC X(64) VALUE "
        "'PAYROLL.FREEFORMAT.AES256.KEY'. *> inline comment\n"
        "        01  WS-LONG-VERY-DESCRIPTIVE-RULE-ARRAY PIC X(16) VALUE "
        "'AES     CBC     '.\n"
        "        *> 01 WS-COMMENTED-KEY PIC X(16) VALUE '0011223344556677'.\n"
        "        PROCEDURE DIVISION.\n"
        "            CALL 'CSNBSYE' USING WS-RC WS-RSN "
        "WS-LONG-VERY-DESCRIPTIVE-RULE-ARRAY.\n"
    )
    p = tmp_path / "FREEFMT1.cbl"
    p.write_text(src, encoding="utf-8")

    plugin = CobolScannerPlugin()
    res = plugin.scan_file(ScanContext(file_path=p, text=src, source_format="free"))
    names = {f.name for f in res.findings}
    assert "CKDS-KeyLabel:PAYROLL.FREEFORMAT.AES256.KEY" in names
    assert "AES (CSNBSYE)" in names
    assert "WS-COMMENTED-KEY" not in names


_COBOL_LITERALS = (
    "       IDENTIFICATION DIVISION.\n"
    "       PROGRAM-ID. QUOTED.\n"
    "       PROCEDURE DIVISION.\n"
    '           DISPLAY "FUNCTION RANDOM".\n'
    "           EXEC SQL\n"
    "               SELECT 'END-EXEC', HASH(NAME, 0) FROM T\n"
    "           END-EXEC.\n"
    "           COMPUTE R = FUNCTION RANDOM.\n"
)


def _scan_with_db2(src: str, tmp_path: Path) -> PluginScanResult:
    reg = PluginRegistry()
    reg.register_embedded(Db2ScannerPlugin())
    p = tmp_path / "QUOTED.cbl"
    return CobolScannerPlugin().scan_file(
        ScanContext(file_path=p, text=src, registry=reg)
    )


def test_cobol_real_function_random_and_embedded_sql_lines(tmp_path: Path) -> None:
    src = _COBOL_LITERALS.replace("'END-EXEC'", "'X'")
    res = _scan_with_db2(src, tmp_path)
    rand = [f for f in res.findings if f.name == "COBOL-FUNCTION-RANDOM"]
    assert rand[-1].line_numbers == (8,)
    md5 = [f for f in res.findings if f.name == "MD5 (Db2 HASH)"]
    assert [f.line_numbers for f in md5] == [(6,)]
    assert {f.unit_name for f in md5} == {"QUOTED"}


@pytest.mark.xfail(strict=True, reason="END-EXEC inside a literal truncates the block")
def test_cobol_exec_block_survives_end_exec_inside_literal(tmp_path: Path) -> None:
    res = _scan_with_db2(_COBOL_LITERALS, tmp_path)
    assert [f.line_numbers for f in res.findings if f.name == "MD5 (Db2 HASH)"] == [
        (6,)
    ]


@pytest.mark.xfail(strict=True, reason="string literals are not masked")
def test_cobol_function_random_in_display_literal_is_not_flagged(
    tmp_path: Path,
) -> None:
    res = _scan_with_db2(_COBOL_LITERALS, tmp_path)
    lines = [f.line_numbers for f in res.findings if f.name == "COBOL-FUNCTION-RANDOM"]
    assert lines == [(8,)]


class _DiagSqlScanner:
    name = "diag-sql"
    block_kinds = frozenset({"exec-sql"})

    def scan_block(
        self,
        block: EmbeddedBlock,
        ctx: ScanContext,  # noqa: ARG002
    ) -> PluginScanResult:
        return PluginScanResult(
            diagnostics=(
                ParseDiagnostic(
                    file_path=block.file_path,
                    line=block.start_line,
                    column=0,
                    message="embedded diagnostic",
                ),
            )
        )


@pytest.mark.xfail(strict=True, reason="embedded diagnostics are dropped")
def test_cobol_propagates_embedded_scanner_diagnostics(tmp_path: Path) -> None:
    reg = PluginRegistry()
    reg.register_embedded(_DiagSqlScanner())
    src = _COBOL_LITERALS.replace("'END-EXEC'", "'X'")
    res = CobolScannerPlugin().scan_file(
        ScanContext(file_path=tmp_path / "Q.cbl", text=src, registry=reg)
    )
    assert [(d.line, d.message) for d in res.diagnostics] == [
        (5, "embedded diagnostic")
    ]
