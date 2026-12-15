"""Unit tests for the Enterprise PL/I z/OS CBOM scanner plugin."""

from pathlib import Path

import pytest
from cbom_core import PolicyRuleId, evaluate_findings
from cbom_core.models import EmbeddedBlock, ParseDiagnostic
from cbom_core.plugins import PluginRegistry, PluginScanResult, ScanContext
from cbom_db2 import Db2ScannerPlugin
from cbom_pli import PliScannerPlugin, scan_pli_source

_SAMPLE_PLI = """/* Enterprise PL/I crypto sample */
PAYPLI01: PROC OPTIONS(MAIN);
  DCL RULE_ARR CHAR(16) INIT('AES     CBC');
  DCL KEY_LABEL CHAR(64) INIT('PAYROLL.PLI.AESKEY');
  DCL HARD_AES_KEY CHAR(16) INIT('00112233445566778899AABBCCDDEEFF'X);
  DCL CIPHER_SPEC CHAR(8) INIT('1301C02F');
  /* DCL COMMENT_KEY CHAR(16) INIT('AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'X); */
  CALL CSNBSYE(RC, RSN, RULE_CNT, RULE_ARR, KEY_LABEL);
  CALL GSK_ENVIRONMENT_OPEN(ENV_H, CIPHER_SPEC);
  D = SHA256DIGEST(PAYLOAD);
  OLD_D = MD5DIGEST(LEGACY_REC);
END PAYPLI01;
"""


def test_pli_scanner_detects_icsf_gsk_builtins_and_hardcoded(tmp_path: Path) -> None:
    p = tmp_path / "PAYPLI01.pli"
    p.write_text(_SAMPLE_PLI, encoding="utf-8")

    plugin = PliScannerPlugin()
    assert plugin.sniff_confidence(p, _SAMPLE_PLI) >= 0.9

    res = plugin.scan_file(ScanContext(file_path=p, text=_SAMPLE_PLI))
    names = {f.name for f in res.findings}
    assert "AES (CSNBSYE)" in names
    assert "CKDS-KeyLabel:PAYROLL.PLI.AESKEY" in names
    assert "HARD_AES_KEY" in names
    assert "COMMENT_KEY" not in names
    assert "SHA-256" in names
    assert "MD5" in names
    assert all(f.unit_name == "PAYPLI01" for f in res.findings)

    assessments = evaluate_findings(res.findings)
    rule_ids = {a.rule_id for a in assessments}
    assert PolicyRuleId.HARDCODED_MATERIAL in rule_ids
    assert PolicyRuleId.WEAK_ALGORITHM in rule_ids


def test_pli_include_resolution(tmp_path: Path) -> None:
    (tmp_path / "CRYPTINC.inc").write_text(
        "DCL INC_RULE CHAR(8) INIT('SHA-256');\n", encoding="utf-8"
    )
    src = "MODINC: PROC;\n%INCLUDE CRYPTINC;\nCALL CSNBOWH(INC_RULE);\nEND;\n"
    findings = scan_pli_source(src, include_paths=(tmp_path,))
    assert any("SHA-256" in f.name for f in findings)


def test_pli_structure_dcl_and_sha_collision_security_levels() -> None:
    src = """STRUCTP: PROC OPTIONS(MAIN);
  DCL 1 CRYPTO_BLK,
        2 RULE_ARR CHAR(8) INIT('AES     '),
        2 SECRET_KEY CHAR(16) INIT('00112233445566778899AABBCCDDEEFF'X),
        2 KEY_LABEL CHAR(64) INIT('PAYROLL.STRUCT.AES.KEY');
  CALL CSNBSYE(RC, RSN, CRYPTO_BLK.RULE_ARR, CRYPTO_BLK.KEY_LABEL);
  A = SHA256DIGEST(X);
  B = SHA384DIGEST(X);
  C = SHA512DIGEST(X);
END STRUCTP;
"""
    findings = scan_pli_source(src)
    by_name = {f.name: f for f in findings}
    assert "AES (CSNBSYE)" in by_name
    assert "SECRET_KEY" in by_name
    assert "CKDS-KeyLabel:PAYROLL.STRUCT.AES.KEY" in by_name
    assert by_name["SHA-256"].classical_security_level == 128
    assert by_name["SHA-384"].classical_security_level == 192
    assert by_name["SHA-512"].classical_security_level == 256


_PLI_LITERALS = """Q: PROC OPTIONS(MAIN);
  PUT SKIP LIST('MD5DIGEST(X)');
  EXEC SQL SELECT ';', HASH(NAME, 1) FROM T;
  D = SHA1DIGEST(X);
END Q;
"""


def _scan_with_db2(src: str, tmp_path: Path) -> PluginScanResult:
    reg = PluginRegistry()
    reg.register_embedded(Db2ScannerPlugin())
    return PliScannerPlugin().scan_file(
        ScanContext(file_path=tmp_path / "Q.pli", text=src, registry=reg)
    )


def test_pli_real_builtin_and_embedded_sql_lines(tmp_path: Path) -> None:
    src = _PLI_LITERALS.replace("'MD5DIGEST(X)'", "'X'").replace("';'", "'X'")
    res = _scan_with_db2(src, tmp_path)
    by_name = {f.name: f.line_numbers for f in res.findings}
    assert by_name["SHA-1"] == (4,)
    assert by_name["SHA-1 (Db2 HASH)"] == (3,)
    assert {f.unit_name for f in res.findings} == {"Q"}


@pytest.mark.xfail(strict=True, reason="';' inside a literal truncates the block")
def test_pli_exec_block_survives_semicolon_inside_literal(tmp_path: Path) -> None:
    res = _scan_with_db2(_PLI_LITERALS, tmp_path)
    assert [f.line_numbers for f in res.findings if f.name == "SHA-1 (Db2 HASH)"] == [
        (3,)
    ]


@pytest.mark.xfail(strict=True, reason="string literals are not masked")
def test_pli_builtin_in_string_literal_is_not_flagged(tmp_path: Path) -> None:
    res = _scan_with_db2(_PLI_LITERALS, tmp_path)
    assert "MD5" not in {f.name for f in res.findings}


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
def test_pli_propagates_embedded_scanner_diagnostics(tmp_path: Path) -> None:
    reg = PluginRegistry()
    reg.register_embedded(_DiagSqlScanner())
    res = PliScannerPlugin().scan_file(
        ScanContext(file_path=tmp_path / "Q.pli", text=_PLI_LITERALS, registry=reg)
    )
    assert [(d.line, d.message) for d in res.diagnostics] == [
        (3, "embedded diagnostic")
    ]
