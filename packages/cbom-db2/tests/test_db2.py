"""Unit tests for the IBM Db2 for z/OS CBOM scanner plugin."""

from pathlib import Path

import pytest
from cbom_cobol import CobolScannerPlugin
from cbom_core import PolicyRuleId, evaluate_findings
from cbom_core.plugins import PluginRegistry, ScanContext
from cbom_db2 import Db2ScannerPlugin, scan_db2_sql

_SAMPLE_DDL = """-- Payroll Db2 for z/OS DDL
CREATE STOGROUP PAYSTOG VOLUMES('*') VCAT PAYCAT
  KEY LABEL PAYROLL.DB2.STOGROUP.AES256;

CREATE TABLE PAYROLL.EMPLOYEE (
  EMP_ID INT NOT NULL,
  SSN_ENC VARCHAR(64) FOR BIT DATA
) KEY LABEL PAYROLL.DB2.EMP.KEY;

SET ENCRYPTION PASSWORD = 'HardcodedPayrollPassword123!';
SELECT ENCRYPT_TDES(SSN), ENCRYPT_AES(ACCT), HASH(SSN, 0), HASH_SHA256(EMP_ID)
  FROM PAYROLL.EMPLOYEE;
"""

_COBOL_WITH_DB2 = """000100 IDENTIFICATION DIVISION.
000200 PROGRAM-ID. PAYSQL01.
000300 PROCEDURE DIVISION.
000400     EXEC SQL
000500       SELECT ENCRYPT_TDES(SSN, :WS-PWD), HASH(SSN, 1) FROM EMP
000600     END-EXEC.
000700     STOP RUN.
"""


def test_db2_standalone_ddl_and_sql(tmp_path: Path) -> None:
    p = tmp_path / "payroll.sql"
    p.write_text(_SAMPLE_DDL, encoding="utf-8")

    plugin = Db2ScannerPlugin()
    assert plugin.sniff_confidence(p, _SAMPLE_DDL) >= 0.9
    res = plugin.scan_file(ScanContext(file_path=p, text=_SAMPLE_DDL))
    names = {f.name for f in res.findings}

    assert "CKDS-KeyLabel:PAYROLL.DB2.STOGROUP.AES256" in names
    assert "CKDS-KeyLabel:PAYROLL.DB2.EMP.KEY" in names
    assert "DB2_ENCRYPTION_PASSWORD" in names
    assert "3DES-CBC (Db2 ENCRYPT_TDES)" in names
    assert "AES-256 (Db2 ENCRYPT_AES)" in names
    assert "MD5 (Db2 HASH)" in names
    assert "SHA-256 (Db2 HASH_SHA256)" in names
    sha256 = next(f for f in res.findings if f.name == "SHA-256 (Db2 HASH_SHA256)")
    assert sha256.classical_security_level == 128

    assessments = evaluate_findings(res.findings)
    rule_ids = {a.rule_id for a in assessments}
    assert PolicyRuleId.WEAK_ALGORITHM in rule_ids
    assert PolicyRuleId.HARDCODED_MATERIAL in rule_ids


def test_db2_embedded_exec_sql_delegated_from_cobol(tmp_path: Path) -> None:
    p = tmp_path / "PAYSQL01.cbl"
    p.write_text(_COBOL_WITH_DB2, encoding="utf-8")

    reg = PluginRegistry()
    cobol = CobolScannerPlugin()
    reg.register(cobol)
    reg.register(Db2ScannerPlugin())

    res = cobol.scan_file(ScanContext(file_path=p, text=_COBOL_WITH_DB2, registry=reg))
    names = {f.name for f in res.findings}
    assert "3DES-CBC (Db2 ENCRYPT_TDES)" in names
    assert "SHA-1 (Db2 HASH)" in names
    tdes = next(f for f in res.findings if f.name == "3DES-CBC (Db2 ENCRYPT_TDES)")
    assert tdes.unit_name == "PAYSQL01"
    assert tdes.unit_type == "cobol-program"


@pytest.mark.parametrize(
    ("sql", "expected"),
    [
        pytest.param(
            "SELECT HASH(NAME, 2) FROM T;", ["SHA-256 (Db2 HASH)"], id="plain"
        ),
        pytest.param(
            "SELECT HASH(UPPER(NAME), 2) FROM T;",
            ["SHA-256 (Db2 HASH)"],
            id="nested-call",
        ),
        pytest.param(
            "SELECT '--', HASH(NAME, 2) FROM T;",
            ["SHA-256 (Db2 HASH)"],
            id="dashes-in-literal",
        ),
        pytest.param(
            "SELECT 'HASH(NAME, 2)' FROM T;",
            [],
            id="call-text-in-literal",
        ),
        pytest.param("-- HASH(NAME, 2)\nSELECT 1 FROM T;", [], id="line-comment"),
        pytest.param("/* HASH(NAME, 2) */ SELECT 1;", [], id="block-comment"),
        pytest.param(
            "SELECT HASH(CONCAT(A, B), 1), HASH(\n  C,\n  3) FROM T;",
            ["SHA-1 (Db2 HASH)", "SHA-512 (Db2 HASH)"],
            id="nested-commas-and-multiline",
        ),
        pytest.param(
            "SELECT 'it''s HASH(N, 2)', HASH(M, 3) FROM T;",
            ["SHA-512 (Db2 HASH)"],
            id="doubled-quote-literal",
        ),
        pytest.param(
            "SELECT HASH(X, 4), HASH(X), HASH(X, N), MYHASH(X, 2) FROM T;",
            [],
            id="non-matching-calls",
        ),
        pytest.param(
            "SELECT HASH(NAME, 2\nSELECT HASH(B, 1) FROM T;",
            ["SHA-1 (Db2 HASH)"],
            id="unclosed-call-then-valid",
        ),
    ],
)
def test_db2_hash_detection_baseline(sql: str, expected: list[str]) -> None:
    assert [f.name for f in scan_db2_sql(sql)] == expected
