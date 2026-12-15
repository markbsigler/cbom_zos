"""Unit tests for the z/OS TSO/E REXX and RACDCERT scanner plugin."""

from pathlib import Path

from cbom_core import PolicyRuleId, evaluate_findings
from cbom_core.plugins import ScanContext
from cbom_rexx import RexxScannerPlugin

_SAMPLE_REXX = """/* REXX - Payroll key rotation & transfer exec */
rule_arr = 'AES     CBC     PKCS-PAD'
api_secret = '00112233445566778899AABBCCDDEEFF'x
ADDRESS LINKPGM "CSNBSYE rc rsn rule_cnt rule_arr"
ADDRESS TSO "RACDCERT ID(PAYSRV) GENCERT +
  SUBJECTSDN(CN('pay.corp')) SIZE(1024) WITHLABEL('PAYCERT')"
ADDRESS TSO "RACDCERT ID(PAYSRV) CONNECT(RING(PAYRING) LABEL('PAYCERT'))"
ADDRESS TSO "FTP 10.0.0.5"
CALL BPXWDYN "ALLOC DD(OUT) DSN('PAY.ENC') KEYLABEL(PAYROLL.DATASET.KEY)"
env = 'GSK_PROTOCOL_TLSV1_0'
"""


def test_rexx_icsf_racdcert_plaintext_ftp_keylabel_and_hardcoded(
    tmp_path: Path,
) -> None:
    p = tmp_path / "PAYROT"
    p.write_text(_SAMPLE_REXX, encoding="utf-8")

    plugin = RexxScannerPlugin()
    assert plugin.sniff_confidence(p, _SAMPLE_REXX) >= 0.95

    res = plugin.scan_file(ScanContext(file_path=p, text=_SAMPLE_REXX))
    names = {f.name for f in res.findings}
    assert "AES (CSNBSYE)" in names
    assert "API_SECRET" in names
    assert "RSA-1024 (RACDCERT)" in names
    assert "RACF-Keyring:PAYRING" in names
    assert "FTP (Plaintext)" in names
    assert "CKDS-KeyLabel:PAYROLL.DATASET.KEY" in names
    assert any("TLS 1.0" in n for n in names)

    rule_ids = {a.rule_id for a in evaluate_findings(res.findings)}
    assert PolicyRuleId.HARDCODED_MATERIAL in rule_ids
    assert PolicyRuleId.DEPRECATED_PROTOCOL in rule_ids
    assert PolicyRuleId.WEAK_ALGORITHM in rule_ids
