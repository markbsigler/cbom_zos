"""Unit tests for the IBM IMS Connect and IMS DB CBOM scanner plugin."""

from pathlib import Path

from cbom_cobol import CobolScannerPlugin
from cbom_core import PolicyRuleId, evaluate_findings
from cbom_core.plugins import PluginRegistry, ScanContext
from cbom_ims import ImsScannerPlugin

_SAMPLE_HWSCFG = """HWS=(ID=PAYHWS1,XIBAREA=20)
TCPIP=(HOSTNAME=TCPIP,SSLPORT=(8843),SSLENVAR=HWSSSL01)
GSK_KEYRING_FILE=PAYSRV/IMS.PAYRING
GSK_PROTOCOL_TLSV1=ON
GSK_V3_CIPHER_SPECS=1301000A
"""

_SAMPLE_DBD = """         DBD   NAME=PAYEMPDB,ACCESS=HDAM
         DATASET DD1=PAYEMP01,KEYLABEL=PAYROLL.IMS.EMPDB.AES256
         SEGM  NAME=EMPKEYSG,BYTES=128,EXIT=(AESENCR0,KEY)
         DBDGEN
"""

_COBOL_WITH_DLI = """000100 IDENTIFICATION DIVISION.
000200 PROGRAM-ID. PAYDLI01.
000300 PROCEDURE DIVISION.
000400     EXEC DLI GU USING PCB(1) SEGMENT(EMPKEYSG)
000500       INTO(WS-REC)
000600     END-EXEC.
000700     STOP RUN.
"""


def test_ims_hwscfg_and_dbdgen(tmp_path: Path) -> None:
    plugin = ImsScannerPlugin()

    hws = tmp_path / "HWSCFG01.hwscfg"
    hws.write_text(_SAMPLE_HWSCFG, encoding="utf-8")
    assert plugin.sniff_confidence(hws, _SAMPLE_HWSCFG) >= 0.9
    hws_res = plugin.scan_file(ScanContext(file_path=hws, text=_SAMPLE_HWSCFG))
    hws_names = {f.name for f in hws_res.findings}
    assert "TLS (IMS Connect SSLPORT)" in hws_names
    assert "IMS Connect SSLENVAR (HWSSSL01)" in hws_names
    assert "IMS Connect GSK Cipher Suites" in hws_names
    assert "IMS Connect TLS (GSK_PROTOCOL_TLSV1)" in hws_names
    assert "RACF-Keyring:PAYSRV/IMS.PAYRING" in hws_names

    dbd = tmp_path / "PAYEMPDB.dbd"
    dbd.write_text(_SAMPLE_DBD, encoding="utf-8")
    dbd_res = plugin.scan_file(ScanContext(file_path=dbd, text=_SAMPLE_DBD))
    dbd_names = {f.name for f in dbd_res.findings}
    assert "CKDS-KeyLabel:PAYROLL.IMS.EMPDB.AES256" in dbd_names
    assert "IMS-Segment-Crypto-Exit (AESENCR0)" in dbd_names

    assessments = evaluate_findings([*hws_res.findings, *dbd_res.findings])
    rule_ids = {a.rule_id for a in assessments}
    assert PolicyRuleId.DEPRECATED_PROTOCOL in rule_ids
    assert PolicyRuleId.WEAK_ALGORITHM in rule_ids


def test_ims_embedded_exec_dli_from_cobol(tmp_path: Path) -> None:
    p = tmp_path / "PAYDLI01.cbl"
    p.write_text(_COBOL_WITH_DLI, encoding="utf-8")

    reg = PluginRegistry()
    cobol = CobolScannerPlugin()
    reg.register(cobol)
    reg.register(ImsScannerPlugin())

    res = cobol.scan_file(ScanContext(file_path=p, text=_COBOL_WITH_DLI, registry=reg))
    names = {f.name for f in res.findings}
    assert "IMS-DLI-Protected-Segment (EMPKEYSG)" in names


def test_ims_dual_port_reports_plaintext_and_ignores_star_comments() -> None:
    from cbom_ims.scanner import scan_ims_source  # noqa: PLC0415

    src = """* Legacy TLS setting commented out:
*GSK_PROTOCOL_TLSV1=ON
HWS=(ID=PAYHWS2)
TCPIP=(HOSTNAME=TCPIP,PORT=(9999),SSLPORT=(8843),SSLENVAR=HWSSSL02)
"""
    findings = scan_ims_source(src, file_path="HWSCFG02.hwscfg")
    names = {f.name for f in findings}
    assert "TLS (IMS Connect SSLPORT)" in names
    assert "IMS Connect Plaintext TCP PORT" in names
    assert "IMS Connect TLS (GSK_PROTOCOL_TLSV1)" not in names
