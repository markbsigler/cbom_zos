"""Unit tests for the IBM CICS TS CBOM scanner plugin."""

from pathlib import Path

from cbom_cics import CicsScannerPlugin
from cbom_cobol import CobolScannerPlugin
from cbom_core import PolicyRuleId, evaluate_findings
from cbom_core.plugins import PluginRegistry, ScanContext

_SAMPLE_CSD = """DEFINE TCPIPSERVICE(PAYHTTPS) GROUP(PAYGRP)
       PORTNUMBER(8443) SSL(YES)
       CIPHERS(1301000A) CERTIFICATE(PAYROLL-TLS-CERT)
DEFINE TCPIPSERVICE(PAYPLAIN) GROUP(PAYGRP)
       PORTNUMBER(8080) SSL(NO)
DEFINE URIMAP(PAYOUT) GROUP(PAYGRP)
       USAGE(CLIENT) SCHEME(HTTP) HOST(bank.internal)
"""

_SAMPLE_SIT = """KEYRING=PAYSRV/CICS.PAYRING
MINTLSLEVEL=TLS10
MAXTLSLEVEL=TLS13
ENCRYPTION=WEAK
"""

_SAMPLE_CIPHERS_XML = """<?xml version="1.0" encoding="UTF-8"?>
<ciphers>
  <cipher>1302</cipher>
  <cipher>000A</cipher>
</ciphers>
"""

_COBOL_WITH_CICS = """000100 IDENTIFICATION DIVISION.
000200 PROGRAM-ID. PAYCICS1.
000300 PROCEDURE DIVISION.
000400     EXEC CICS WEB OPEN HOST('bank.corp') SCHEME(HTTP) END-EXEC.
000500     EXEC CICS VERIFY PASSWORD(WS-PWD) USERID(WS-USR) END-EXEC.
000600     EXEC CICS EXTRACT CERTIFICATE(WS-CERT) END-EXEC.
000700     STOP RUN.
"""


def test_cics_csd_sit_and_ciphers_xml(tmp_path: Path) -> None:
    plugin = CicsScannerPlugin()

    csd = tmp_path / "payroll.csd"
    csd.write_text(_SAMPLE_CSD, encoding="utf-8")
    assert plugin.sniff_confidence(csd, _SAMPLE_CSD) >= 0.9
    csd_res = plugin.scan_file(ScanContext(file_path=csd, text=_SAMPLE_CSD))
    csd_names = {f.name for f in csd_res.findings}
    assert "TLS (CICS TCPIPSERVICE PAYHTTPS)" in csd_names
    assert "CICS-TCPIPSERVICE Plaintext (PAYPLAIN)" in csd_names
    assert "CICS-URIMAP Plaintext (PAYOUT)" in csd_names
    assert "CICS-Certificate:PAYROLL-TLS-CERT" in csd_names

    sit = tmp_path / "payroll.sit"
    sit.write_text(_SAMPLE_SIT, encoding="utf-8")
    sit_res = plugin.scan_file(ScanContext(file_path=sit, text=_SAMPLE_SIT))
    sit_names = {f.name for f in sit_res.findings}
    assert "RACF-Keyring:PAYSRV/CICS.PAYRING" in sit_names
    assert "CICS SIT MINTLSLEVEL (TLS10)" in sit_names
    assert "CICS SIT ENCRYPTION=WEAK (DES/RC4)" in sit_names

    xml = tmp_path / "ciphers.xml"
    xml.write_text(_SAMPLE_CIPHERS_XML, encoding="utf-8")
    assert plugin.sniff_confidence(xml, _SAMPLE_CIPHERS_XML) >= 0.9
    xml_res = plugin.scan_file(ScanContext(file_path=xml, text=_SAMPLE_CIPHERS_XML))
    assessments = evaluate_findings(
        [*csd_res.findings, *sit_res.findings, *xml_res.findings]
    )
    rule_ids = {a.rule_id for a in assessments}
    assert PolicyRuleId.DEPRECATED_PROTOCOL in rule_ids
    assert PolicyRuleId.WEAK_ALGORITHM in rule_ids


def test_cics_embedded_exec_cics_from_cobol(tmp_path: Path) -> None:
    p = tmp_path / "PAYCICS1.cbl"
    p.write_text(_COBOL_WITH_CICS, encoding="utf-8")

    reg = PluginRegistry()
    cobol = CobolScannerPlugin()
    reg.register(cobol)
    reg.register(CicsScannerPlugin())

    res = cobol.scan_file(ScanContext(file_path=p, text=_COBOL_WITH_CICS, registry=reg))
    names = {f.name for f in res.findings}
    assert "HTTP (EXEC CICS WEB OPEN Plaintext)" in names
    assert "CICS-RACF-Auth (EXEC CICS VERIFY)" in names
    assert "CICS-Client-Certificate (EXTRACT CERTIFICATE)" in names


def test_cics_ignores_star_and_xml_comments() -> None:
    from cbom_cics.scanner import scan_cics_source  # noqa: PLC0415

    sit_src = "*ENCRYPTION=WEAK\n*MINTLSLEVEL=TLS10\nMINTLSLEVEL=TLS13\n"
    sit_findings = scan_cics_source(sit_src, file_path="prod.sit")
    sit_names = {f.name for f in sit_findings}
    assert "CICS SIT ENCRYPTION=WEAK (DES/RC4)" not in sit_names
    assert "CICS SIT MINTLSLEVEL (TLS10)" not in sit_names
    assert "CICS SIT MINTLSLEVEL (TLS13)" in sit_names

    xml_src = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<ciphers>\n"
        "  <!-- deprecated weak suite:\n"
        "  <cipher>000A</cipher>\n"
        "  -->\n"
        "  <cipher>1302</cipher>\n"
        "</ciphers>\n"
    )
    xml_findings = scan_cics_source(xml_src, file_path="ciphers.xml")
    assert len(xml_findings) == 1
    assert [s.name for s in xml_findings[0].cipher_suites] == ["TLS_AES_256_GCM_SHA384"]
    assert xml_findings[0].line_numbers == (6,)


def test_cics_ciphers_xml_parsed_structurally() -> None:
    from cbom_cics.scanner import scan_cics_source  # noqa: PLC0415

    xml_src = (
        '<?xml version="1.0"?>\n'
        '<ciphers xmlns:c="urn:x">\n'
        '  <c:cipher id="a">1302</c:cipher>\n'
        "  <cipher><![CDATA[ 1301 ]]></cipher>\n"
        "  <cipher>NOTHEX</cipher>\n"
        "</ciphers>\n"
    )
    findings = scan_cics_source(xml_src, file_path="ciphers.xml")
    assert len(findings) == 1
    assert [s.name for s in findings[0].cipher_suites] == [
        "TLS_AES_256_GCM_SHA384",
        "TLS_AES_128_GCM_SHA256",
    ]
    assert findings[0].line_numbers == (3,)


def test_cics_ciphers_xml_malformed_and_doctype_diagnostics() -> None:
    from cbom_cics.scanner import CicsScannerPlugin  # noqa: PLC0415

    plugin = CicsScannerPlugin()
    broken = "<ciphers>\n  <cipher>1302</cipher>\n  <cipher>000A\n</ciphers>\n"
    res = plugin.scan_file(ScanContext(file_path=Path("ciphers.xml"), text=broken))
    assert len(res.diagnostics) == 1
    assert "Malformed" in res.diagnostics[0].message
    assert len(res.findings[0].cipher_suites) == 1  # regex recovery keeps 1302

    evil = '<!DOCTYPE c [<!ENTITY x "1302">]>\n<ciphers><cipher>&x;</cipher></ciphers>'
    res = plugin.scan_file(ScanContext(file_path=Path("ciphers.xml"), text=evil))
    assert "DOCTYPE" in res.diagnostics[0].message
    assert not res.findings
