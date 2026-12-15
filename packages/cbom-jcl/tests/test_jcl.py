"""Unit tests for the z/OS JCL and AT-TLS CBOM scanner plugins."""

from pathlib import Path

from cbom_core import PolicyRuleId, evaluate_findings
from cbom_core.models import EmbeddedBlock, ParseDiagnostic
from cbom_core.plugins import PluginRegistry, PluginScanResult, ScanContext
from cbom_jcl import AttlsScannerPlugin, JclScannerPlugin
from cbom_jcl.scanner import scan_attls_source
from cbom_rexx import RexxScannerPlugin

_SAMPLE_JCL = """//PAYBATCH JOB (ACCT),'PAYROLL',CLASS=A
//* Encrypt output dataset with Pervasive Encryption
//STEP1    EXEC PGM=IDCAMS
//OUTDS    DD DSN=PAY.MASTER.VSAM,DISP=(NEW,CATLG),
//            DSKEYLBL='PAYROLL.VSAM.AES256'
//SYSIN    DD *
  DEFINE CLUSTER(NAME(PAY.ENC.KSDS) KEYLABEL(PAYROLL.KSDS.KEY))
/*
//STEP2    EXEC PGM=CSFKGUP
//CSFIN    DD *
  ADD TYPE(DATA) ALGORITHM(DES) LABEL(LEGACY.DES.KEY)
/*
//STEP3    EXEC PGM=IKJEFT01
//SYSTSIN  DD *
  RACDCERT ID(PAYSRV) GENCERT +
    SUBJECTSDN(CN('pay.corp')) SIZE(1024) WITHLABEL('PAYCERT')
  RACDCERT ID(PAYSRV) CONNECT(RING(PAYRING) LABEL('PAYCERT'))
/*
//STEP4    EXEC PGM=FTP
//INPUT    DD *
  10.0.0.5
/*
"""

_SAMPLE_ATTLS = """# Payroll AT-TLS Policy Agent rules
TTLSRule PayrollInbound
{
  TTLSGroupActionRef gAct1
  TTLSEnvironmentActionRef eAct1
}
TTLSEnvironmentAction eAct1
{
  TTLSKeyringParms
  {
    Keyring PAYSRV/PAYRING
  }
  TTLSEnvironmentAdvancedParms
  {
    TLSv1 On
    TLSv1.2 On
    TLSv1.3 On
  }
  TTLSCipherParms
  {
    V3CipherSuites TLS_RSA_WITH_3DES_EDE_CBC_SHA
    V3CipherSuites4Char 1302
  }
}
"""


def test_jcl_detects_keylabels_kgup_idcams_ftp_and_delegates_racdcert(
    tmp_path: Path,
) -> None:
    p = tmp_path / "PAYBATCH.jcl"
    p.write_text(_SAMPLE_JCL, encoding="utf-8")

    reg = PluginRegistry()
    jcl = JclScannerPlugin()
    reg.register(jcl)
    reg.register(RexxScannerPlugin())

    assert jcl.sniff_confidence(p, _SAMPLE_JCL) >= 0.9
    res = jcl.scan_file(ScanContext(file_path=p, text=_SAMPLE_JCL, registry=reg))
    names = {f.name for f in res.findings}

    assert "CKDS-KeyLabel:PAYROLL.VSAM.AES256" in names
    assert "CKDS-KeyLabel:PAYROLL.KSDS.KEY" in names
    assert "CKDS-KeyLabel:LEGACY.DES.KEY" in names
    assert "DES (CSFKGUP)" in names
    assert "FTP (Plaintext JCL Step)" in names
    assert "RSA-1024 (RACDCERT)" in names
    assert "RACF-Keyring:PAYRING" in names

    assessments = evaluate_findings(res.findings)
    rule_ids = {a.rule_id for a in assessments}
    assert PolicyRuleId.WEAK_ALGORITHM in rule_ids
    assert PolicyRuleId.DEPRECATED_PROTOCOL in rule_ids


def test_attls_detects_weak_tls_cipher_suites_and_keyring(tmp_path: Path) -> None:
    p = tmp_path / "payroll.attls"
    p.write_text(_SAMPLE_ATTLS, encoding="utf-8")

    plugin = AttlsScannerPlugin()
    assert plugin.sniff_confidence(p, _SAMPLE_ATTLS) >= 0.9
    res = plugin.scan_file(ScanContext(file_path=p, text=_SAMPLE_ATTLS))
    names = {f.name for f in res.findings}

    assert "AT-TLS (TLSv1)" in names
    assert "AT-TLS (TLSv1.3)" in names
    assert "AT-TLS Cipher Suites" in names
    assert "RACF-Keyring:PAYSRV/PAYRING" in names

    assessments = evaluate_findings(res.findings)
    rule_ids = {a.rule_id for a in assessments}
    assert PolicyRuleId.DEPRECATED_PROTOCOL in rule_ids
    assert PolicyRuleId.WEAK_ALGORITHM in rule_ids


def test_attls_flags_null_sha256_3des_sha256_and_2hex_codes() -> None:
    for suite in (
        "TLS_RSA_WITH_NULL_SHA256",
        "TLS_RSA_WITH_3DES_EDE_CBC_SHA256",
        "0A",
    ):
        text = f"TTLSCipherParms\n{{\n  V3CipherSuites {suite}\n}}\n"
        findings = scan_attls_source(text)
        assert len(findings) == 1
        assert findings[0].cipher_suites[0].weak is True
        assessments = evaluate_findings(findings)
        assert assessments[0].rule_id is PolicyRuleId.WEAK_ALGORITHM

    strong = scan_attls_source(
        "TTLSCipherParms\n{\n"
        "  V3CipherSuites TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384\n"
        "}\n"
    )
    assert strong[0].cipher_suites[0].weak is False


def test_jcl_multiline_kgup_aes_and_step_scoped_ftp_tls() -> None:
    from cbom_jcl.scanner import scan_jcl_source  # noqa: PLC0415

    src = """//MIXJOB   JOB (ACCT),'TEST'
//* TODO: enable SECURE_MECHANISM TLS on all FTP steps
//KGUP1    EXEC PGM=CSFKGUP
//CSFIN    DD *
  ADD TYPE(DATA) -
      ALGORITHM(AES) -
      LABEL(PAYROLL.AES.DATA.KEY)
/*
//FTPTLS   EXEC PGM=FTP
//SYSFTPD  DD *
  SECURE_MECHANISM TLS
/*
//FTPCLR   EXEC PGM=FTP
//SYSFTPD  DD *
  ; SECURE_MECHANISM TLS
/*
//INPUT    DD *
  10.0.0.5
/*
"""
    findings = scan_jcl_source(src, file_path="MIXJOB.jcl")
    names = [f.name for f in findings]
    assert "CKDS-KeyLabel:PAYROLL.AES.DATA.KEY" in names
    assert "DES (CSFKGUP)" not in names

    ftp_plain = [f for f in findings if f.name == "FTP (Plaintext JCL Step)"]
    assert len(ftp_plain) == 1
    assert ftp_plain[0].line_numbers == (13,)


class _DiagRacdcertScanner:
    name = "diag-racdcert"
    block_kinds = frozenset({"sysin-racdcert"})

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


def test_jcl_propagates_embedded_scanner_diagnostics(tmp_path: Path) -> None:
    src = (
        "//J1 JOB\n//S1 EXEC PGM=IKJEFT01\n//SYSTSIN DD *\n  RACDCERT ID(X) LIST\n/*\n"
    )
    reg = PluginRegistry()
    reg.register_embedded(_DiagRacdcertScanner())
    res = JclScannerPlugin().scan_file(
        ScanContext(file_path=tmp_path / "J1.jcl", text=src, registry=reg)
    )
    assert [(d.line, d.message) for d in res.diagnostics] == [
        (4, "embedded diagnostic")
    ]


_TWO_RULE_ATTLS = """TTLSRule RuleOne
{
  TTLSEnvironmentActionRef envOne
}
TTLSRule RuleTwo
{
  TTLSEnvironmentActionRef envTwo
}
TTLSEnvironmentAction envOne
{
  TTLSEnvironmentAdvancedParms
  {
    TLSv1.3 On
  }
}
TTLSEnvironmentAction envTwo
{
  TTLSEnvironmentAdvancedParms
  {
    TLSv1 On
  }
}
"""


def test_attls_findings_are_attributed_to_referencing_rule() -> None:
    units = {f.name: f.unit_name for f in scan_attls_source(_TWO_RULE_ATTLS)}
    assert units == {"AT-TLS (TLSv1.3)": "RuleOne", "AT-TLS (TLSv1)": "RuleTwo"}


def test_attls_shared_action_lists_all_rules_and_unreferenced_falls_back() -> None:
    text = (
        "TTLSRule A { TTLSEnvironmentActionRef shared }\n"
        "TTLSRule B\n{\n  TTLSEnvironmentActionRef shared\n}\n"
        "TTLSEnvironmentAction shared\n{\n  TLSv1 On\n}\n"
        "TTLSEnvironmentAction orphan\n{\n  SSLv3 On\n}\n"
    )
    findings = {f.name: f for f in scan_attls_source(text)}
    shared = findings["AT-TLS (TLSv1)"]
    assert shared.unit_name == "A"
    assert ("cbom:zos:attls:rules", "A,B") in shared.properties
    orphan = findings["AT-TLS (SSLv3)"]
    assert orphan.unit_name == "A"
    assert all(k != "cbom:zos:attls:rules" for k, _ in orphan.properties)
