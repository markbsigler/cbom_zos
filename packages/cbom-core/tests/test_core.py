"""Core unit tests for cbom-core models, plugins, policy, config, and reporters."""

from datetime import date
from pathlib import Path

import pytest
from cbom_core import (
    AssetType,
    CipherMode,
    CryptoFinding,
    CryptoPrimitive,
    EmbeddedBlock,
    PluginRegistry,
    PluginScanResult,
    PolicyRuleId,
    RiskLevel,
    ScanContext,
    build_cyclonedx_cbom,
    build_junit_xml_report,
    build_markdown_report,
    build_sarif_report,
    detect_cbom_regressions,
    diff_cyclonedx_cboms,
    evaluate_findings,
    find_expired_suppressions,
    loads_policy_config,
    scan_paths,
    validate_cyclonedx_cbom,
)
from cbom_core.testing import (
    assert_cbom_schema_valid,
    assert_no_cbom_regressions,
    assert_no_expired_suppressions,
    assert_no_findings_at_or_above,
)


class _DummyEmbeddedScanner:
    name = "dummy-sql"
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
                    primitive=CryptoPrimitive.BLOCK_CIPHER,
                    classical_security_level=112,
                    nist_quantum_security_level=0,
                    unit_name=block.unit_name,
                    unit_type=block.unit_type,
                    language="db2",
                    file_path=block.file_path,
                    line_numbers=(block.start_line,),
                ),
            )
        )


class _DummyHostScanner:
    name = "dummy-host"
    language = "cobol"
    supported_extensions = frozenset({".cbl"})

    def sniff_confidence(self, path: Path, head_text: str) -> float:
        if path.suffix.lower() == ".cbl" or "IDENTIFICATION DIVISION" in head_text:
            return 0.9
        return 0.0

    def scan_file(self, ctx: ScanContext) -> PluginScanResult:
        findings: list[CryptoFinding] = [
            CryptoFinding(
                asset_type=AssetType.ALGORITHM,
                name="AES-256-GCM",
                primitive=CryptoPrimitive.AE,
                parameter_set_id="256",
                mode=CipherMode.GCM,
                classical_security_level=256,
                nist_quantum_security_level=1,
                crypto_functions=("encrypt",),
                unit_name="PAYCOB",
                unit_type="cobol-program",
                language="cobol",
                file_path=str(ctx.file_path),
                line_numbers=(10,),
            )
        ]
        if ctx.registry is not None and "EXEC SQL" in ctx.text:
            sub = ctx.registry.scan_embedded(
                EmbeddedBlock(
                    block_kind="exec-sql",
                    text="ENCRYPT_TDES",
                    file_path=str(ctx.file_path),
                    start_line=15,
                    end_line=15,
                    unit_name="PAYCOB",
                    unit_type="cobol-program",
                    host_language="cobol",
                ),
                ctx,
            )
            findings.extend(sub.findings)
        return PluginScanResult(findings=tuple(findings))


def test_rule_id_legacy_hlasm_alias_and_config_parsing() -> None:
    assert PolicyRuleId("HLASM-CRYPTO-001") is PolicyRuleId.WEAK_ALGORITHM
    assert PolicyRuleId("ZOS-CRYPTO-006") is PolicyRuleId.UNRESOLVED_SITE

    cfg = loads_policy_config(
        """
[app]
name = "PAYROLL-ZOS"
version = "3.0.0"

[scan]
targets = ["src"]
exclude = ["**/vendor/**"]
include_extensionless = true
jobs = 2

[policy.overrides]
"HLASM-CRYPTO-006" = "low"

[[plugins.hlasm.custom_macros]]
opcode = "CORPENCR"
name = "AES-256-GCM"
primitive = "ae"
mode = "gcm"
parameter_set_id = "256"

[[suppressions]]
reason = "Legacy transition"
asset = "Db2-ENCRYPT_TDES"
unit = "PAYCOB"
language = "db2"
rule_id = "HLASM-CRYPTO-001"
expires = "2026-01-01"
"""
    )
    assert cfg.app.name == "PAYROLL-ZOS"
    assert cfg.scan.include_extensionless is True
    assert "CORPENCR" in cfg.custom_macro_map()
    assert cfg.override_map()[PolicyRuleId.UNRESOLVED_SITE] is RiskLevel.LOW
    expired = find_expired_suppressions(cfg, today=date(2026, 6, 1))
    assert len(expired) == 1
    with pytest.raises(AssertionError, match="expired"):
        assert_no_expired_suppressions(cfg)


def test_plugin_registry_delegation_deterministic_cbom_and_reporters(
    tmp_path: Path,
) -> None:
    src = tmp_path / "PAYCOB.cbl"
    src.write_text("IDENTIFICATION DIVISION.\nEXEC SQL ENCRYPT_TDES END-EXEC.\n")

    reg = PluginRegistry()
    reg.register(_DummyHostScanner())
    reg.register_embedded(_DummyEmbeddedScanner())

    report = scan_paths([tmp_path], registry=reg)
    assert report.files_scanned == 1
    assert len(report.findings) == 2

    cbom1 = build_cyclonedx_cbom(
        report.findings,
        app_name="PAYROLL-ZOS",
        include_unit_hierarchy=True,
        deterministic=True,
        metadata_properties=report.to_metadata_properties(),
    )
    cbom2 = build_cyclonedx_cbom(
        report.findings,
        app_name="PAYROLL-ZOS",
        include_unit_hierarchy=True,
        deterministic=True,
        metadata_properties=report.to_metadata_properties(),
    )
    assert cbom1 == cbom2
    assert validate_cyclonedx_cbom(cbom1) == []
    assert_cbom_schema_valid(cbom1)

    assessments = evaluate_findings(report.findings)
    sarif = build_sarif_report(assessments)
    runs = sarif["runs"]
    assert isinstance(runs, list)
    first_run = runs[0]
    assert isinstance(first_run, dict)
    tool = first_run["tool"]
    assert isinstance(tool, dict)
    driver = tool["driver"]
    assert isinstance(driver, dict)
    assert driver["name"] == "cbom-zos"
    results = first_run["results"]
    assert isinstance(results, list)
    assert len(results) == 1

    md = build_markdown_report(assessments, app_name="PAYROLL-ZOS", files_scanned=1)
    assert "## Findings by Language / Subsystem" in md
    assert "`db2`" in md

    junit = build_junit_xml_report(assessments, app_name="PAYROLL-ZOS")
    assert 'failures="1"' in junit
    assert "Db2-ENCRYPT_TDES" in junit

    with pytest.raises(AssertionError, match="active crypto finding"):
        assert_no_findings_at_or_above(assessments, RiskLevel.CRITICAL)

    safe_only = build_cyclonedx_cbom([report.findings[0]], deterministic=True)
    diff = diff_cyclonedx_cboms(safe_only, cbom1)
    assert detect_cbom_regressions(diff)
    with pytest.raises(AssertionError, match="regression"):
        assert_no_cbom_regressions(safe_only, cbom1)


def test_zos_catalog_helpers_icsf_gsk_racf_and_materials() -> None:
    from cbom_core.zos_catalog_helpers import (  # noqa: PLC0415
        build_gsk_or_racf_finding,
        build_hardcoded_material_finding,
        build_icsf_finding,
        build_key_label_finding,
    )

    icsf = build_icsf_finding(
        "CSNBSYE",
        file_path="PAY.cbl",
        line_no=42,
        language="cobol",
        unit_name="PAYCOB",
        unit_type="cobol-program",
        rule_tokens=("AES", "CBC", "PKCS-PAD"),
    )
    assert icsf is not None
    assert icsf.mode is CipherMode.CBC
    assert icsf.padding == "pkcs7"

    gsk = build_gsk_or_racf_finding(
        "GSK_ENVIRONMENT_OPEN",
        file_path="PAY.pli",
        line_no=10,
        language="pli",
        cipher_spec_string="1301C02F",
    )
    assert gsk is not None
    assert len(gsk.cipher_suites) == 2

    racf = build_gsk_or_racf_finding(
        "IRRSDL00", file_path="PAY.rexx", line_no=5, language="rexx"
    )
    assert racf is not None
    assert racf.asset_type is AssetType.RELATED_CRYPTO_MATERIAL

    lbl = build_key_label_finding(
        "PAYROLL.AES.KEY",
        key_store="CKDS",
        file_path="JOB.jcl",
        line_no=7,
        language="jcl",
    )
    assert lbl.material_id == "PAYROLL.AES.KEY"

    hardcoded = build_hardcoded_material_finding(
        "WS-AES-KEY",
        size_bits=256,
        file_path="PAY.cbl",
        line_no=8,
        language="cobol",
    )
    assert hardcoded.material_size_bits == 256
    assert evaluate_findings([hardcoded])[0].rule_id is PolicyRuleId.HARDCODED_MATERIAL


def test_cli_list_scanners_and_missing_targets(
    capsys: pytest.CaptureFixture[str],
) -> None:
    from cbom_core.cli import EXIT_CLI_ERROR, EXIT_OK, main  # noqa: PLC0415

    assert main(["--list-scanners"]) == EXIT_OK
    _ = capsys.readouterr()
    assert main([]) == EXIT_CLI_ERROR


def test_cbom_merge_cipher_suites_padding_diff_and_weak_cipher_regressions() -> None:
    from cbom_core.models import CipherSuiteSpec  # noqa: PLC0415
    from cbom_core.reporters import merge_cyclonedx_cboms  # noqa: PLC0415

    tls_strong = CryptoFinding(
        asset_type=AssetType.PROTOCOL,
        name="TLS-Gateway",
        protocol_version="1.2",
        cipher_suites=(
            CipherSuiteSpec(
                name="TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                identifiers=("0xC030",),
                weak=False,
            ),
        ),
        file_path="a.attls",
        line_numbers=(1,),
        language="attls",
    )
    tls_weak = CryptoFinding(
        asset_type=AssetType.PROTOCOL,
        name="TLS-Gateway",
        protocol_version="1.2",
        cipher_suites=(
            CipherSuiteSpec(
                name="TLS_RSA_WITH_3DES_EDE_CBC_SHA",
                identifiers=("0x000A",),
                weak=True,
            ),
        ),
        file_path="b.attls",
        line_numbers=(2,),
        language="attls",
    )

    cbom_strong = build_cyclonedx_cbom([tls_strong], deterministic=True)
    cbom_weak = build_cyclonedx_cbom([tls_weak], deterministic=True)
    merged = merge_cyclonedx_cboms([cbom_strong, cbom_weak], deterministic=True)
    comp0 = merged["components"][0]
    assert comp0["type"] == "cryptographic-asset"
    proto_props = comp0["cryptoProperties"]["protocolProperties"]
    merged_suites = [s["name"] for s in proto_props["cipherSuites"]]
    assert "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" in merged_suites
    assert "TLS_RSA_WITH_3DES_EDE_CBC_SHA" in merged_suites

    # Diff distinguishes padding variants instead of overwriting them.
    rsa_oaep = CryptoFinding(
        asset_type=AssetType.ALGORITHM,
        name="RSA-2048",
        primitive=CryptoPrimitive.PKE,
        padding="oaep",
        classical_security_level=112,
        nist_quantum_security_level=0,
        file_path="a.asm",
        line_numbers=(1,),
        language="hlasm",
    )
    rsa_pkcs1 = CryptoFinding(
        asset_type=AssetType.ALGORITHM,
        name="RSA-2048",
        primitive=CryptoPrimitive.PKE,
        padding="pkcs1v15",
        classical_security_level=112,
        nist_quantum_security_level=0,
        file_path="b.asm",
        line_numbers=(2,),
        language="hlasm",
    )
    pad_diff = diff_cyclonedx_cboms(
        build_cyclonedx_cbom([rsa_oaep], deterministic=True),
        build_cyclonedx_cbom([rsa_oaep, rsa_pkcs1], deterministic=True),
    )
    assert pad_diff["unchanged"] == 1
    assert len(pad_diff["added"]) == 1

    # Adding a TLS 1.2 endpoint with 3DES or adding 3DES to an existing TLS 1.2
    # endpoint both trigger regression detection.
    empty = build_cyclonedx_cbom([], deterministic=True)
    assert detect_cbom_regressions(diff_cyclonedx_cboms(empty, cbom_weak))
    assert detect_cbom_regressions(diff_cyclonedx_cboms(cbom_strong, merged))


def test_scan_overrides_admit_custom_extensions_in_directory_scan(
    tmp_path: Path,
) -> None:
    from cbom_core.config import (  # noqa: PLC0415
        PolicyConfig,
        ScanOverrideRule,
        ScanSettings,
    )

    cfg_file = tmp_path / "pagent.cfg"
    cfg_file.write_text("IDENTIFICATION DIVISION.\n", encoding="utf-8")

    reg = PluginRegistry()
    reg.register(_DummyHostScanner())
    cfg = PolicyConfig(
        scan=ScanSettings(
            overrides=(ScanOverrideRule(glob="*.cfg", scanner="dummy-host"),)
        )
    )
    report = scan_paths([tmp_path], registry=reg, config=cfg)
    assert report.files_scanned == 1
    assert len(report.findings) == 1


def test_plaintext_protocol_emits_protocol_type_other_and_validates() -> None:
    from cbom_core.validation import validate_cyclonedx_cbom  # noqa: PLC0415

    plaintext = CryptoFinding(
        asset_type=AssetType.PROTOCOL,
        name="FTP (Plaintext JCL Step)",
        language="jcl",
        properties=(
            ("cbom:zos:language", "jcl"),
            ("cbom:zos:plaintext-protocol", "true"),
        ),
        file_path="BATCH.jcl",
        line_numbers=(10,),
    )
    tls = CryptoFinding(
        asset_type=AssetType.PROTOCOL,
        name="TLS 1.3",
        protocol_version="1.3",
        language="attls",
        properties=(("cbom:zos:language", "attls"),),
        file_path="policy.attls",
        line_numbers=(5,),
    )
    cbom = build_cyclonedx_cbom([plaintext, tls], deterministic=True)
    assert validate_cyclonedx_cbom(cbom) == []

    by_name = {
        c["name"]: c["cryptoProperties"]["protocolProperties"]["type"]
        for c in cbom["components"]
        if c["type"] == "cryptographic-asset"
    }
    assert by_name["FTP (Plaintext JCL Step)"] == "other"
    assert by_name["TLS 1.3"] == "tls"
