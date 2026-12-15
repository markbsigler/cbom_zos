"""Tests for HLASM normalization, crypto scanning, CBOM serialization, and CLI."""

import json
import sys
from collections.abc import Mapping
from datetime import UTC, date, datetime
from itertools import count
from pathlib import Path

import pytest

from cbom_hlasm import (
    CustomMacroRule,
    PolicyRuleId,
    RiskLevel,
    __version__,
    build_cyclonedx_cbom,
    build_diff_markdown_report,
    build_markdown_report,
    build_sarif_report,
    diff_cyclonedx_cboms,
    evaluate_findings,
    exceeds_threshold,
    load_policy_config,
    loads_policy_config,
    merge_cyclonedx_cboms,
    scan_paths,
)
from cbom_hlasm import scanner as scanner_mod
from cbom_hlasm.cli import main, scan_hlasm_file
from cbom_hlasm.listener import HLASMCBOMListener, SymbolContext
from cbom_hlasm.models import (
    AssetType,
    CipherMode,
    CryptoFinding,
    CryptoPrimitive,
    LogicalLine,
    MaterialType,
    ParseDiagnostic,
)
from cbom_hlasm.normalizer import SourceFormat, detect_source_format, normalize_hlasm
from cbom_hlasm.scanner import iter_hlasm_files, scan_hlasm_source
from cbom_hlasm.validation import validate_cyclonedx_cbom


def test_sample_paycrypt() -> None:
    samples_dir = Path(__file__).resolve().parents[1] / "samples"
    sample = samples_dir / "paycrypt.hlasm"
    findings = scan_hlasm_file(sample)
    cbom = build_cyclonedx_cbom(findings, app_name="PAYROLL-CRYPTO")

    assert validate_cyclonedx_cbom(cbom) == []
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    assert cbom["metadata"]["component"]["name"] == "PAYROLL-CRYPTO"
    assert cbom["metadata"]["tools"]["components"][0]["version"] == __version__

    assert all(c["type"] == "cryptographic-asset" for c in cbom["components"])
    names = {c["name"] for c in cbom["components"]}
    assert "AES-128-CBC" in names
    assert "SHA-512" in names
    assert "ICSF-HMAC" in names
    assert "RACF-R_datalib (IRRSDL00)" in names
    assert "AESKEY" in names

    # Root application component must not be duplicated inside top-level components
    app_ref = cbom["metadata"]["component"]["bom-ref"]
    comp_refs = [c["bom-ref"] for c in cbom["components"]]
    assert app_ref not in comp_refs
    assert len(comp_refs) == len(set(comp_refs))
    assert cbom["dependencies"] == [{"ref": app_ref, "dependsOn": comp_refs}]


def test_sample_showcase_full_coverage_copybook_config_and_listing() -> None:
    samples_dir = Path(__file__).resolve().parents[1] / "samples"
    sample = samples_dir / "paycrypt.hlasm"
    maclib = samples_dir / "maclib"
    cfg = load_policy_config(samples_dir / "cbom-hlasm.toml")

    report = scan_paths([sample], copybook_paths=[maclib], config=cfg)
    assert report.parse_errors == 0

    cbom = build_cyclonedx_cbom(
        report.findings,
        app_name="PAYROLL-CRYPTO",
        app_version="2.4.0",
        metadata_properties=report.to_metadata_properties(),
        include_csect_hierarchy=True,
    )
    assert validate_cyclonedx_cbom(cbom) == []

    csects = {c["name"] for c in cbom["components"] if c["type"] == "library"}
    assert csects == {"PAYCRYPT", "PAYPQC", "PAYTLS", "PAYLEG"}

    assets = {
        c["name"]: c for c in cbom["components"] if c["type"] == "cryptographic-asset"
    }
    for expected in (
        "AES-128-CBC",
        "AES-256-GCM",
        "AES-256-CTR",
        "SHA-512",
        "SHA3-256",
        "CMAC-AES-256",
        "CPACF-TRNG",
        "ECDSA-P384",
        "ML-DSA-65 (CSNDDSG)",
        "ML-KEM-768 (CSNFPKG)",
        "AES-CBC (CSNBSAE)",
        "AES-CBC (CSFPSKD)",
        "ICSF-Key-Label (PAYROLL.MASTER.AES256.KEY)",
        "RACF-R_datalib (IRRSDL00)",
        "RACF-R_PKIServ (IRRSPX00)",
        "System-SSL TLS 1.3 (GSK_PROTOCOL_TLSV1_3)",
        "System-SSL TLS 1.0 (GSK_PROTOCOL_TLSV1_0)",
        "zOS-AT-TLS (SIOCTTLSCTL)",
        "CORP-AES-256-GCM",
        "AESKEY",
        "CBC_IV",
        "CPY_SALT",
        "DEA-CBC",
    ):
        assert expected in assets

    # Verify all 7 policy rule IDs and the audited suppression are exercised
    assessments = evaluate_findings(
        report.findings, config=cfg, today=date(2026, 12, 11)
    )
    rule_ids = {a.rule_id for a in assessments}
    assert rule_ids == set(PolicyRuleId)
    suppressed = [a for a in assessments if a.suppressed]
    assert len(suppressed) == 1
    assert suppressed[0].finding.name == "DEA-CBC"
    assert suppressed[0].finding.csect == "PAYLEG"

    # Verify the ASMA90 SYSPRINT listing sample parses with zero errors
    lst_report = scan_paths([samples_dir / "paycrypt.lst"])
    assert lst_report.parse_errors == 0
    lst_names = {f.name for f in lst_report.findings}
    assert lst_names == {
        "AES-256-CBC",
        "AES-CBC (CSNBSAE)",
        "ICSF-Key-Label (PAYROLL.LISTING.AES256.KEY)",
    }


def test_normalize_hlasm_comments_continuations_and_eof() -> None:
    line1 = "* FULL-LINE COMMENT".ljust(72) + "00010000"
    line2 = "  .* MACRO COMMENT".ljust(72) + "00020000"
    line3 = "         CALL  CSNBHMAC,(A,".ljust(71) + "X00030000"
    line4 = "               B),VL".ljust(72) + "00040000"
    line5 = "         END   MOD".ljust(71) + "X00050000"
    raw = "\n".join([line1, line2, line3, line4, line5])

    normalized, line_map = normalize_hlasm(raw)

    assert "COMMENT" not in normalized
    assert "00030000" not in normalized
    assert line_map[1].text == "         CALL  CSNBHMAC,(A,B),VL"
    assert (line_map[1].start_line, line_map[1].end_line) == (3, 4)
    assert line_map[2].text == "         END   MOD"
    assert (line_map[2].start_line, line_map[2].end_line) == (5, 5)


@pytest.mark.parametrize(
    ("setup_insn", "expected_name"),
    [
        ("         LHI   R0,X'12'", "AES-128-CBC"),
        ("         LHI   R0,B'10100'", "AES-256-CBC"),
        ("         XR    R0,R0", "CPACF-KMC-Query"),
        ("         LHI   R0,X'ZZ'", "CPACF-KMC-BlockCipher"),
        ("         LHI   R0,B'2'", "CPACF-KMC-BlockCipher"),
    ],
)
def test_cpacf_r0_immediate_parsing_and_malformed_fallback(
    setup_insn: str, expected_name: str
) -> None:
    source = f"{setup_insn}\n         KMC   R2,R4\n"
    findings = scan_hlasm_source(source)

    assert len(findings) == 1
    assert findings[0].name == expected_name


def test_cpacf_r0_clobbered_by_branch_falls_back_to_default() -> None:
    source = "\n".join(
        [
            "         LHI   R0,18",
            "         BASR  R14,R15",
            "         KMC   R2,R4",
        ]
    )
    findings = scan_hlasm_source(source)

    assert len(findings) == 1
    assert findings[0].name == "CPACF-KMC-BlockCipher"


def test_lowercase_hlasm_is_parsed() -> None:
    source = "         la    r0,18\n         kmc   r2,r4\n"
    findings = scan_hlasm_source(source)

    assert len(findings) == 1
    assert findings[0].name == "AES-128-CBC"
    assert findings[0].mode is CipherMode.CBC


def test_icsf_racf_and_dc_avoid_substring_false_positives() -> None:
    source = "\n".join(
        [
            "         L     R1,MY_CSNBHMAC_LEN",
            "         L     R2,NOT_IRRSDL00",
            "AES_PTR  DC    A(MAXLEN)",
            "KEY_PTR  DC    A(CALCLEN)",
            "AES_IV   DC    XL16'00112233445566778899AABBCCDDEEFF'",
            "         CALL  GSK_ENVIRONMENT_OPEN,(ENVHDL)",
        ]
    )
    findings = scan_hlasm_source(source)

    assert {(f.asset_type, f.name, f.material_type) for f in findings} == {
        (
            AssetType.RELATED_CRYPTO_MATERIAL,
            "AES_IV",
            MaterialType.INITIALIZATION_VECTOR,
        ),
        (AssetType.PROTOCOL, "System-SSL (GSK_ENVIRONMENT_OPEN)", None),
    }


def test_cpacf_decrypt_modifier_bit_and_xts_schema_compliance() -> None:
    source = "\n".join(
        [
            "         LHI   R0,X'12'",
            "         KMC   R2,R4",
            "         LHI   R0,X'92'",
            "         KMC   R2,R4",
            "         LHI   R0,X'94'",
            "         KMA   R2,R4,R6",
            "         LHI   R0,50",
            "         KM    R2,R4",
        ]
    )
    findings = scan_hlasm_source(source)

    assert findings[0].name == "AES-128-CBC"
    assert findings[0].crypto_functions == ("encrypt",)
    assert findings[1].name == "AES-128-CBC"
    assert findings[1].crypto_functions == ("decrypt",)
    assert findings[2].name == "AES-256-GCM"
    assert findings[2].crypto_functions == ("decrypt", "verify")
    assert findings[3].name == "AES-128-XTS"
    assert findings[3].mode is CipherMode.OTHER

    cbom = build_cyclonedx_cbom(findings)
    assert validate_cyclonedx_cbom(cbom) == []
    # Merged AES-128-CBC component aggregates both encrypt and decrypt functions
    aes_cbc = next(
        c
        for c in cbom["components"]
        if c["type"] == "cryptographic-asset" and c["name"] == "AES-128-CBC"
    )
    assert aes_cbc["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"] == [
        "encrypt",
        "decrypt",
    ]


def test_racf_datalib_admin_and_pkiserv_services() -> None:
    source = "\n".join(
        [
            "         CALL  IRRSDL00,(PARM)",
            "         CALL  IRRSDL64,(PARM)",
            "         CALL  IRRSEQ00,(PARM)",
            "         CALL  IRRSPX00,(PARM)",
        ]
    )
    findings = scan_hlasm_source(source)
    names = {f.name for f in findings}
    assert names == {
        "RACF-R_datalib (IRRSDL00)",
        "RACF-R_datalib (IRRSDL64)",
        "RACF-R_admin (IRRSEQ00)",
        "RACF-R_PKIServ (IRRSPX00)",
    }
    cbom = build_cyclonedx_cbom(findings)
    assert validate_cyclonedx_cbom(cbom) == []


def test_phase2_extended_cpacf_instructions_and_pqc_metadata() -> None:
    source = "\n".join(
        [
            "         LHI   R0,X'1A'",
            "         KMF   R2,R4",
            "         LHI   R0,X'94'",
            "         KMO   R2,R4",
            "         LHI   R0,X'03'",
            "         PRNO  R2,R4",
            "         LHI   R0,X'83'",
            "         PRNO  R2,R4",
            "         LHI   R0,X'72'",
            "         PRNO  R2,R4",
            "         LHI   R0,X'09'",
            "         KDSA  R0,R2",
            "         LHI   R0,X'28'",
            "         KDSA  R0,R2",
            "         LHI   R0,X'24'",
            "         KLMD  R0,R2",
            "         LHI   R0,X'71'",
            "         KMAC  R0,R2",
            "         LHI   R0,X'50'",
            "         PCC",
            "         LHI   R0,X'14'",
            "         PCKMO",
        ]
    )
    findings = scan_hlasm_source(source)
    by_name = {f.name: f for f in findings}

    assert "AES-128-CFB" in by_name
    assert ("cbom:hlasm:key-protection", "protected") in by_name[
        "AES-128-CFB"
    ].properties
    assert by_name["AES-256-OFB"].crypto_functions == ("decrypt",)
    assert by_name["SHA-512-DRNG"].primitive is CryptoPrimitive.DRBG
    assert by_name["CPACF-TRNG"].primitive is CryptoPrimitive.DRBG
    assert by_name["ECDSA-P256"].curve == "secp256r1"
    assert by_name["ECDSA-P256"].nist_quantum_security_level == 0
    assert by_name["Ed25519"].curve == "edwards25519"
    assert by_name["Ed25519"].oid == "1.3.101.112"
    assert by_name["SHAKE-128"].primitive is CryptoPrimitive.XOF
    assert by_name["HMAC-SHA-256"].oid == "1.2.840.113549.2.9"
    assert by_name["X25519"].primitive is CryptoPrimitive.KEY_AGREE
    assert by_name["PCKMO-AES-256-KeyWrap"].nist_quantum_security_level == 5

    cbom = build_cyclonedx_cbom(findings)
    assert validate_cyclonedx_cbom(cbom) == []


def test_phase2_icsf_64bit_pkcs11_and_system_ssl_enrichment() -> None:
    source = "\n".join(
        [
            "         CALL  CSNESAE,(PARMS)",
            "         CALL  CSNFDSG,(PARMS)",
            "         CALL  CSFPSKE,(PARMS)",
            "         CALL  CSFPPKS6,(PARMS)",
            "         CALL  GSK_ATTRIBUTE_SET_ENUM,(HDL,GSK_PROTOCOL_TLSV1_3)",
            "         CALL  GSK_OPEN_KEYRING,(RING)",
            "         CALL  GSK_SIGN_DATA,(PARMS)",
        ]
    )
    findings = scan_hlasm_source(source)
    by_name = {f.name: f for f in findings}

    assert "ICSF-Symmetric-Alg-Encipher" in by_name
    assert ("cbom:hlasm:addressing-mode", "64-bit") in by_name[
        "ICSF-Symmetric-Alg-Encipher"
    ].properties
    assert "ICSF-Digital-Sig-Gen" in by_name
    assert "ICSF-PKCS11-Secret-Key-Encrypt" in by_name
    assert ("cbom:hlasm:icsf-api", "pkcs11") in by_name[
        "ICSF-PKCS11-Private-Key-Sign"
    ].properties
    assert (
        by_name["System-SSL TLS 1.3 (GSK_PROTOCOL_TLSV1_3)"].protocol_version == "1.3"
    )
    assert (
        by_name["System-SSL PKI (GSK_OPEN_KEYRING)"].asset_type is AssetType.CERTIFICATE
    )
    assert (
        by_name["System-SSL Signature (GSK_SIGN_DATA)"].primitive
        is CryptoPrimitive.SIGNATURE
    )

    cbom = build_cyclonedx_cbom(findings)
    assert validate_cyclonedx_cbom(cbom) == []


def test_phase3_icsf_ruleary_pqc_and_csect_attribution() -> None:
    source = "\n".join(
        [
            "PQCSVC   CSECT",
            "         CALL  CSNBSAE,(RC,RSN,EXL,EXD,RCNT,GCMRULE),VL",
            "         CALL  CSNDDSG,(RC,RSN,EXL,EXD,RCNT,PQCRULE),VL",
            "         CALL  CSNBOWH,(RC,RSN,EXL,EXD,RCNT,SHARULE),VL",
            "GCMRULE  DC    CL8'AES     ',CL8'GCM     '",
            "PQCRULE  DC    CL8'ML-DSA-65'",
            "SHARULE  DC    CL8'SHA-256 '",
            "         END   PQCSVC",
        ]
    )
    findings = scan_hlasm_source(source)
    by_name = {f.name: f for f in findings}

    assert "AES-GCM (CSNBSAE)" in by_name
    assert by_name["AES-GCM (CSNBSAE)"].primitive is CryptoPrimitive.AE
    assert by_name["AES-GCM (CSNBSAE)"].mode is CipherMode.GCM
    assert by_name["AES-GCM (CSNBSAE)"].csect == "PQCSVC"
    assert not by_name["AES-GCM (CSNBSAE)"].unresolved

    assert "ML-DSA-65 (CSNDDSG)" in by_name
    pqc = by_name["ML-DSA-65 (CSNDDSG)"]
    assert pqc.oid == "2.16.840.1.101.3.4.3.18"
    assert pqc.nist_quantum_security_level == 3
    assert pqc.parameter_set_id == "65"

    assert "SHA-256 (CSNBOWH)" in by_name
    assert by_name["SHA-256 (CSNBOWH)"].oid == "2.16.840.1.101.3.4.2.1"

    cbom = build_cyclonedx_cbom(findings)
    assert validate_cyclonedx_cbom(cbom) == []
    assert all(
        "CSECT=PQCSVC" in occ.get("additionalContext", "")
        for comp in cbom["components"]
        if comp["type"] == "cryptographic-asset"
        for occ in comp["evidence"]["occurrences"]
    )


def test_phase3_dataflow_equ_expr_vcon_and_retry_loop() -> None:
    source = "\n".join(
        [
            "DATAFLOW CSECT",
            "AES128   EQU   18",
            "DEC_BIT  EQU   X'80'",
            "AES_DEC  EQU   AES128+DEC_BIT",
            "         LHI   R2,AES128",
            "         LR    R0,R2",
            "         OILL  R0,X'80'",
            "ENCLOOP  KMC   R2,R4",
            "         BO    ENCLOOP",
            "         L     R0,=F'20'",
            "         KMA   R2,R4,R6",
            "         L     R15,=V(CSNBHMAC)",
            "         BASR  R14,R15",
            "         L     R15,V_OWH",
            "         BALR  R14,R15",
            "         LINK  EP=CSNDPKE",
            "V_OWH    DC    V(CSNBOWH)",
            "V_UNUSED DC    V(IRRSDL64)",
        ]
    )
    findings = scan_hlasm_source(source)
    by_name = {f.name: f for f in findings}

    assert by_name["AES-128-CBC"].crypto_functions == ("decrypt",)
    assert by_name["AES-256-GCM"].crypto_functions == ("encrypt", "tag")
    assert "ICSF-HMAC" in by_name
    assert "ICSF-One-Way-Hash" in by_name
    assert "ICSF-PKA-Encrypt" in by_name
    assert "RACF-R_datalib (IRRSDL64)" in by_name

    # V_OWH was resolved at BALR, so CSNBOWH must not be double-reported at DC V(...)
    owh_findings = [f for f in findings if f.name == "ICSF-One-Way-Hash"]
    assert len(owh_findings) == 1
    assert owh_findings[0].symbols == ("BALR", "CSNBOWH")

    cbom = build_cyclonedx_cbom(findings)
    assert validate_cyclonedx_cbom(cbom) == []


def test_phase3_hardcoded_material_heuristics_and_bit_size() -> None:
    source = "\n".join(
        [
            "DRIVER   DC    CL8'IBMDRV01'",
            "ARCHIVE  DC    CL4'DATA'",
            "AES_MSG  DC    C'AES ENCRYPT FAILED'",
            "KEY_LEN  DC    F'16'",
            "AES_KEY  DC    XL32'00112233445566778899AABBCCDDEEFF"
            "00112233445566778899AABBCCDDEEFF'",
            "GCM_IV   DC    XL12'0102030405060708090A0B0C'",
        ]
    )
    findings = scan_hlasm_source(source, source_format=SourceFormat.FREE)
    by_name = {f.name: f for f in findings}

    assert set(by_name) == {"AES_KEY", "GCM_IV"}
    assert by_name["AES_KEY"].material_size_bits == 256
    assert by_name["GCM_IV"].material_type is MaterialType.INITIALIZATION_VECTOR
    assert by_name["GCM_IV"].material_size_bits == 96

    cbom = build_cyclonedx_cbom(findings)
    assert validate_cyclonedx_cbom(cbom) == []
    aes_key_comp = next(
        c
        for c in cbom["components"]
        if c["type"] == "cryptographic-asset" and c["name"] == "AES_KEY"
    )
    assert (
        aes_key_comp["cryptoProperties"]["relatedCryptoMaterialProperties"]["size"]
        == 256
    )


def test_phase3_copybook_resolution_free_format_and_pds_members(
    tmp_path: Path,
) -> None:
    maclib = tmp_path / "maclib"
    maclib.mkdir()
    (maclib / "MYEQUS.mac").write_text(
        "MYGCM    EQU   20\nMYRULE   DC    CL8'ML-KEM-768'\n",
        encoding="utf-8",
    )

    pds_dir = tmp_path / "pds"
    pds_dir.mkdir()
    member = pds_dir / "PAYMOD01"
    member.write_text(
        "\n".join(
            [
                "         COPY  MYEQUS",
                "         LHI   R0,MYGCM",
                "         KMA   R2,R4,R6",
                "         CALL  CSNDPKG,(RC,RSN,MYRULE)",
            ]
        ),
        encoding="utf-8",
    )
    (pds_dir / "BINLOAD").write_bytes(b"\x00\x01\x02BINARY_OBJECT")

    discovered = list(iter_hlasm_files([pds_dir], include_extensionless=True))
    assert discovered == [member]

    findings = scan_hlasm_file(member, copybook_paths=[maclib])
    names = {f.name for f in findings}
    assert "AES-256-GCM" in names
    assert "ML-KEM-768 (CSNDPKG)" in names

    # Fixed-format quoted string continuation preserves trailing spaces inside quotes
    line1 = "RULE1    DC    CL16'AES".ljust(71) + "X00010000"
    line2 = " " * 15 + "GCM     '".ljust(56) + " 00020000"
    norm_text, _ = normalize_hlasm(
        f"{line1}\n{line2}\n", source_format=SourceFormat.FIXED
    )
    assert "CL16'AES" in norm_text
    assert "GCM     '" in norm_text

    # Auto-detects FREE format for lines > 80 chars
    long_line = (
        "         CALL  CSNBSAE,(RETCD,RSNCD,EXITLEN,EXITDATA,RULECNT,RULEARY,"
        "KEYID,TEXTLEN,TEXT,CHAINLEN,CHAINDAT)\n"
    )
    assert len(long_line.strip()) > 80
    free_findings = scan_hlasm_source(long_line, source_format=SourceFormat.AUTO)
    assert any(f.name == "ICSF-Symmetric-Alg-Encipher" for f in free_findings)


def test_cbom_deduplicates_findings_and_supports_deterministic_hooks() -> None:
    f1 = CryptoFinding(
        asset_type=AssetType.ALGORITHM,
        name="AES-256-GCM",
        primitive=CryptoPrimitive.AE,
        parameter_set_id="256",
        mode=CipherMode.GCM,
        crypto_functions=("encrypt", "tag"),
        file_path="a.hlasm",
        line_numbers=(10,),
        symbols=("KMA", "R0=20"),
        context_snippet="KMA R2,R4,R6",
    )
    f2 = CryptoFinding(
        asset_type=AssetType.ALGORITHM,
        name="AES-256-GCM",
        primitive=CryptoPrimitive.AE,
        parameter_set_id="256",
        mode=CipherMode.GCM,
        crypto_functions=("decrypt", "verify"),
        file_path="b.hlasm",
        line_numbers=(42,),
        symbols=("KMA", "R0=148"),
        context_snippet="KMA R2,R4,R6",
    )
    counter = count(1)
    fixed_ts = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)

    cbom = build_cyclonedx_cbom(
        [f1, f2],
        app_name="TEST-APP",
        app_version="9.9.9",
        timestamp=fixed_ts,
        id_factory=lambda: f"id-{next(counter)}",
    )

    assert cbom["metadata"]["timestamp"] == "2026-01-02T03:04:05+00:00"
    assert cbom["metadata"]["component"]["bom-ref"] == "app-id-1"
    assert len(cbom["components"]) == 1
    comp = cbom["components"][0]
    assert comp["bom-ref"] == "crypto-id-2"
    assert comp["type"] == "cryptographic-asset"
    assert len(comp["evidence"]["occurrences"]) == 2
    assert cbom["dependencies"] == [{"ref": "app-id-1", "dependsOn": ["crypto-id-2"]}]


def test_cli_directory_scan_and_output_file(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "mod.hlasm").write_text(
        "         LHI   R0,2\n         KIMD  R2,R4\n", encoding="utf-8"
    )
    (src_dir / "ignore.txt").write_text("         CALL  CSNBHMAC\n", encoding="utf-8")
    out_file = tmp_path / "out.cbom.json"

    exit_code = main([str(src_dir), "--app-name", "DIR-APP", "-o", str(out_file)])

    assert exit_code == 0
    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert data["metadata"]["component"]["name"] == "DIR-APP"
    assert [c["name"] for c in data["components"]] == ["SHA-256"]


def test_cli_nonexistent_target_returns_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "does_not_exist.hlasm"

    exit_code = main([str(missing)])

    assert exit_code == 2
    assert "does not exist" in capsys.readouterr().err


def test_phase4_policy_engine_and_fail_on_gate(tmp_path: Path) -> None:
    source = "\n".join(
        [
            "POLMOD   CSECT",
            "         LHI   R0,1",
            "         KM    R2,R4",  # DEA-ECB -> critical weak algo
            "         LHI   R0,18",
            "         KM    R2,R4",  # AES-128-ECB -> critical ECB mode
            "         LHI   R0,2",
            "         KDSA  R2,R4",  # ECDSA-Verify-P384 -> high quantum-vulnerable
            "         LHI   R0,20",
            "         KMA   R2,R4,R6",  # AES-256-GCM -> low quantum-safe
            "         CALL  CSNBSAE,(RC,RSN,EXL,EXD,RCNT,UNK)",  # unresolved -> medium
            "         CALL  GSK_ENVIRONMENT_OPEN",
            "TLS10    DC    C'GSK_PROTOCOL_TLSV1'",  # deprecated TLS -> critical
            "AES_KEY  DC    XL16'00112233445566778899AABBCCDDEEFF'",  # hardcoded key
        ]
    )
    findings = scan_hlasm_source(source)
    assessments = evaluate_findings(findings)
    by_name = {a.finding.name: a for a in assessments}

    assert by_name["DEA"].rule_id is PolicyRuleId.WEAK_ALGORITHM
    assert by_name["DEA"].risk is RiskLevel.CRITICAL
    assert by_name["AES-128"].rule_id is PolicyRuleId.INSECURE_MODE
    assert by_name["AES-128"].risk is RiskLevel.CRITICAL
    assert by_name["ECDSA-P384"].rule_id is PolicyRuleId.QUANTUM_VULNERABLE
    assert by_name["ECDSA-P384"].risk is RiskLevel.HIGH
    assert (
        by_name["ICSF-Symmetric-Alg-Encipher"].rule_id is PolicyRuleId.UNRESOLVED_SITE
    )
    assert by_name["ICSF-Symmetric-Alg-Encipher"].risk is RiskLevel.MEDIUM
    assert by_name["AES-256-GCM"].rule_id is PolicyRuleId.APPROVED
    assert by_name["AES-256-GCM"].risk is RiskLevel.LOW
    assert by_name["AES_KEY"].rule_id is PolicyRuleId.HARDCODED_MATERIAL
    assert by_name["AES_KEY"].risk is RiskLevel.CRITICAL
    assert any(a.rule_id is PolicyRuleId.DEPRECATED_PROTOCOL for a in assessments)
    assert exceeds_threshold(assessments, RiskLevel.CRITICAL)

    # CLI --fail-on gate returns 1 on weak code and 0 on clean quantum-safe code
    weak_file = tmp_path / "weak.hlasm"
    weak_file.write_text(source, encoding="utf-8")
    out_cbom = tmp_path / "weak.cbom.json"
    assert (
        main(
            [
                str(weak_file),
                "--validate",
                "--fail-on",
                "critical",
                "-o",
                str(out_cbom),
            ]
        )
        == 1
    )
    assert out_cbom.is_file()

    clean_file = tmp_path / "clean.hlasm"
    clean_file.write_text(
        "         LHI   R0,20\n         KMA   R2,R4,R6\n", encoding="utf-8"
    )
    assert main([str(clean_file), "--validate", "--fail-on", "medium"]) == 0


def test_phase4_sarif_and_markdown_reporters(tmp_path: Path) -> None:
    sample = Path(__file__).resolve().parents[1] / "samples" / "paycrypt.hlasm"
    sarif_out = tmp_path / "report.sarif.json"
    md_out = tmp_path / "report.md"

    assert (
        main(
            [
                str(sample),
                "--output-format",
                "sarif",
                "--include-low",
                "-o",
                str(sarif_out),
            ]
        )
        == 0
    )
    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "cbom-hlasm"
    assert len(run["results"]) >= 5
    assert any(
        r["ruleId"] == PolicyRuleId.HARDCODED_MATERIAL.value for r in run["results"]
    )

    # Default SARIF (include_low=False) omits low-risk entries
    assessments = evaluate_findings(scan_hlasm_file(sample))
    filtered_sarif = build_sarif_report(assessments, include_low=False)
    filtered_results = filtered_sarif["runs"][0]["results"]
    assert all(r["level"] != "note" for r in filtered_results)

    assert (
        main(
            [
                str(sample),
                "--app-name",
                "PAYCRYPT-AUDIT",
                "--output-format",
                "markdown",
                "-o",
                str(md_out),
            ]
        )
        == 0
    )
    md_text = md_out.read_text(encoding="utf-8")
    assert "# HLASM Cryptographic Bill of Materials — PAYCRYPT-AUDIT" in md_text
    assert "## Executive Summary" in md_text
    assert "## Cryptographic Inventory" in md_text
    assert "AES-128-CBC" in md_text

    # Direct API smoke check
    assert "Files scanned | 1" in build_markdown_report(assessments, files_scanned=1)


def test_phase4_parallel_scan_audit_metadata_and_cbom_merge(tmp_path: Path) -> None:
    d1 = tmp_path / "app1"
    d2 = tmp_path / "app2"
    d1.mkdir()
    d2.mkdir()
    (d1 / "a.hlasm").write_text(
        "         LHI   R0,20\n         KMA   R2,R4,R6\n", encoding="utf-8"
    )
    (d1 / "b.hlasm").write_text(
        "         LHI   R0,2\n         KIMD  R2,R4\n", encoding="utf-8"
    )
    (d2 / "c.hlasm").write_text(
        "         LHI   R0,148\n         KMA   R2,R4,R6\n", encoding="utf-8"
    )

    serial = scan_paths([d1], jobs=1)
    parallel = scan_paths([d1], jobs=2)
    assert serial.files_scanned == 2
    assert parallel.files_scanned == 2
    assert [f.name for f in serial.findings] == [f.name for f in parallel.findings]

    cbom1_path = tmp_path / "cbom1.json"
    cbom2_path = tmp_path / "cbom2.json"
    merged_path = tmp_path / "enterprise.cbom.json"

    assert main([str(d1), "--jobs", "2", "--validate", "-o", str(cbom1_path)]) == 0
    assert main([str(d2), "--validate", "-o", str(cbom2_path)]) == 0

    cbom1 = json.loads(cbom1_path.read_text(encoding="utf-8"))
    meta_props = {p["name"]: p["value"] for p in cbom1["metadata"]["properties"]}
    assert meta_props["cbom:hlasm:files-scanned"] == "2"

    assert (
        main(
            [
                "--merge",
                "--validate",
                "--app-name",
                "ENTERPRISE-ZOS",
                str(cbom1_path),
                str(cbom2_path),
                "-o",
                str(merged_path),
            ]
        )
        == 0
    )
    merged = json.loads(merged_path.read_text(encoding="utf-8"))
    assert validate_cyclonedx_cbom(merged) == []
    assert merged["metadata"]["component"]["name"] == "ENTERPRISE-ZOS"

    # AES-256-GCM from app1 (encrypt) and app2 (decrypt) deduplicated into 1 component
    gcm_comps = [c for c in merged["components"] if c["name"] == "AES-256-GCM"]
    assert len(gcm_comps) == 1
    assert len(gcm_comps[0]["evidence"]["occurrences"]) == 2
    gcm_funcs = set(
        gcm_comps[0]["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"]
    )
    assert {"encrypt", "decrypt"}.issubset(gcm_funcs)

    # Direct API check on merge_cyclonedx_cboms
    direct_merged = merge_cyclonedx_cboms(
        [cbom1, json.loads(cbom2_path.read_text(encoding="utf-8"))]
    )
    assert validate_cyclonedx_cbom(direct_merged) == []


def test_review_fix1_grammar_operands_and_no_silent_remark_swallow(
    tmp_path: Path,
) -> None:
    source = "\n".join(
        [
            "GRAMMOD  CSECT",
            "SAVEA    DS    18F",
            "         LHI   R0,18",
            "         L     R0,0(R1)",  # numeric base-displacement must clear R0
            "         KMC   R2,R4",
            "         LHI   R0,18",
            "         L     R0,4(,R13)",  # omitted index register must clear R0
            "         KMC   R2,R4",
            "         LHI   R0,-1",  # unary minus parses cleanly
            "         CALL  CSNBSAE,(RC,RSN,,EXD,RCNT,GCMRULE),VL",  # omitted arg
            "GCMRULE  DC    CL8'AES     ',CL8'GCM     '",
            "AESKEY   DC    2X'0011223344556677'",  # duplicated hex literal = 128 bits
            "         END   GRAMMOD",
        ]
    )
    findings = scan_hlasm_source(source)
    kmc_findings = [f for f in findings if f.symbols and f.symbols[0] == "KMC"]
    assert len(kmc_findings) == 2
    assert all(f.unresolved for f in kmc_findings)

    by_name = {f.name: f for f in findings}
    assert "AES-GCM (CSNBSAE)" in by_name
    assert "AESKEY" in by_name
    assert by_name["AESKEY"].material_size_bits == 128

    # Genuinely malformed operand syntax is no longer silently swallowed with 0 errors
    bad_file = tmp_path / "bad.hlasm"
    bad_file.write_text("         CALL  (UNCLOSED\n", encoding="utf-8")
    assert scan_paths([bad_file]).parse_errors > 0


def test_review_fix2_cli_validate_handles_missing_jsonschema(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from cbom_hlasm import validation  # noqa: PLC0415

    src = tmp_path / "m.hlasm"
    src.write_text("         LHI   R0,2\n         KIMD  R2,R4\n", encoding="utf-8")
    validation._load_validator.cache_clear()
    monkeypatch.setitem(sys.modules, "jsonschema", None)
    try:
        exit_code = main([str(src), "--validate"])
    finally:
        validation._load_validator.cache_clear()

    assert exit_code == 3
    assert "jsonschema" in capsys.readouterr().err


def test_review_fix3_iter_hlasm_files_prunes_hidden_directories(
    tmp_path: Path,
) -> None:
    git_dir = tmp_path / ".git" / "logs"
    git_dir.mkdir(parents=True)
    (tmp_path / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (git_dir / "HEAD").write_text("0000 commit\n", encoding="utf-8")

    venv_dir = tmp_path / ".venv" / "lib"
    venv_dir.mkdir(parents=True)
    (venv_dir / "vendor.s").write_text("         KMC   R2,R4\n", encoding="utf-8")

    src_dir = tmp_path / "src"
    src_dir.mkdir()
    pds_member = src_dir / "PAYMOD"
    pds_member.write_text("         KMC   R2,R4\n", encoding="utf-8")
    (src_dir / ".hidden_member").write_text("         KMC   R2,R4\n", encoding="utf-8")

    discovered = list(iter_hlasm_files([tmp_path], include_extensionless=True))
    assert discovered == [pds_member]


def test_review_fix4_copybook_dedup_and_occurrence_dedup(tmp_path: Path) -> None:
    maclib = tmp_path / "maclib"
    maclib.mkdir()
    (maclib / "SHARED.cpy").write_text(
        "AES_KEY  DC    XL16'00112233445566778899AABBCCDDEEFF'\n"
        "         CALL  (UNCLOSED\n",
        encoding="utf-8",
    )

    src = tmp_path / "src"
    src.mkdir()
    for idx in range(3):
        (src / f"mod{idx}.hlasm").write_text(
            "         COPY  SHARED\n         LHI   R0,2\n         KIMD  R2,R4\n",
            encoding="utf-8",
        )

    # Multi-file scan with external copybook dir emits SHARED findings/errors once
    ext_report = scan_paths([src], copybook_paths=[maclib], jobs=2)
    key_findings = [f for f in ext_report.findings if f.name == "AES_KEY"]
    assert len(key_findings) == 1
    assert ext_report.parse_errors == 1

    # Scanning parent dir (which also contains maclib/SHARED.cpy) still emits once
    tree_report = scan_paths([tmp_path], copybook_paths=[maclib])
    assert sum(1 for f in tree_report.findings if f.name == "AES_KEY") == 1
    assert tree_report.parse_errors == 1

    # Direct build_cyclonedx_cbom also deduplicates identical occurrences
    dup_finding = key_findings[0]
    cbom = build_cyclonedx_cbom([dup_finding, dup_finding])
    assert len(cbom["components"]) == 1
    first_comp = cbom["components"][0]
    assert first_comp["type"] == "cryptographic-asset"
    assert len(first_comp["evidence"]["occurrences"]) == 1


def test_review_fix5_oilh_la_expressions_and_volatile_clobbering() -> None:
    source = "\n".join(
        [
            "AES128   EQU   18",
            "DEC_BIT  EQU   X'80'",
            # 1. OILH sets bits 32-47, leaving low byte (encrypt) untouched
            "         LHI   R0,AES128",
            "         OILH  R0,X'0080'",
            "         KMC   R2,R4",
            # 2. LA with parenthesized constant expression resolves decrypt
            "         LA    R0,(AES128+DEC_BIT)",
            "         KMC   R2,R4",
            # 3. LA with non-zero base register is runtime address -> unresolved
            "         LA    R0,AES128(R5)",
            "         KMC   R2,R4",
            # 4. LINKX clobbers volatile R0 -> unresolved
            "         LHI   R0,AES128",
            "         LINKX EP=CSNBHMAC",
            "         KMC   R2,R4",
            # 5. LOAD EPLOC= without EP= clobbers volatile R0 -> unresolved
            "         LHI   R0,AES128",
            "         LOAD  EPLOC=MODNAME",
            "         KMC   R2,R4",
        ]
    )
    findings = scan_hlasm_source(source)
    kmcs = [f for f in findings if f.symbols and f.symbols[0] == "KMC"]
    assert len(kmcs) == 5

    assert kmcs[0].name == "AES-128-CBC"
    assert kmcs[0].crypto_functions == ("encrypt",)
    assert kmcs[1].name == "AES-128-CBC"
    assert kmcs[1].crypto_functions == ("decrypt",)
    assert kmcs[2].unresolved
    assert kmcs[3].unresolved
    assert kmcs[4].unresolved


def test_review_fix6_no_duplicate_load_ep_or_ssl_vcon_findings() -> None:
    source = "\n".join(
        [
            "INDMOD   CSECT",
            # LOAD EP= followed by LR + BASR must report CSNBHMAC once at BASR
            "         LOAD  EP=CSNBHMAC",
            "         LR    R15,R0",
            "         BASR  R14,R15",
            # Uncalled LOAD EP= still emits once via deferred fallback
            "         LOAD  EP=IRRSDL64",
            # L =V(GSK*) + BASR must report GSK_ENVIRONMENT_OPEN once at BASR
            "         L     R15,=V(GSK_ENVIRONMENT_OPEN)",
            "         BASR  R14,R15",
            # DC V(GSK*) + L + BASR must report GSK_SECURE_SOC_INIT once at BASR
            "         L     R15,V_GSK",
            "         BASR  R14,R15",
            "V_GSK    DC    V(GSK_SECURE_SOC_INIT)",
            # Uncalled DC V(GSK*) still emits once via deferred fallback
            "V_GSK2   DC    V(GSK_ATTRIBUTE_SET_ENUM)",
            # Non-V-con GSK DC string constant still emits at DC
            "TLS13    DC    C'GSK_PROTOCOL_TLSV1_3'",
            "         END   INDMOD",
        ]
    )
    findings = scan_hlasm_source(source)

    hmac = [f for f in findings if f.name == "ICSF-HMAC"]
    assert len(hmac) == 1
    assert hmac[0].symbols == ("BASR", "CSNBHMAC")

    racf = [f for f in findings if "IRRSDL64" in f.name]
    assert len(racf) == 1
    assert racf[0].symbols == ("LOAD", "IRRSDL64")

    gsk_open = [f for f in findings if "GSK_ENVIRONMENT_OPEN" in f.symbols]
    assert len(gsk_open) == 1
    assert gsk_open[0].symbols == ("BASR", "GSK_ENVIRONMENT_OPEN")

    gsk_init = [f for f in findings if "GSK_SECURE_SOC_INIT" in f.symbols]
    assert len(gsk_init) == 1
    assert gsk_init[0].symbols == ("BASR", "GSK_SECURE_SOC_INIT")

    gsk_attr = [f for f in findings if "GSK_ATTRIBUTE_SET_ENUM" in f.symbols]
    assert len(gsk_attr) == 1
    assert gsk_attr[0].symbols == ("DC", "GSK_ATTRIBUTE_SET_ENUM")

    assert any(f.protocol_version == "1.3" for f in findings)


def test_review_fix7_ecc_csndedh_and_pckmo_classified_quantum_vulnerable() -> None:
    source = "\n".join(
        [
            "ECCMOD   CSECT",
            "         CALL  CSNDEDH,(RC,RSN)",
            "         CALL  CSNFEDH,(RC,RSN)",
            "         LHI   R0,32",
            "         PCKMO",
            "         LHI   R0,40",
            "         PCKMO",
            "         LHI   R0,20",
            "         PCKMO",
            "         END   ECCMOD",
        ]
    )
    findings = scan_hlasm_source(source)
    assessments = {a.finding.name: a for a in evaluate_findings(findings)}

    assert assessments["ICSF-ECC-Diffie-Hellman"].rule_id is (
        PolicyRuleId.QUANTUM_VULNERABLE
    )
    assert assessments["ICSF-ECC-Diffie-Hellman"].risk is RiskLevel.HIGH
    assert assessments["PCKMO-ECC-P256-KeyWrap"].rule_id is (
        PolicyRuleId.QUANTUM_VULNERABLE
    )
    assert assessments["PCKMO-ECC-P256-KeyWrap"].risk is RiskLevel.HIGH
    assert assessments["PCKMO-Ed25519-KeyWrap"].rule_id is (
        PolicyRuleId.QUANTUM_VULNERABLE
    )
    assert assessments["PCKMO-Ed25519-KeyWrap"].risk is RiskLevel.HIGH
    # Symmetric AES-256 PCKMO remains approved
    assert assessments["PCKMO-AES-256-KeyWrap"].rule_id is PolicyRuleId.APPROVED
    assert assessments["PCKMO-AES-256-KeyWrap"].risk is RiskLevel.LOW


def test_phase5_ssl_cipher_suites_icsf_padding_curves_key_labels_and_hierarchy() -> (
    None
):
    source = "\n".join(
        [
            "SSLMOD   CSECT",
            "GOODCIPH DC    C'13011302C02F'",
            "WEAKCIPH DC    C'352F0A05'",
            "         CALL  gsk_attribute_set_buffer,"
            "(ENVH,GSK_V3_CIPHER_SPECS_EXPANDED,GOODCIPH)",
            "         CALL  gsk_attribute_set_buffer,"
            "(ENVH,GSK_V3_CIPHER_SPECS,WEAKCIPH)",
            "         CALL  BPX1IOC,(FD,SIOCTTLSCTL,LEN,PARM)",
            "KEYMOD   CSECT",
            "AESRULE  DC    CL8'AES     ',CL8'CBC     ',CL8'PKCS-PAD',CL8'KEYLN32 '",
            "ECCRULE  DC    CL8'NIST-P384'",
            "PAYKEYL  DC    CL64'PROD.PAY.AES256.KEY'",
            "SIGKEYL  DC    CL64'PROD.PAY.ECDSA.P384'",
            "         CALL  CSNBSAE,(RC,RSN,EXL,EXD,RCNT,AESRULE,PAYKEYL)",
            "         CALL  CSNDDSG,(RC,RSN,EXL,EXD,RCNT,ECCRULE,SIGKEYL)",
            "         CALL  CSFPSKE,(RC,RSN,CKM_AES_CBC_PAD)",
            "         CALL  CSNBKGN2,(RC,RSN)",
            "         CALL  IRRSPK00,(RC,RSN)",
            "         END   SSLMOD",
        ]
    )
    findings = scan_hlasm_source(source, source_format=SourceFormat.FREE)
    by_name = {f.name: f for f in findings}

    # ICSF padding, key size, curve, PKCS#11 CKM_*, and extra CCA/RACF services
    aes = by_name["AES-256-CBC (CSNBSAE)"]
    assert aes.parameter_set_id == "256"
    assert aes.padding == "pkcs7"
    assert aes.classical_security_level == 256
    assert aes.nist_quantum_security_level == 5

    ecdsa = by_name["ECDSA-P384 (CSNDDSG)"]
    assert ecdsa.curve == "secp384r1"
    assert ecdsa.nist_quantum_security_level == 0

    pkcs11 = by_name["AES-CBC (CSFPSKE)"]
    assert pkcs11.padding == "pkcs7"
    assert "ICSF-Key-Generate2" in by_name
    assert "RACF-R_PKIServ-PKCS7 (IRRSPK00)" in by_name
    assert "zOS-AT-TLS (SIOCTTLSCTL)" in by_name

    # ICSF CKDS & PKDS key labels emitted as HSM-backed active related-crypto-material
    ckds_lbl = by_name["ICSF-Key-Label (PROD.PAY.AES256.KEY)"]
    assert ckds_lbl.material_id == "PROD.PAY.AES256.KEY"
    assert ckds_lbl.material_state == "active"
    assert ckds_lbl.secured_by_mechanism == "HSM"
    assert ("cbom:hlasm:key-store", "CKDS") in ckds_lbl.properties

    pkds_lbl = by_name["ICSF-Key-Label (PROD.PAY.ECDSA.P384)"]
    assert pkds_lbl.secured_by_mechanism == "HSM"
    assert ("cbom:hlasm:key-store", "PKDS") in pkds_lbl.properties

    # System SSL cipher suites parsed & weak suite flagged as CRITICAL
    good_ssl = by_name["System-SSL (GSK_V3_CIPHER_SPECS_EXPANDED)"]
    assert [cs.name for cs in good_ssl.cipher_suites] == [
        "TLS_AES_128_GCM_SHA256",
        "TLS_AES_256_GCM_SHA384",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    ]
    weak_ssl = by_name["System-SSL (GSK_V3_CIPHER_SPECS)"]
    assert any(
        cs.name == "TLS_RSA_WITH_3DES_EDE_CBC_SHA" for cs in weak_ssl.cipher_suites
    )

    assessments = {a.finding.name: a for a in evaluate_findings(findings)}
    assert assessments["System-SSL (GSK_V3_CIPHER_SPECS)"].risk is RiskLevel.CRITICAL
    assert (
        assessments["System-SSL (GSK_V3_CIPHER_SPECS)"].rule_id
        is PolicyRuleId.WEAK_ALGORITHM
    )
    assert assessments["System-SSL (GSK_V3_CIPHER_SPECS_EXPANDED)"].risk is (
        RiskLevel.LOW
    )
    assert assessments["ICSF-Key-Label (PROD.PAY.AES256.KEY)"].risk is RiskLevel.LOW

    # CycloneDX 1.6 schema validation with CSECT hierarchy + cipherSuites + securedBy
    cbom = build_cyclonedx_cbom(findings, include_csect_hierarchy=True)
    assert validate_cyclonedx_cbom(cbom) == []

    csect_comps = [c for c in cbom["components"] if c["type"] == "library"]
    assert {c["name"] for c in csect_comps} == {"SSLMOD", "KEYMOD"}
    dep_map = {d["ref"]: d["dependsOn"] for d in cbom["dependencies"]}
    app_ref = cbom["metadata"]["component"]["bom-ref"]
    assert "csect-SSLMOD" in dep_map[app_ref]
    assert "csect-KEYMOD" in dep_map[app_ref]
    assert dep_map["csect-SSLMOD"]
    assert dep_map["csect-KEYMOD"]


def test_phase6_cfg_register_meet_and_extended_zarch_ops() -> None:
    source = "\n".join(
        [
            "CFGMOD   CSECT",
            # Diamond merge with CONFLICTING R0 -> unresolved
            "         LTR   R2,R2",
            "         BZ    USEDES",
            "         LHI   R0,18",
            "         B     MERGE1",
            "USEDES   LHI   R0,1",
            "MERGE1   KMC   R2,R4",
            # Diamond merge with AGREEING R0 -> AES-128-CBC
            "         LTR   R3,R3",
            "         BZ    SAME2",
            "         LHI   R0,18",
            "         B     MERGE2",
            "SAME2    LHI   R0,18",
            "MERGE2   KMC   R2,R4",
            # NILL clears decrypt bit (0x92 & 0x7F -> 0x12 encrypt)
            "         LHI   R0,X'92'",
            "         NILL  R0,X'7F'",
            "         KMC   R2,R4",
            # LLILF + AHI arithmetic -> 18 + 2 = 20 (AES-256-CBC)
            "         LLILF R0,18",
            "         AHI   R0,2",
            "         KMC   R2,R4",
            "         END   CFGMOD",
        ]
    )
    findings = scan_hlasm_source(source)
    assert [f.name for f in findings] == [
        "CPACF-KMC-BlockCipher",
        "AES-128-CBC",
        "AES-128-CBC",
        "AES-256-CBC",
    ]
    assert findings[0].unresolved is True
    assert findings[1].unresolved is False
    assert findings[2].crypto_functions == ("encrypt",)
    assert findings[3].parameter_set_id == "256"


def test_phase6_reentrant_mfe_mfl_and_r1_plist_tracing() -> None:
    source = "\n".join(
        [
            "REENT    CSECT",
            # Dynamic MF=(E,DYNPL) populated via LA + ST
            "         LA    R2,AESRULE",
            "         ST    R2,DYNPL+8",
            "         LA    R3,PAYKEYL",
            "         ST    R3,DYNPL+12",
            "         CALL  CSNBSAE,MF=(E,DYNPL)",
            # Static MF=L list + MF=(E,STATPL)
            "         CALL  CSNBOWH,MF=(E,STATPL)",
            # Multi-line DC A(...) + LA R1 + BASR R14,R15
            "         LA    R1,ADDRPL",
            "         L     R15,=V(CSNBSAE)",
            "         BASR  R14,R15",
            "AESRULE  DC    CL8'AES     ',CL8'GCM     '",
            "SHARULE  DC    CL8'SHA-256 '",
            "PAYKEYL  DC    CL64'PROD.REENT.AES.KEY'",
            "DYNPL    DS    8F",
            "STATPL   CALL  ,(RC,RSN,SHARULE),MF=L",
            "ADDRPL   DC    A(RC)",
            "         DC    A(AESRULE)",
            "         END   REENT",
        ]
    )
    findings = scan_hlasm_source(source)
    by_name = {f.name: f for f in findings}

    assert "AES-GCM (CSNBSAE)" in by_name
    assert sum(1 for f in findings if f.name == "AES-GCM (CSNBSAE)") == 2
    assert "SHA-256 (CSNBOWH)" in by_name
    assert "ICSF-Key-Label (PROD.REENT.AES.KEY)" in by_name


def test_phase6_sysprint_listing_auto_detection_and_xref_exclusion() -> None:
    listing = "\n".join(
        [
            "1                                         HIGH LEVEL ASSEMBLER  PAGE 1",
            "  ACTIVE USINGS: NONE",
            "  LOC  OBJECT CODE    ADDR1 ADDR2  STMT   SOURCE STATEMENT",
            "000000                00000 00040     1 PAYLIST  CSECT",
            "000000 4100 0012            00012     2          LHI   R0,18",
            "000004 B92F 0024                      3          KMC   R2,R4",
            "                                      4          COPY  AESRULES",
            "000008 C1C5E240                       5+RULEARY  DC    CL8'AES     '",
            "000010 00000000                       6+         CALL  CSNBSAE,(RULEARY)",
            "1ORDINARY SYMBOL AND LITERAL CROSS REFERENCE                    PAGE 2",
            "000000 00000000                       7          CALL  CSNBSYE,(DES)",
        ]
    )
    assert detect_source_format(listing) is SourceFormat.LISTING
    findings = scan_hlasm_source(listing, source_format=SourceFormat.AUTO)
    by_name = {f.name: f for f in findings}

    assert "AES-128-CBC" in by_name
    assert by_name["AES-128-CBC"].csect == "PAYLIST"
    assert by_name["AES-128-CBC"].line_numbers == (6,)
    assert "AES (CSNBSAE)" in by_name
    assert by_name["AES (CSNBSAE)"].line_numbers == (9,)
    # Cross-reference section after ORDINARY SYMBOL... must not be scanned
    assert not any("CSNBSYE" in f.name for f in findings)


def test_phase6_copybook_cache_and_structured_diagnostics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    maclib = tmp_path / "maclib"
    maclib.mkdir()
    shared_copy = maclib / "SHAREDCP.cpy"
    shared_copy.write_text("AESFUNC  EQU   20\n", encoding="utf-8")

    src_dir = tmp_path / "src"
    src_dir.mkdir()
    for i in range(3):
        (src_dir / f"prog{i}.asm").write_text(
            "\n".join(
                [
                    f"PROG{i}    CSECT",
                    "         COPY  SHAREDCP",
                    "         LHI   R0,AESFUNC",
                    "         KMC   R2,R4",
                    "         END",
                ]
            ),
            encoding="utf-8",
        )
    # Include one line with a syntax error to verify structured ParseDiagnostic
    (src_dir / "bad.asm").write_text(
        "BADMOD   CSECT\n         LHI   R0,(1+2\n", encoding="utf-8"
    )

    parsed_files: list[str] = []
    orig_run = scanner_mod._run_listener

    def spy_run(
        normalized_text: str,
        line_map: Mapping[int, LogicalLine],
        *,
        file_path: str,
        initial_symbols: SymbolContext | None = None,
        custom_macros: Mapping[str, CustomMacroRule] | None = None,
    ) -> tuple[HLASMCBOMListener, tuple[ParseDiagnostic, ...]]:
        parsed_files.append(file_path)
        return orig_run(
            normalized_text,
            line_map,
            file_path=file_path,
            initial_symbols=initial_symbols,
            custom_macros=custom_macros,
        )

    monkeypatch.setattr(scanner_mod, "_run_listener", spy_run)

    report = scan_paths([src_dir], copybook_paths=[maclib], jobs=1)

    # SHAREDCP parsed exactly once despite being COPY'd by 3 programs
    copy_parses = [p for p in parsed_files if p.endswith("SHAREDCP.cpy")]
    assert len(copy_parses) == 1
    assert sum(1 for f in report.findings if f.name == "AES-256-CBC") == 3

    # Structured ParseDiagnostic mapped to line 2 and surfaced in SARIF + Markdown
    assert report.parse_errors == len(report.diagnostics) >= 1
    diag = report.diagnostics[0]
    assert diag.file_path.endswith("bad.asm")
    assert diag.line == 2

    assessments = evaluate_findings(report.findings)
    sarif = build_sarif_report(assessments, diagnostics=report.diagnostics)
    assert "invocations" in sarif["runs"][0]
    notifications = sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    assert isinstance(notifications, list)
    assert len(notifications) == len(report.diagnostics)

    md = build_markdown_report(
        assessments,
        files_scanned=report.files_scanned,
        parse_errors=report.parse_errors,
        diagnostics=report.diagnostics,
    )
    assert "## Parse Diagnostics" in md
    assert "bad.asm" in md


def test_phase7_grammar_hardening_attr_refs_char_consts_and_dc_variants(
    tmp_path: Path,
) -> None:
    asm_file = tmp_path / "hardened.asm"
    asm_file.write_text(
        "\n".join(
            [
                "HARDMOD  RSECT",
                "CH_A     EQU   C'A'",
                # EBCDIC C'A' == 0xC1 (193); 193 - 175 == 18 (AES-128-CBC)
                "AES_CODE EQU   CH_A-175",
                "KEYLEN   EQU   L'AES_KEY",
                "         LHI   R0,AES_CODE",
                "         MVC   WORK+4(L'AES_KEY,R3),AES_KEY",
                "         KMC   R2,R4",
                "         LA    R2,RULEBLK",
                "         ST    R2,MYPLIST+4",
                "         LA    R1,MYPLIST",
                "         CALL  CSNBSAE,(RC,RSN),VL,MF=(E,(1))",
                "         LCLC  &ALG",
                "RULEBLK  DC    AL4(L'AES_KEY),CL8'AES     ',CL8'CBC     '",
                "AES_KEY  DC    (2)XL8'0102030405060708'",
                "DYNSTR   DC    CL(KEYLEN)' '",
                "MYPLIST  DS    4F",
                "WORK     DS    CL64",
                "         END   HARDMOD",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report = scan_paths([asm_file])
    assert report.parse_errors == 0
    by_name = {f.name: f for f in report.findings}
    assert "AES-128-CBC" in by_name
    assert "AES-CBC (CSNBSAE)" in by_name
    assert "AES_KEY" in by_name
    assert by_name["AES_KEY"].material_size_bits == 128


@pytest.mark.parametrize("ebcdic_cp", ["cp037", "cp500", "cp1140"])
def test_phase7_enterprise_corpus_directives_and_ebcdic_encoding(
    tmp_path: Path, ebcdic_cp: str
) -> None:
    corpus = "\n".join(
        [
            "ENTCRP   RSECT",
            "ENTCRP   AMODE 64",
            "ENTCRP   RMODE ANY",
            "         PRINT NOGEN",
            "         USING *,R12",
            "         USING WORKAREA,R11",
            "         CNOP  0,4",
            "         LHI   R0,20",
            "RETRY    KMC   R2,R4",
            "         JO    RETRY",
            "         LA    R1,PARMS",
            "         L     R15,=V(CSNDDSG)",
            "         CALL  (15),(RC,RSN),VL,MF=(E,(1))",
            "         DROP  R11,R12",
            "         LTORG",
            "CONSTS   LOCTR",
            "PARMS    DC    A(RC,RSN,SIGRULE)",
            "SIGRULE  DC    CL8'ML-DSA  '",
            "OFFTAB   DC    S(SIGRULE),Y(ENDLBL-ENTCRP)",
            "         ORG   *-2",
            "ENDLBL   DS    0H",
            "WORKAREA DSECT",
            "RC       DS    F",
            "RSN      DS    F",
            "         END   ENTCRP",
        ]
    )
    ebcdic_file = tmp_path / f"entcrp_{ebcdic_cp}.hlasm"
    ebcdic_file.write_bytes((corpus + "\n").encode(ebcdic_cp))

    report = scan_paths([ebcdic_file], encoding=ebcdic_cp)
    assert report.parse_errors == 0
    by_name = {f.name: f for f in report.findings}
    assert "AES-256-CBC" in by_name
    assert by_name["AES-256-CBC"].csect == "ENTCRP"
    assert "ML-DSA (CSNDDSG)" in by_name
    cbom = build_cyclonedx_cbom(report.findings)
    assert validate_cyclonedx_cbom(cbom) == []


def test_phase8_toml_config_custom_macros_overrides_and_suppressions(
    tmp_path: Path,
) -> None:
    toml_text = """
[policy.overrides]
"HLASM-CRYPTO-006" = "low"
"HLASM-CRYPTO-005" = "critical"

[[custom_macros]]
opcode = "CORPENCR"
name = "AES-256-GCM"
primitive = "ae"
mode = "gcm"
parameter_set_id = "256"
oid = "2.16.840.1.101.3.4.1.46"
classical_security_level = 256
nist_quantum_security_level = 1
crypto_functions = ["encrypt", "decrypt"]
execution_environment = "hardware"

[[suppressions]]
reason = "Legacy payroll TDEA migration tracked in SEC-100"
asset = "TDEA-*"
csect = "LEGACY1"
rule_id = "HLASM-CRYPTO-001"
expires = "2027-06-30"
"""
    cfg_path = tmp_path / "cbom-hlasm.toml"
    cfg_path.write_text(toml_text, encoding="utf-8")
    cfg = load_policy_config(cfg_path)

    src1 = tmp_path / "legacy.asm"
    src1.write_text(
        "\n".join(
            [
                "LEGACY1  CSECT",
                "         LHI   R0,3",
                "         KMC   R2,R4",
                "         CORPENCR KEY=MYKEY,MODE=GCM",
                "         END",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    src2 = tmp_path / "dynamic.asm"
    src2.write_text(
        "\n".join(
            [
                "DYNMOD   CSECT",
                "         KMC   R2,R4",
                "         END",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    # Verify custom macro works across parallel workers (-j 2)
    report = scan_paths([src1, src2], jobs=2, config=cfg)
    by_name = {f.name: f for f in report.findings}
    assert "AES-256-GCM" in by_name
    assert ("cbom:hlasm:custom-macro", "CORPENCR") in by_name["AES-256-GCM"].properties
    assert "TDEA-192-CBC" in by_name

    # Valid CycloneDX 1.6 output including custom macro finding
    cbom = build_cyclonedx_cbom(report.findings)
    assert validate_cyclonedx_cbom(cbom) == []

    # Before expiry: TDEA-192-CBC suppressed, HLASM-CRYPTO-006 overridden to LOW
    active_eval = evaluate_findings(report.findings, config=cfg, today=date(2026, 6, 1))
    tdea_item = next(a for a in active_eval if a.finding.name == "TDEA-192-CBC")
    assert tdea_item.suppressed is True
    assert tdea_item.suppression_reason == (
        "Legacy payroll TDEA migration tracked in SEC-100"
    )
    dyn_item = next(a for a in active_eval if a.finding.unresolved)
    assert dyn_item.rule_id is PolicyRuleId.UNRESOLVED_SITE
    assert dyn_item.risk is RiskLevel.LOW
    assert not exceeds_threshold(active_eval, RiskLevel.MEDIUM)

    # SARIF 2.1.0 & Markdown surface suppression metadata
    sarif = build_sarif_report(active_eval)
    tdea_sarif = next(
        r
        for r in sarif["runs"][0]["results"]
        if r["properties"]["assetName"] == "TDEA-192-CBC"
    )
    assert "suppressions" in tdea_sarif
    assert tdea_sarif["suppressions"][0]["kind"] == "external"
    assert "SEC-100" in tdea_sarif["suppressions"][0]["justification"]
    md = build_markdown_report(active_eval, files_scanned=2)
    assert "| Suppressed (policy) | 1 |" in md
    assert "CRITICAL (suppressed)" in md

    # After expiry: suppression is no longer active and triggers CRITICAL threshold
    expired_eval = evaluate_findings(
        report.findings, config=cfg, today=date(2028, 1, 1)
    )
    assert exceeds_threshold(expired_eval, RiskLevel.CRITICAL)

    # Empty suppression selector is rejected
    with pytest.raises(ValueError, match="at least one of"):
        loads_policy_config('[[suppressions]]\nreason = "blank"\n')


def test_phase8_cbom_diff_and_cli_config_and_diff_flags(tmp_path: Path) -> None:
    base_asm = tmp_path / "base.asm"
    base_asm.write_text(
        "\n".join(
            [
                "MOD1     CSECT",
                "         LHI   R0,1",
                "         KMC   R2,R4",
                "         LHI   R0,18",
                "         KMC   R2,R4",
                "         END",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    curr_asm = tmp_path / "curr.asm"
    curr_asm.write_text(
        "\n".join(
            [
                "MOD1     CSECT",
                "         LHI   R0,18",
                "         KMC   R2,R4",
                "         LHI   R0,20",
                "         KMC   R2,R4",
                "         END",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    base_cbom_path = tmp_path / "baseline.cbom.json"
    assert main([str(base_asm), "-o", str(base_cbom_path)]) == 0
    base_cbom = json.loads(base_cbom_path.read_text(encoding="utf-8"))

    curr_cbom = build_cyclonedx_cbom(scan_hlasm_file(curr_asm))
    diff = diff_cyclonedx_cboms(base_cbom, curr_cbom)
    assert diff["hasChanges"] is True
    assert [c["name"] for c in diff["added"]] == ["AES-256-CBC"]
    assert [c["name"] for c in diff["removed"]] == ["DEA-CBC"]
    assert [c["name"] for c in diff["changed"]] == ["AES-128-CBC"]
    assert "locations" in diff["changed"][0]["changedFields"]

    diff_md = build_diff_markdown_report(diff, baseline_label="v1", current_label="v2")
    assert "## Added Assets" in diff_md
    assert "## Removed Assets" in diff_md
    assert "## Changed Assets" in diff_md
    assert "AES-256-CBC" in diff_md
    assert "DEA-CBC" in diff_md

    # CLI --diff JSON and Markdown output
    diff_json_out = tmp_path / "diff.json"
    rc = main([str(curr_asm), "--diff", str(base_cbom_path), "-o", str(diff_json_out)])
    assert rc == 0
    parsed_diff = json.loads(diff_json_out.read_text(encoding="utf-8"))
    assert parsed_diff["hasChanges"] is True
    assert len(parsed_diff["added"]) == 1
    assert len(parsed_diff["removed"]) == 1

    diff_md_out = tmp_path / "diff.md"
    rc_md = main(
        [
            str(curr_asm),
            "--diff",
            str(base_cbom_path),
            "--output-format",
            "markdown",
            "-o",
            str(diff_md_out),
        ]
    )
    assert rc_md == 0
    assert "# HLASM CBOM Diff" in diff_md_out.read_text(encoding="utf-8")

    # CLI --config suppresses CRITICAL DEA-CBC so --fail-on critical exits 0
    cfg_file = tmp_path / "policy.toml"
    cfg_file.write_text(
        '[[suppressions]]\nreason = "Approved waiver"\nasset = "DEA-CBC"\n',
        encoding="utf-8",
    )
    out_cbom = tmp_path / "suppressed.cbom.json"
    assert (
        main(
            [
                str(base_asm),
                "--config",
                str(cfg_file),
                "--fail-on",
                "critical",
                "-o",
                str(out_cbom),
            ]
        )
        == 0
    )


def test_hlasm_expr_evaluator_edge_cases_and_legacy_cli_errors(
    tmp_path: Path,
) -> None:
    from cbom_hlasm._expr import eval_hlasm_expr  # noqa: PLC0415

    syms = {"BASE": 16, "MASK": 3}
    assert eval_hlasm_expr("(BASE | 4) & 20", syms) == 20
    assert eval_hlasm_expr("+BASE - -MASK * 2", syms) == 22
    assert eval_hlasm_expr("X'10' + B'0010'", syms) == 18
    assert eval_hlasm_expr("", syms) is None
    assert eval_hlasm_expr("   ", syms) is None
    assert eval_hlasm_expr("1 + @", syms) is None
    assert eval_hlasm_expr("(1 + 2", syms) is None
    assert eval_hlasm_expr("1 +", syms) is None
    assert eval_hlasm_expr("1 2", syms) is None
    assert eval_hlasm_expr("UNKNOWN + 1", syms) is None
    assert eval_hlasm_expr("1 | UNKNOWN", syms) is None
    assert eval_hlasm_expr("1 & UNKNOWN", syms) is None
    assert eval_hlasm_expr("1 * UNKNOWN", syms) is None
    assert eval_hlasm_expr("-UNKNOWN", syms) is None

    # Legacy cbom-hlasm CLI --merge and --diff error paths.
    bad_json = tmp_path / "list.json"
    bad_json.write_text("[]", encoding="utf-8")
    assert main(["--merge", str(bad_json)]) == 2

    asm = tmp_path / "M.asm"
    asm.write_text("M CSECT\n LHI R0,20\n KMC R2,R4\n END\n", encoding="utf-8")
    assert main([str(asm), "--diff", str(bad_json)]) == 2

    baseline = tmp_path / "baseline.json"
    assert main([str(asm), "-o", str(baseline)]) == 0
    before = baseline.read_bytes()
    assert main([str(asm), "--diff", str(baseline), "-o", str(baseline)]) == 2
    assert baseline.read_bytes() == before


def test_hlasm_cfg_bitmask_ops_and_branch_forms() -> None:
    from cbom_hlasm._cfg import RegState, meet_states  # noqa: PLC0415

    assert meet_states([]) == RegState()
    merged = meet_states(
        [
            RegState(
                ints={"R0": 20},
                syms={"R15": "CSNBKGN"},
                plist_syms={"PL": frozenset({"A", "B"})},
            ),
            RegState(
                ints={"R0": 20},
                syms={"R15": "CSNBKGN"},
                plist_syms={"PL": frozenset({"B", "C"})},
            ),
        ]
    )
    assert merged.ints == {"R0": 20}
    assert merged.syms == {"R15": "CSNBKGN"}
    assert merged.plist_syms == {"PL": frozenset({"B"})}

    src = """\
CFGTEST  CSECT
         LLILL R0,X'12'
         OIHF  R0,X'0'
         NIHF  R0,X'0'
         NILH  R0,X'0'
         NILF  R0,X'00FF'
         NILL  R0,X'00FF'
         BC    15,DOENC
         LHI   R0,1
DOENC    DS    0H
         KMC   R2,R4
         BXLE  R6,R8,DOENC
         BR    R14
         END
"""
    findings = scan_hlasm_source(src, file_path="cfgtest.asm")
    assert any(f.name == "AES-128-CBC" for f in findings)


_MALFORMED_THEN_VALID = """\
MALFORM  CSECT
{bad}
         KMC   R2,R4
         END
"""


@pytest.mark.parametrize(
    ("bad", "diag_line"),
    [
        pytest.param("         LHI   R0,(1+2", 2, id="unlabeled"),
        pytest.param(
            "LBL      CALL (UNCLOSED",
            2,
            id="labeled",
            marks=pytest.mark.xfail(
                strict=True, reason="labeled malformed statement gives no diagnostic"
            ),
        ),
    ],
)
def test_malformed_statement_reports_diagnostic_and_recovers(
    bad: str, diag_line: int
) -> None:
    src = _MALFORMED_THEN_VALID.format(bad=bad)
    findings, diagnostics, _ = scanner_mod._scan_source_detailed(src, file_path="m.asm")
    assert any(f.name == "CPACF-KMC-BlockCipher" for f in findings)
    assert [d.line for d in diagnostics] == [diag_line]
