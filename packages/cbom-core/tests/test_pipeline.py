"""End-to-end pipeline & test-automation tests for the unified cbom-zos CLI."""

import json
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from cbom_core.cli import (
    EXIT_CLI_ERROR,
    EXIT_GOVERNANCE_FAILURE,
    EXIT_OK,
    EXIT_POLICY_FAILURE,
    main,
)
from cbom_core.testing import assert_cbom_schema_valid

_SAFE_HLASM = (
    "\n".join(
        [
            "SAFEMOD  CSECT",
            "         LHI   R0,20",
            "         KMC   R2,R4",
            "         END",
        ]
    )
    + "\n"
)

_WEAK_HLASM = (
    "\n".join(
        [
            "WEAKMOD  CSECT",
            "         LHI   R0,1",
            "         KMC   R2,R4",
            "         END",
        ]
    )
    + "\n"
)


def test_cli_single_pass_multi_emit_deterministic_and_validate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--list-scanners"]) == EXIT_OK
    listed = capsys.readouterr().out
    assert "hlasm" in listed

    src = tmp_path / "safe.asm"
    src.write_text(_SAFE_HLASM, encoding="utf-8")

    out1 = tmp_path / "run1"
    out2 = tmp_path / "run2"
    common = [
        str(src),
        "--app-name",
        "PAY-PIPE",
        "--app-version",
        "2.0.0",
        "--emit",
        "cyclonedx,sarif,markdown,junit",
        "--deterministic",
        "--unit-hierarchy",
        "--validate",
    ]
    assert main([*common, "--output-dir", str(out1)]) == EXIT_OK
    assert main([*common, "--output-dir", str(out2)]) == EXIT_OK

    cbom1_bytes = (out1 / "cbom.json").read_bytes()
    cbom2_bytes = (out2 / "cbom.json").read_bytes()
    assert cbom1_bytes == cbom2_bytes
    assert_cbom_schema_valid(json.loads(cbom1_bytes))

    sarif = json.loads((out1 / "cbom.sarif.json").read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "cbom-zos"

    md = (out1 / "cbom-report.md").read_text(encoding="utf-8")
    assert "# z/OS Cryptographic Bill of Materials — PAY-PIPE" in md

    junit_root = ET.fromstring((out1 / "cbom-junit.xml").read_text(encoding="utf-8"))  # noqa: S314
    assert junit_root.tag == "testsuites"
    suites = junit_root.findall("testsuite")
    assert len(suites) == 1
    assert suites[0].attrib["failures"] == "0"


def test_cli_file_list_policy_gate_regression_and_expired_suppression(
    tmp_path: Path,
) -> None:
    safe = tmp_path / "safe.asm"
    weak = tmp_path / "weak.asm"
    ignored = tmp_path / "ignored.asm"
    safe.write_text(_SAFE_HLASM, encoding="utf-8")
    weak.write_text(_WEAK_HLASM, encoding="utf-8")
    ignored.write_text(_WEAK_HLASM, encoding="utf-8")

    # --file-list scans only safe.asm -> passes --fail-on critical
    flist = tmp_path / "changed.txt"
    flist.write_text(f"{safe}\n# comment line\n", encoding="utf-8")
    baseline = tmp_path / "baseline.cbom.json"
    assert (
        main(
            [
                "--file-list",
                str(flist),
                "--deterministic",
                "--fail-on",
                "critical",
                "-o",
                str(baseline),
            ]
        )
        == EXIT_OK
    )

    # Scanning weak.asm fails --fail-on critical with EXIT_POLICY_FAILURE (1)
    assert (
        main([str(weak), "--fail-on", "critical", "-o", str(tmp_path / "w.json")])
        == EXIT_POLICY_FAILURE
    )

    # Regression gate: introducing DEA-CBC vs baseline -> EXIT_GOVERNANCE_FAILURE (4)
    assert (
        main(
            [
                str(weak),
                "--diff",
                str(baseline),
                "--fail-on-regression",
                "-o",
                str(tmp_path / "diff.json"),
            ]
        )
        == EXIT_GOVERNANCE_FAILURE
    )

    # Expired suppression gate returns EXIT_GOVERNANCE_FAILURE (4)
    cfg_file = tmp_path / "cbom-zos.toml"
    cfg_file.write_text(
        """
[app]
name = "EXP-TEST"

[[suppressions]]
reason = "Old waiver"
asset = "DEA-CBC"
expires = "2020-01-01"
""",
        encoding="utf-8",
    )
    assert (
        main(
            [
                str(safe),
                "--config",
                str(cfg_file),
                "--fail-on-expired-suppressions",
                "-o",
                str(tmp_path / "exp.json"),
            ]
        )
        == EXIT_GOVERNANCE_FAILURE
    )

    # Merge two CBOMs and validate
    merged_path = tmp_path / "merged.cbom.json"
    assert (
        main(
            [
                "--merge",
                str(baseline),
                str(tmp_path / "w.json"),
                "--validate",
                "-o",
                str(merged_path),
            ]
        )
        == EXIT_OK
    )
    assert_cbom_schema_valid(json.loads(merged_path.read_text(encoding="utf-8")))


def test_cli_pds_extensionless_sniffing_cbomignore_and_bad_emit(
    tmp_path: Path,
) -> None:
    (tmp_path / ".cbomignore").write_text("SKIPME\n", encoding="utf-8")
    (tmp_path / "PAYPDS").write_text(_SAFE_HLASM, encoding="utf-8")
    (tmp_path / "SKIPME").write_text(_WEAK_HLASM, encoding="utf-8")

    out_cbom = tmp_path / "pds.cbom.json"
    assert (
        main(
            [
                str(tmp_path),
                "--include-extensionless",
                "--fail-on",
                "critical",
                "-o",
                str(out_cbom),
            ]
        )
        == EXIT_OK
    )
    cbom = json.loads(out_cbom.read_text(encoding="utf-8"))
    names = [c["name"] for c in cbom["components"]]
    assert "AES-256-CBC" in names
    assert "DEA-CBC" not in names

    assert main([str(tmp_path), "--emit", "bogus"]) == EXIT_CLI_ERROR


def test_polyglot_payroll_showcase_all_nine_scanners_and_dedup(
    tmp_path: Path,
) -> None:
    repo_root = Path(__file__).resolve().parents[3]
    sample_dir = repo_root / "samples" / "payroll-zos"
    out_dir = tmp_path / "payroll-out"

    rc = main(
        [
            str(sample_dir),
            "--config",
            str(sample_dir / "cbom-zos.toml"),
            "--app-name",
            "PAYROLL-ZOS",
            "--unit-hierarchy",
            "--deterministic",
            "--validate",
            "--output-dir",
            str(out_dir),
            "--emit",
            "cyclonedx,sarif,markdown,junit",
        ]
    )
    assert rc == EXIT_POLICY_FAILURE

    # Passing --fail-on none overrides [policy].fail_on from cbom-zos.toml.
    rc_override = main(
        [
            str(sample_dir),
            "--config",
            str(sample_dir / "cbom-zos.toml"),
            "--fail-on",
            "none",
            "--output-dir",
            str(tmp_path / "payroll-none"),
            "--emit",
            "cyclonedx",
        ]
    )
    assert rc_override == EXIT_OK

    cbom = json.loads((out_dir / "cbom.json").read_text(encoding="utf-8"))
    assert_cbom_schema_valid(cbom)
    crypto_components = [
        c for c in cbom["components"] if c["type"] == "cryptographic-asset"
    ]
    languages = {
        prop["value"]
        for c in crypto_components
        for prop in c.get("properties", [])
        if prop["name"] == "cbom:zos:language"
    }
    assert {
        "hlasm",
        "cobol",
        "pli",
        "rexx",
        "racf",
        "jcl",
        "attls",
        "db2",
        "cics",
        "ims",
    }.issubset(languages)

    report = (out_dir / "cbom-report.md").read_text(encoding="utf-8")
    assert "| Suppressed (policy) | 1 |" in report
    # Embedded EXEC SQL in PAYCOB01 must appear once (no duplicate registration).
    assert report.count("3DES-CBC (Db2 ENCRYPT_TDES) | PAYCOB01") == 1
    # 4-char TLS 1.3 cipher spec (1301C02F) must not false-positive as CRITICAL.
    assert "| LOW | review-required | cics | TLS (CICS TCPIPSERVICE PAYHTTPS)" in report
