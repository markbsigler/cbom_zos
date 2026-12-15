"""End-to-end pipeline & test-automation tests for the unified cbom-zos CLI."""

import json
import sys
import types
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, cast

import pytest
from cbom_core.cli import (
    EXIT_CLI_ERROR,
    EXIT_GOVERNANCE_FAILURE,
    EXIT_OK,
    EXIT_POLICY_FAILURE,
    EXIT_SCAN_INCOMPLETE,
    EXIT_SCHEMA_ERROR,
    main,
)
from cbom_core.testing import assert_cbom_schema_valid
from cbom_hlasm.plugin import HLASMScannerPlugin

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


def test_baseline_preflight_preserves_files_and_rejects_aliases(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    src = tmp_path / "program.asm"
    src.write_text(_SAFE_HLASM)
    baseline = tmp_path / "cbom.json"
    assert main([str(src), "-o", str(baseline)]) == EXIT_OK
    approved = baseline.read_bytes()
    src.write_text(_WEAK_HLASM)
    config = tmp_path / "app.toml"
    config.write_text('[app]\nbaseline_cbom = "cbom.json"\n')
    args = [str(src), "--config", str(config), "--fail-on-regression"]
    assert main([*args, "--output-dir", str(tmp_path)]) == EXIT_CLI_ERROR
    assert "overwrite" in capsys.readouterr().err
    assert not (tmp_path / "cbom-report.md").exists()
    alias = tmp_path / "alias"
    alias.symlink_to(baseline)
    assert main([*args, "-o", str(alias)]) == EXIT_CLI_ERROR
    directory = tmp_path / "reports"
    directory.mkdir()
    (directory / "cbom-diff.md").hardlink_to(baseline)
    assert main([*args, "--output-dir", str(directory)]) == EXIT_CLI_ERROR
    assert not (directory / "cbom.json").exists()
    changes = tmp_path / "changed.txt"
    changes.write_text(str(src))
    delta = ["--config", str(config), "--file-list", str(changes)]
    assert main([*delta, "-o", str(baseline)]) == EXIT_CLI_ERROR
    assert main([*delta, "--fail-on-regression"]) == EXIT_CLI_ERROR
    assert main([*delta, "--diff", str(baseline), "--fail-on-regression"]) == (
        EXIT_GOVERNANCE_FAILURE
    )
    merge = ["--merge", str(baseline), "--config", str(config), "-o", str(alias)]
    assert main(merge) == EXIT_CLI_ERROR
    assert baseline.read_bytes() == approved


def test_regression_gate_requires_a_readable_baseline_before_output(
    tmp_path: Path,
) -> None:
    src = tmp_path / "program.asm"
    src.write_text(_SAFE_HLASM)
    out = tmp_path / "reports"
    args = [str(src), "--fail-on-regression", "--output-dir", str(out)]
    assert main(args) == EXIT_CLI_ERROR
    baseline = tmp_path / "missing.json"
    assert main([*args, "--diff", str(baseline)]) == EXIT_CLI_ERROR
    baseline.write_text("{}")
    assert main([*args, "--diff", str(baseline)]) == EXIT_CLI_ERROR
    assert main(["--merge", str(baseline), "--fail-on-regression"]) == EXIT_CLI_ERROR
    assert not out.exists()


def test_malformed_baseline_components_are_input_errors_before_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    src = tmp_path / "program.asm"
    src.write_text(_SAFE_HLASM)
    baseline = tmp_path / "baseline.json"
    assert main([str(src), "-o", str(baseline)]) == EXIT_OK
    data = json.loads(baseline.read_text())
    asset = data["components"][0]
    out = tmp_path / "reports"
    args = [str(src), "--diff", str(baseline), "--output-dir", str(out)]
    malformed: tuple[object, ...] = (
        {},
        [{}],
        [{**asset, "cryptoProperties": None}],
        [{**asset, "evidence": None}],
    )
    for components in malformed:
        baseline.write_text(json.dumps({**data, "components": components}))
        assert main(args) == EXIT_CLI_ERROR
        assert str(baseline) in capsys.readouterr().err
        assert not out.exists()


def test_scanner_selection_and_empty_scan_are_not_clean_scans(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    src = tmp_path / "empty.asm"
    src.write_text("EMPTY    CSECT\n         END\n")
    args = [str(tmp_path), "--fail-on", "critical"]
    assert main([*args, "--scanners", "hlasm,cobool"]) == EXIT_CLI_ERROR
    assert "cobool" in capsys.readouterr().err
    assert main([*args, "--scanners", ""]) == EXIT_CLI_ERROR
    assert main([*args, "--exclude", "*.asm"]) == EXIT_CLI_ERROR
    assert "No files scanned" in capsys.readouterr().err
    config = tmp_path / "app.toml"
    config.write_text('[scan]\nscanners = ["oops"]\n')
    assert main([*args, "--config", str(config)]) == EXIT_CLI_ERROR
    config.write_text('[[scan.overrides]]\nglob = "*.asm"\nscanner = "oops"\n')
    assert main([*args, "--config", str(config)]) == EXIT_CLI_ERROR
    assert main([*args, "--scanners", "hlasm"]) == EXIT_OK
    assert json.loads(capsys.readouterr().out)["components"] == []


def test_full_app_gate_rechecks_copybook_callers_and_keeps_delta_separate(
    tmp_path: Path,
) -> None:
    source = tmp_path / "src"
    source.mkdir()
    member = tmp_path / "SHARED.cpy"
    member.write_text("FUNC     EQU   20\n")
    for name in ("ONE", "TWO"):
        (source / f"{name}.asm").write_text(
            f"{name}      CSECT\n         COPY  SHARED\n"
            "         LHI   R0,FUNC\n         KMC   R2,R4\n         END\n"
        )
    baseline = tmp_path / "approved.json"
    assert main([str(source), "-I", str(tmp_path), "-o", str(baseline)]) == EXIT_OK
    config = tmp_path / "app.toml"
    config.write_text(
        '[app]\nbaseline_cbom = "approved.json"\n'
        '[scan]\ntargets = ["src"]\ninclude_paths = ["."]\n'
    )
    args = ["--config", str(config)]
    diff = tmp_path / "diff.json"
    full = [*args, "--fail-on-regression", "-o", str(diff)]
    assert main(full) == EXIT_OK
    assert json.loads(diff.read_text())["hasChanges"] is False
    member.write_text("FUNC     EQU   1\n")
    assert main(full) == EXIT_GOVERNANCE_FAILURE
    added = json.loads(diff.read_text())["added"]
    assert [item["name"] for item in added] == ["DEA-CBC"]
    sites = added[0]["evidence"]["occurrences"]
    assert {Path(site["location"]).name for site in sites} == {"ONE.asm", "TWO.asm"}

    changed = tmp_path / "files.txt"
    changed.write_text(str(source / "ONE.asm"))
    delta = [*args, "--file-list", str(changed), "--output-dir", str(tmp_path)]
    assert main(delta) == EXIT_OK
    assert not (tmp_path / "cbom-diff.json").exists()
    changed.write_text("")
    assert main(delta) == EXIT_CLI_ERROR


def test_readme_configuration_excludes_archived_sources(tmp_path: Path) -> None:
    readme = Path(__file__).resolve().parents[3] / "README.md"
    example = readme.read_text(encoding="utf-8").split("```toml\n[app]\n", 1)[1]
    config = tmp_path / "cbom-zos.toml"
    config.write_text("[app]\n" + example.split("```", 1)[0])
    src = tmp_path / "src" / "hlasm"
    archive = src / "archive"
    archive.mkdir(parents=True)
    (tmp_path / "src" / "cobol").mkdir()
    (tmp_path / "jcl").mkdir()
    active = src / "payroll.asm"
    active.write_text(_SAFE_HLASM)
    (archive / "old.asm").write_text(_WEAK_HLASM)
    baseline = tmp_path / "baseline" / "cbom.json"
    assert main([str(active), "-o", str(baseline)]) == EXIT_OK
    output = tmp_path / "diff.json"
    args = ["--config", str(config), "--fail-on-regression", "-o", str(output)]
    assert main(args) == EXIT_OK
    assert not json.loads(output.read_text())["hasChanges"]
    active.write_text(_WEAK_HLASM)
    assert main(args) == EXIT_GOVERNANCE_FAILURE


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


@pytest.mark.parametrize(
    ("flags", "exit_code", "failures"),
    [
        ([], EXIT_OK, []),
        (["--fail-on", "critical"], EXIT_POLICY_FAILURE, ["ZOS-CRYPTO-001"]),
        (["--fail-on-regression"], EXIT_GOVERNANCE_FAILURE, ["Regression"]),
        (
            ["--fail-on-expired-suppressions"],
            EXIT_GOVERNANCE_FAILURE,
            ["ExpiredSuppression"],
        ),
    ],
)
def test_junit_matches_enabled_gates_with_a_baseline(
    tmp_path: Path, flags: list[str], exit_code: int, failures: list[str]
) -> None:
    src = tmp_path / "program.asm"
    src.write_text(_SAFE_HLASM)
    baseline = tmp_path / "baseline.json"
    assert main([str(src), "-o", str(baseline)]) == EXIT_OK
    src.write_text(_WEAK_HLASM)
    config = tmp_path / "policy.toml"
    config.write_text(
        '[[suppressions]]\nreason = "Expired"\nasset = "DEA-CBC"\n'
        'expires = "2020-01-01"\n'
    )
    output = tmp_path / "junit.xml"
    args = [str(src), "--diff", str(baseline), "--config", str(config)]
    rc = main([*args, *flags, "--output-format", "junit", "-o", str(output)])
    assert rc == exit_code
    suite = ET.parse(output).getroot()[0]  # noqa: S314
    assert suite.get("failures") == str(len(failures))
    assert [f.get("type") for f in suite.iter("failure")] == failures


def test_schema_gate_reports_validation_errors_in_junit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = tmp_path / "program.asm"
    src.write_text(_SAFE_HLASM)
    monkeypatch.setattr(
        "cbom_core.cli.validate_cyclonedx_cbom", lambda _: ["missing specVersion"]
    )
    args = [str(src), "--validate", "--output-dir", str(tmp_path)]
    assert main(args) == EXIT_SCHEMA_ERROR
    report = ET.parse(tmp_path / "cbom-junit.xml")  # noqa: S314
    assert [f.get("type") for f in report.iter("failure")] == ["SchemaViolation"]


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
    assert main([str(tmp_path), "--emit", ","]) == EXIT_CLI_ERROR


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
            "cyclonedx,junit",
        ]
    )
    assert rc_override == EXIT_OK
    junit = ET.parse(tmp_path / "payroll-none" / "cbom-junit.xml")  # noqa: S314
    assert junit.getroot()[0].get("failures") == "0"
    assert junit.find(".//failure") is None
    gated = ET.parse(out_dir / "cbom-junit.xml")  # noqa: S314
    assert gated.find(".//failure") is not None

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


def test_shared_copybook_findings_are_deduplicated_with_resolved_paths(
    tmp_path: Path,
) -> None:
    from cbom_core.orchestrator import scan_paths  # noqa: PLC0415

    # HLASM shared copybook copied by two modules AND inside the scanned tree.
    (tmp_path / "SHARED.cpy").write_text(
        "         LHI   R0,1\n         KMC   R2,R4\n", encoding="utf-8"
    )
    (tmp_path / "MOD1.asm").write_text(
        "MOD1     CSECT\n         COPY  SHARED\n         END\n", encoding="utf-8"
    )
    (tmp_path / "MOD2.asm").write_text(
        "MOD2     CSECT\n         COPY  SHARED\n         END\n", encoding="utf-8"
    )

    # COBOL shared copybook copied by two programs.
    cpy = tmp_path / "MYCPY.cpy"
    cpy.write_text(
        "       01  CPY-AES-KEY PIC X(16) VALUE '0011223344556677'.\n",
        encoding="utf-8",
    )
    for prog in ("A", "B"):
        (tmp_path / f"{prog}.cbl").write_text(
            f"       IDENTIFICATION DIVISION.\n"
            f"       PROGRAM-ID. {prog}.\n"
            f"       DATA DIVISION.\n"
            f"       WORKING-STORAGE SECTION.\n"
            f"       COPY MYCPY.\n",
            encoding="utf-8",
        )

    report = scan_paths([tmp_path], include_paths=[tmp_path])
    dea_findings = [f for f in report.findings if f.name == "DEA-CBC"]
    assert len(dea_findings) == 1

    cpy_keys = [f for f in report.findings if f.name == "CPY-AES-KEY"]
    assert len(cpy_keys) == 1
    assert Path(cpy_keys[0].file_path).resolve() == cpy.resolve()


def test_cli_merge_single_formats_diff_baseline_and_config_targets(
    tmp_path: Path,
) -> None:
    base_asm = tmp_path / "BASE.asm"
    base_asm.write_text(
        "BASE     CSECT\n         LHI   R0,20\n         KMC   R2,R4\n         END\n",
        encoding="utf-8",
    )
    curr_asm = tmp_path / "CURR.asm"
    curr_asm.write_text(
        "CURR     CSECT\n"
        "         LHI   R0,20\n"
        "         KMC   R2,R4\n"
        "         LHI   R0,1\n"
        "         KMC   R2,R4\n"
        "         END\n",
        encoding="utf-8",
    )

    base_cbom = tmp_path / "base.cbom.json"
    curr_cbom = tmp_path / "curr.cbom.json"
    assert main([str(base_asm), "--deterministic", "-o", str(base_cbom)]) == EXIT_OK
    assert main([str(curr_asm), "--deterministic", "-o", str(curr_cbom)]) == EXIT_OK

    # --merge valid, --validate, missing target error, and non-object JSON error.
    merged_out = tmp_path / "merged.cbom.json"
    assert (
        main(
            [
                "--merge",
                str(base_cbom),
                str(curr_cbom),
                "--validate",
                "--deterministic",
                "-o",
                str(merged_out),
            ]
        )
        == EXIT_OK
    )
    assert_cbom_schema_valid(json.loads(merged_out.read_text(encoding="utf-8")))
    assert main(["--merge"]) == EXIT_CLI_ERROR
    bad_json = tmp_path / "not-obj.json"
    bad_json.write_text("[]", encoding="utf-8")
    assert main(["--merge", str(bad_json)]) == EXIT_CLI_ERROR

    # Single-output formats: sarif, markdown, junit.
    for fmt, suffix in (
        ("sarif", "sarif.json"),
        ("markdown", "report.md"),
        ("junit", "junit.xml"),
    ):
        out_file = tmp_path / suffix
        assert (
            main([str(curr_asm), "--output-format", fmt, "-o", str(out_file)])
            == EXIT_OK
        )
        assert out_file.read_text(encoding="utf-8").strip()

    # Single-output --diff-baseline in json and markdown, plus --output-dir diff emit.
    diff_json = tmp_path / "diff.json"
    diff_md = tmp_path / "diff.md"
    assert (
        main([str(curr_asm), "--diff", str(base_cbom), "-o", str(diff_json)]) == EXIT_OK
    )
    assert json.loads(diff_json.read_text(encoding="utf-8"))["hasChanges"] is True
    assert (
        main(
            [
                str(curr_asm),
                "--diff",
                str(base_cbom),
                "--output-format",
                "markdown",
                "-o",
                str(diff_md),
            ]
        )
        == EXIT_OK
    )
    assert "## Regressions Detected" in diff_md.read_text(encoding="utf-8")
    for fmt, field, expected in (
        ("sarif", "version", "2.1.0"),
        ("cyclonedx", "bomFormat", "CycloneDX"),
    ):
        output = tmp_path / f"{fmt}.json"
        args = [str(curr_asm), "--diff", str(base_cbom), "--output-format", fmt]
        assert main([*args, "-o", str(output)]) == EXIT_OK
        assert json.loads(output.read_text())[field] == expected

    # Config-driven scan.targets + app.baseline_cbom + --output-dir diff generation.
    cfg_path = tmp_path / "cbom-zos.toml"
    cfg_path.write_text(
        '[app]\nname = "CFGAPP"\nbaseline_cbom = "base.cbom.json"\n'
        '[scan]\ntargets = ["CURR.asm"]\ninclude_paths = ["."]\n'
        'scanners = ["hlasm"]\njobs = 1\n',
        encoding="utf-8",
    )
    diff_dir = tmp_path / "diff-out"
    assert (
        main(
            [
                "--config",
                str(cfg_path),
                "--output-dir",
                str(diff_dir),
                "--emit",
                "cyclonedx",
            ]
        )
        == EXIT_OK
    )
    assert (diff_dir / "cbom-diff.json").is_file()
    assert (diff_dir / "cbom-diff.md").is_file()

    # Schema violation on malformed merged CBOM returns EXIT_SCHEMA_ERROR.
    bad_cbom = tmp_path / "bad.cbom.json"
    bad_cbom.write_text('{"bomFormat": "Broken", "components": []}', encoding="utf-8")
    assert main(["--merge", str(bad_cbom), "--validate"]) == EXIT_OK
    from cbom_core.cli import _validate_cbom  # noqa: PLC0415

    _, rc = _validate_cbom(
        json.loads(bad_cbom.read_text(encoding="utf-8")),
    )
    assert rc == EXIT_SCHEMA_ERROR


def test_new_usage_of_an_already_risky_asset_is_a_regression(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    app = tmp_path / "app"
    app.mkdir()
    (app / "one.asm").write_text(_WEAK_HLASM, encoding="utf-8")
    baseline = tmp_path / "baseline.json"
    assert main([str(app), "-o", str(baseline), "--output-format", "cyclonedx"]) == 0
    (app / "two.asm").write_text(_WEAK_HLASM.replace("WEAKMOD", "COPYMOD"), "utf-8")
    code = main(
        [str(app), "--diff", str(baseline), "--fail-on-regression", "--fail-on", "none"]
    )
    assert code == EXIT_GOVERNANCE_FAILURE
    assert "New usage of risky cryptographic asset" in capsys.readouterr().err


def test_ebcdic_input_is_decoded_or_fails_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    src = tmp_path / "weak.asm"
    src.write_bytes(_WEAK_HLASM.encode("cp1047"))
    report = tmp_path / "out"

    assert main([str(src), "--output-dir", str(report), "--fail-on", "high"]) == (
        EXIT_POLICY_FAILURE
    )
    explicit = [str(src), "--encoding", "cp1047", "--fail-on", "high"]
    assert main([*explicit, "--output-dir", str(report)]) == EXIT_POLICY_FAILURE
    capsys.readouterr()

    code = main([str(src), "--encoding", "utf-8", "--output-dir", str(report)])
    assert code == EXIT_SCAN_INCOMPLETE
    assert "use --encoding cp037, cp1047 or auto" in capsys.readouterr().err
    junit = (report / "cbom-junit.xml").read_text(encoding="utf-8")
    assert "cbom.scan.incomplete" in junit


def test_invalid_encoding_and_source_format_are_rejected_up_front(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    src = tmp_path / "safe.asm"
    src.write_text(_SAFE_HLASM, encoding="utf-8")
    for flag, value in (("--encoding", "no-such-codec"), ("--format", "bogus")):
        with pytest.raises(SystemExit) as raised:
            main([str(src), flag, value])
        assert raised.value.code == EXIT_CLI_ERROR
    capsys.readouterr()

    config = tmp_path / "cbom-zos.toml"
    config.write_text('[scan]\nencoding = "no-such-codec"\n', encoding="utf-8")
    assert main([str(src), "--config", str(config)]) == EXIT_CLI_ERROR
    assert "Unknown source encoding" in capsys.readouterr().err


def test_scanner_crash_is_a_scan_error_not_a_traceback(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(*_args: object, **_kwargs: object) -> None:
        msg = "kaboom"
        raise RuntimeError(msg)

    src = tmp_path / "safe.asm"
    src.write_text(_SAFE_HLASM, encoding="utf-8")
    monkeypatch.setattr(HLASMScannerPlugin, "scan_file", boom, raising=False)
    assert main([str(src), "--output-dir", str(tmp_path / "out")]) == (
        EXIT_SCAN_INCOMPLETE
    )
    err = capsys.readouterr().err
    assert "scanner failed (RuntimeError: kaboom)" in err
    assert "Traceback" not in err


def test_source_root_makes_cbom_paths_portable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = tmp_path / "checkout" / "app"
    app.mkdir(parents=True)
    (app / "weak.asm").write_text(_WEAK_HLASM, encoding="utf-8")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    outputs: list[Path] = []
    for cwd, target in ((app, "."), (elsewhere, str(app))):
        monkeypatch.chdir(cwd)
        out = tmp_path / f"out-{len(outputs)}"
        args = [target, "--source-root", str(app), "--deterministic"]
        assert main([*args, "--output-dir", str(out), "--emit", "cyclonedx,sarif"]) == 0
        outputs.append(out)

    assert (outputs[0] / "cbom.json").read_bytes() == (
        outputs[1] / "cbom.json"
    ).read_bytes()
    sarif = json.loads((outputs[1] / "cbom.sarif.json").read_text(encoding="utf-8"))
    uris = {
        loc["physicalLocation"]["artifactLocation"]["uri"]
        for result in sarif["runs"][0]["results"]
        for loc in result["locations"]
    }
    assert uris == {"weak.asm"}


def test_sarif_has_stable_fingerprints_help_and_severity(tmp_path: Path) -> None:
    src = tmp_path / "weak.asm"
    src.write_text(_WEAK_HLASM, encoding="utf-8")

    def run(text: str, name: str) -> Any:  # noqa: ANN401
        src.write_text(text, encoding="utf-8")
        out = tmp_path / name
        assert main([str(src), "--output-dir", str(out), "--emit", "sarif"]) == 0
        return json.loads((out / "cbom.sarif.json").read_text(encoding="utf-8"))

    first = run(_WEAK_HLASM, "a")
    moved = run("* moved down\n" + _WEAK_HLASM, "b")
    fingerprints = [
        {r["partialFingerprints"]["cbomAsset/v1"] for r in doc["runs"][0]["results"]}
        for doc in (first, moved)
    ]
    assert fingerprints[0]
    assert fingerprints[0] == fingerprints[1]

    driver = first["runs"][0]["tool"]["driver"]
    assert driver["version"]
    for rule in driver["rules"]:
        assert rule["helpUri"].startswith("https://github.com/markbsigler/")
        assert float(rule["properties"]["security-severity"]) > 0


def test_large_inputs_scale_linearly() -> None:
    import time  # noqa: PLC0415

    from cbom_core.cbom_builder import build_cyclonedx_cbom  # noqa: PLC0415
    from cbom_core.models import AssetType, CryptoFinding  # noqa: PLC0415
    from cbom_core.textpos import newlines_before  # noqa: PLC0415

    text = "a\nbb\n\nccc\n" * 5
    assert all(
        newlines_before(text, offset) == text.count("\n", 0, offset)
        for offset in range(len(text) + 1)
    )

    findings = [
        CryptoFinding(
            asset_type=AssetType.ALGORITHM,
            name="AES-256-CBC",
            file_path=f"f{i}.cbl",
            line_numbers=(i % 500 + 1,),
            language="cobol",
            unit_name=f"P{i % 300}",
        )
        for i in range(20_000)
    ]
    started = time.perf_counter()
    cbom = build_cyclonedx_cbom(findings, deterministic=True)
    # The quadratic merge needed ~20s here; the linear one takes well under 1s.
    assert time.perf_counter() - started < 5
    algorithms = [c for c in cbom["components"] if c["name"] == "AES-256-CBC"]
    assert len(algorithms) == 1
    evidence = cast("dict[str, Any]", algorithms[0])["evidence"]
    assert len(evidence["occurrences"]) == 20_000


def test_incompatible_plugin_api_version_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from importlib.metadata import EntryPoint  # noqa: PLC0415

    from cbom_core import plugins  # noqa: PLC0415

    class Future:
        plugin_api_version = 99
        name = "future"
        block_kinds = frozenset({"x"})

    module = types.ModuleType("future_plugin")
    module.Future = Future  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "future_plugin", module)
    bad = EntryPoint(
        "future", "future_plugin:Future", plugins.SCANNER_ENTRY_POINT_GROUP
    )
    monkeypatch.setattr(plugins, "entry_points", lambda **_kw: [bad])
    with pytest.raises(plugins.PluginAPIError, match="plugin API 99"):
        plugins.PluginRegistry.discover()
