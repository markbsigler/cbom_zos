"""Unified command-line interface for cbom-zos."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Sequence
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Final, cast

from .cbom_builder import CycloneDXCBOMDict, build_cyclonedx_cbom
from .config import PolicyConfig, SuppressionRule, load_policy_config
from .orchestrator import ScanReport, scan_paths
from .plugins import PluginRegistry
from .policy import (
    PolicyAssessment,
    RiskLevel,
    evaluate_findings,
    exceeds_threshold,
    find_expired_suppressions,
)
from .reporters import (
    build_diff_markdown_report,
    build_junit_xml_report,
    build_markdown_report,
    build_sarif_report,
    detect_cbom_regressions,
    diff_cyclonedx_cboms,
    merge_cyclonedx_cboms,
)
from .validation import validate_cyclonedx_cbom

EXIT_OK: Final = 0
EXIT_POLICY_FAILURE: Final = 1
EXIT_CLI_ERROR: Final = 2
EXIT_SCHEMA_ERROR: Final = 3
EXIT_GOVERNANCE_FAILURE: Final = 4

_VALID_EMIT_FORMATS: Final = frozenset({"cyclonedx", "sarif", "markdown", "junit"})


def _tool_version() -> str:
    for pkg in ("cbom-zos", "cbom-core"):
        try:
            return version(pkg)
        except PackageNotFoundError:
            continue
    return "0.1.0"


def _positive_int(value: str) -> int:
    parsed = int(value)
    if parsed < 1:
        msg = "must be an integer >= 1"
        raise argparse.ArgumentTypeError(msg)
    return parsed


def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser for the unified cbom-zos CLI."""
    parser = argparse.ArgumentParser(
        prog="cbom-zos",
        description=(
            "Multi-language IBM z/OS CBOM scanner emitting CycloneDX 1.6, "
            "SARIF 2.1.0, Markdown, and JUnit XML reports."
        ),
    )
    parser.add_argument(
        "targets",
        nargs="*",
        type=Path,
        help="Source files/directories to scan (or CBOM JSON files with --merge)",
    )
    parser.add_argument(
        "--file-list",
        type=Path,
        default=None,
        help="Path to newline-delimited list of files to scan (for PR incremental CI)",
    )
    parser.add_argument(
        "--app-name",
        default=None,
        help="Application name in CBOM metadata (overrides [app].name in config)",
    )
    parser.add_argument(
        "--app-version",
        default=None,
        help="Application version in CBOM metadata (overrides [app].version in config)",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        help="Single output file path (default: stdout)",
    )
    parser.add_argument(
        "--output-format",
        choices=("cyclonedx", "sarif", "markdown", "junit"),
        default="cyclonedx",
        help="Single-output format: cyclonedx (default), sarif, markdown, or junit",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Directory to write multiple report formats in a single scan pass",
    )
    parser.add_argument(
        "--emit",
        default="cyclonedx,sarif,markdown,junit",
        help="Comma-separated formats to emit into --output-dir",
    )
    parser.add_argument(
        "--scanners",
        default=None,
        help="Comma-separated scanner plugin names to enable (default: all installed)",
    )
    parser.add_argument(
        "--list-scanners",
        action="store_true",
        help="List installed scanner plugins and exit",
    )
    parser.add_argument(
        "--encoding",
        default=None,
        help="Source text encoding (default: utf-8; e.g. cp037, cp500, cp1140)",
    )
    parser.add_argument(
        "--format",
        dest="source_format",
        default=None,
        help="Source layout hint: auto (default), fixed, free, or listing",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to cbom-zos.toml (or legacy cbom-hlasm.toml) configuration",
    )
    parser.add_argument(
        "--diff",
        dest="diff_baseline",
        type=Path,
        default=None,
        help="Baseline CycloneDX 1.6 CBOM JSON to diff against current scan",
    )
    parser.add_argument(
        "-I",
        "--include-path",
        "--copybook-path",
        dest="include_paths",
        action="append",
        type=Path,
        default=[],
        help="Directory to search for COPY/%%INCLUDE/maclib members (repeatable)",
    )
    parser.add_argument(
        "--exclude",
        dest="excludes",
        action="append",
        default=[],
        help="Glob pattern to exclude from scanning (repeatable)",
    )
    parser.add_argument(
        "--include-extensionless",
        action="store_true",
        help="Include extensionless text files (e.g. extracted z/OS PDS members)",
    )
    parser.add_argument(
        "-j",
        "--jobs",
        type=_positive_int,
        default=None,
        help="Number of parallel worker processes (default: 1)",
    )
    parser.add_argument(
        "--deterministic",
        action="store_true",
        help="Emit deterministic serialNumber, bom-refs, and epoch timestamp",
    )
    parser.add_argument(
        "--validate",
        action="store_true",
        help="Validate generated CycloneDX 1.6 CBOM against bundled JSON Schema",
    )
    parser.add_argument(
        "--fail-on",
        choices=(
            RiskLevel.CRITICAL.value,
            RiskLevel.HIGH.value,
            RiskLevel.MEDIUM.value,
            "none",
        ),
        default=None,
        help=(
            "Exit with code 1 if any active finding meets or exceeds this risk "
            "('none' disables config fail_on)"
        ),
    )
    parser.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit with code 4 if --diff detects newly added risky assets",
    )
    parser.add_argument(
        "--fail-on-expired-suppressions",
        action="store_true",
        help="Exit with code 4 if any suppression in --config has expired",
    )
    parser.add_argument(
        "--include-low",
        action="store_true",
        help="Include low-risk inventory entries when emitting SARIF output",
    )
    parser.add_argument(
        "--unit-hierarchy",
        "--csect-hierarchy",
        dest="unit_hierarchy",
        action="store_true",
        help="Emit program/subsystem library units in CBOM dependency graph",
    )
    parser.add_argument(
        "--merge",
        action="store_true",
        help="Merge multiple existing CycloneDX 1.6 CBOM JSON files into one CBOM",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable debug logging",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {_tool_version()}",
    )
    return parser


def _write_output(rendered: str, output_path: Path | None) -> None:
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)


def _load_cbom_json(target: Path) -> CycloneDXCBOMDict:
    parsed = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(parsed, dict):
        msg = f"Expected JSON object in {target}"
        raise TypeError(msg)
    return cast("CycloneDXCBOMDict", parsed)


def _validate_cbom(cbom: CycloneDXCBOMDict) -> tuple[list[str], int]:
    try:
        errors = validate_cyclonedx_cbom(cbom)
    except (ImportError, RuntimeError) as exc:
        print(f"cbom-zos: validation error: {exc}", file=sys.stderr)
        return [str(exc)], EXIT_SCHEMA_ERROR
    if errors:
        for err in errors:
            print(f"cbom-zos: schema violation: {err}", file=sys.stderr)
        return errors, EXIT_SCHEMA_ERROR
    return [], EXIT_OK


def _resolve_targets(
    args: argparse.Namespace, config: PolicyConfig | None, config_dir: Path | None
) -> list[Path]:
    targets: list[Path] = list(args.targets)
    if args.file_list is not None:
        for raw in args.file_list.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if line and not line.startswith("#"):
                targets.append(Path(line))
    if not targets and config is not None and config.scan.targets:
        base = config_dir if config_dir is not None else Path()
        for raw_t in config.scan.targets:
            p = Path(raw_t)
            targets.append(p if p.is_absolute() else base / p)
    return targets


def _resolve_baseline_path(
    args: argparse.Namespace, config: PolicyConfig | None, config_dir: Path | None
) -> Path | None:
    if args.diff_baseline is not None:
        return cast("Path", args.diff_baseline)
    if config is not None and config.app.baseline_cbom:
        p = Path(config.app.baseline_cbom)
        if p.is_absolute() or config_dir is None:
            return p
        return config_dir / p
    return None


def _run_merge_mode(args: argparse.Namespace) -> int:
    if not args.targets:
        print(
            "cbom-zos: error: --merge requires input CBOM JSON files",
            file=sys.stderr,
        )
        return EXIT_CLI_ERROR
    try:
        loaded = [_load_cbom_json(target) for target in args.targets]
    except (OSError, ValueError, TypeError) as exc:
        print(f"cbom-zos: error: {exc}", file=sys.stderr)
        return EXIT_CLI_ERROR

    merged = merge_cyclonedx_cboms(
        loaded,
        app_name=args.app_name or "zOS-Enterprise-Portfolio",
        app_version=args.app_version or "1.0.0",
        deterministic=args.deterministic,
        tool_version=_tool_version(),
    )
    if args.validate:
        _, rc = _validate_cbom(merged)
        if rc != EXIT_OK:
            return rc
    _write_output(json.dumps(merged, indent=2), args.output)
    return EXIT_OK


def _emit_multi_artifacts(  # noqa: PLR0913
    out_dir: Path,
    formats: Sequence[str],
    *,
    cbom: CycloneDXCBOMDict,
    report: ScanReport,
    assessments: Sequence[PolicyAssessment],
    app_name: str,
    include_low: bool,
    fail_on: RiskLevel,
    expired: Sequence[SuppressionRule],
    schema_errors: Sequence[str],
    baseline_path: Path | None,
) -> list[str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    tool_ver = _tool_version()
    if "cyclonedx" in formats:
        _write_output(json.dumps(cbom, indent=2), out_dir / "cbom.json")
    if "sarif" in formats:
        sarif = build_sarif_report(
            assessments,
            include_low=include_low,
            diagnostics=report.diagnostics,
            tool_version=tool_ver,
        )
        _write_output(json.dumps(sarif, indent=2), out_dir / "cbom.sarif.json")
    if "markdown" in formats:
        md = build_markdown_report(
            assessments,
            app_name=app_name,
            files_scanned=report.files_scanned,
            parse_errors=report.parse_errors,
            diagnostics=report.diagnostics,
        )
        _write_output(md, out_dir / "cbom-report.md")
    if "junit" in formats:
        junit_xml = build_junit_xml_report(
            assessments,
            app_name=app_name,
            fail_on=fail_on,
            expired_suppressions=expired,
            schema_errors=schema_errors,
        )
        _write_output(junit_xml, out_dir / "cbom-junit.xml")

    regressions: list[str] = []
    if baseline_path is not None:
        baseline = _load_cbom_json(baseline_path)
        diff = diff_cyclonedx_cboms(baseline, cbom)
        regressions = detect_cbom_regressions(diff)
        _write_output(json.dumps(diff, indent=2), out_dir / "cbom-diff.json")
        _write_output(
            build_diff_markdown_report(
                diff, baseline_label=str(baseline_path), current_label=app_name
            ),
            out_dir / "cbom-diff.md",
        )
    return regressions


def _render_single_output(  # noqa: PLR0913
    args: argparse.Namespace,
    *,
    cbom: CycloneDXCBOMDict,
    report: ScanReport,
    assessments: Sequence[PolicyAssessment],
    app_name: str,
    fail_on: RiskLevel,
    expired: Sequence[SuppressionRule],
    schema_errors: Sequence[str],
    baseline_path: Path | None,
) -> tuple[str, list[str]]:
    if baseline_path is not None:
        baseline = _load_cbom_json(baseline_path)
        diff = diff_cyclonedx_cboms(baseline, cbom)
        regressions = detect_cbom_regressions(diff)
        if args.output_format == "markdown":
            return (
                build_diff_markdown_report(
                    diff, baseline_label=str(baseline_path), current_label=app_name
                ),
                regressions,
            )
        return json.dumps(diff, indent=2), regressions

    if args.output_format == "sarif":
        sarif = build_sarif_report(
            assessments,
            include_low=args.include_low,
            diagnostics=report.diagnostics,
            tool_version=_tool_version(),
        )
        return json.dumps(sarif, indent=2), []

    if args.output_format == "markdown":
        return (
            build_markdown_report(
                assessments,
                app_name=app_name,
                files_scanned=report.files_scanned,
                parse_errors=report.parse_errors,
                diagnostics=report.diagnostics,
            ),
            [],
        )

    if args.output_format == "junit":
        return (
            build_junit_xml_report(
                assessments,
                app_name=app_name,
                fail_on=fail_on,
                expired_suppressions=expired,
                schema_errors=schema_errors,
            ),
            [],
        )

    return json.dumps(cbom, indent=2), []


def _parse_emit_formats(raw_emit: str) -> list[str]:
    formats = [fmt.strip().lower() for fmt in raw_emit.split(",") if fmt.strip()]
    invalid = [fmt for fmt in formats if fmt not in _VALID_EMIT_FORMATS]
    if invalid:
        msg = f"Unsupported --emit format(s): {', '.join(invalid)}"
        raise ValueError(msg)
    return formats


def _resolve_fail_on(
    args: argparse.Namespace, config: PolicyConfig | None
) -> RiskLevel | None:
    if args.fail_on == "none":
        return None
    if args.fail_on is not None:
        return RiskLevel(args.fail_on)
    return config.fail_on if config is not None else None


def _compute_exit_code(
    args: argparse.Namespace,
    assessments: Sequence[PolicyAssessment],
    *,
    effective_fail_on: RiskLevel | None,
    expired: Sequence[SuppressionRule],
    regressions: Sequence[str],
) -> int:
    if args.fail_on_expired_suppressions and expired:
        for supp in expired:
            print(
                f"cbom-zos: expired suppression ({supp.expires}): {supp.reason}",
                file=sys.stderr,
            )
        return EXIT_GOVERNANCE_FAILURE
    if args.fail_on_regression and regressions:
        for reg in regressions:
            print(f"cbom-zos: regression: {reg}", file=sys.stderr)
        return EXIT_GOVERNANCE_FAILURE
    if effective_fail_on is not None and exceeds_threshold(
        assessments, effective_fail_on
    ):
        return EXIT_POLICY_FAILURE
    return EXIT_OK


def _resolve_scan_inputs(
    args: argparse.Namespace, config: PolicyConfig | None, config_dir: Path | None
) -> tuple[
    list[Path],
    str,
    str,
    list[Path],
    list[str],
    tuple[str, ...] | None,
    int,
    bool,
]:
    targets = _resolve_targets(args, config, config_dir)
    encoding = args.encoding or (
        config.scan.encoding if config and config.scan.encoding else "utf-8"
    )
    source_format = args.source_format or (
        config.scan.source_format if config and config.scan.source_format else "auto"
    )
    include_paths: list[Path] = list(args.include_paths)
    if config is not None and config.scan.include_paths:
        base = config_dir if config_dir is not None else Path()
        for raw_inc in config.scan.include_paths:
            p = Path(raw_inc)
            include_paths.append(p if p.is_absolute() else base / p)
    excludes = [*(config.scan.exclude if config else ()), *args.excludes]
    scanners: tuple[str, ...] | None = None
    if args.scanners:
        scanners = tuple(s.strip() for s in args.scanners.split(",") if s.strip())
    elif config is not None and config.scan.scanners:
        scanners = config.scan.scanners
    jobs = (
        args.jobs
        if args.jobs is not None
        else (config.scan.jobs if config and config.scan.jobs else 1)
    )
    include_extless = bool(
        args.include_extensionless
        or (config is not None and config.scan.include_extensionless)
    )
    return (
        targets,
        encoding,
        source_format,
        include_paths,
        excludes,
        scanners,
        jobs,
        include_extless,
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Run the unified cbom-zos CLI and return an exit status code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s: %(message)s",
    )

    if args.list_scanners:
        registry = PluginRegistry.discover()
        for name in registry.scanner_names:
            plugin = registry.get_scanner(name)
            exts = ", ".join(sorted(plugin.supported_extensions)) if plugin else ""
            print(f"{name}\t{exts}")
        return EXIT_OK

    if args.merge:
        return _run_merge_mode(args)

    try:
        if args.emit is not None:
            _parse_emit_formats(args.emit)
        config_dir = args.config.parent if args.config is not None else None
        config: PolicyConfig | None = (
            load_policy_config(args.config) if args.config is not None else None
        )
        (
            targets,
            encoding,
            source_format,
            include_paths,
            excludes,
            scanners,
            jobs,
            include_extless,
        ) = _resolve_scan_inputs(args, config, config_dir)
        if not targets:
            print(
                "cbom-zos: error: No scan targets provided "
                "(pass paths, --file-list, or [scan].targets)",
                file=sys.stderr,
            )
            return EXIT_CLI_ERROR
        report = scan_paths(
            targets,
            encoding=encoding,
            source_format=source_format,
            include_paths=include_paths,
            scanners=scanners,
            include_extensionless=include_extless,
            exclude_patterns=excludes,
            jobs=jobs,
            config=config,
        )
    except (OSError, ValueError, TypeError) as exc:
        print(f"cbom-zos: error: {exc}", file=sys.stderr)
        return EXIT_CLI_ERROR

    app_name = args.app_name or (
        config.app.name if config and config.app.name else "zOS-Application"
    )
    app_version = args.app_version or (
        config.app.version if config and config.app.version else "1.0.0"
    )
    baseline_path = _resolve_baseline_path(args, config, config_dir)
    expired = find_expired_suppressions(config)
    assessments = evaluate_findings(report.findings, config=config)

    cbom = build_cyclonedx_cbom(
        report.findings,
        app_name=app_name,
        app_version=app_version,
        metadata_properties=report.to_metadata_properties(),
        include_unit_hierarchy=args.unit_hierarchy,
        deterministic=args.deterministic,
        tool_version=_tool_version(),
    )

    schema_errors: list[str] = []
    schema_rc = EXIT_OK
    if args.validate:
        schema_errors, schema_rc = _validate_cbom(cbom)

    effective_fail_on = _resolve_fail_on(args, config)
    fail_on_level = effective_fail_on or RiskLevel.CRITICAL

    try:
        if args.output_dir is not None:
            formats = _parse_emit_formats(args.emit)
            regressions = _emit_multi_artifacts(
                args.output_dir,
                formats,
                cbom=cbom,
                report=report,
                assessments=assessments,
                app_name=app_name,
                include_low=args.include_low,
                fail_on=fail_on_level,
                expired=expired,
                schema_errors=schema_errors,
                baseline_path=baseline_path,
            )
        else:
            rendered, regressions = _render_single_output(
                args,
                cbom=cbom,
                report=report,
                assessments=assessments,
                app_name=app_name,
                fail_on=fail_on_level,
                expired=expired,
                schema_errors=schema_errors,
                baseline_path=baseline_path,
            )
            _write_output(rendered, args.output)
    except (OSError, ValueError, TypeError) as exc:
        print(f"cbom-zos: error: {exc}", file=sys.stderr)
        return EXIT_CLI_ERROR

    return schema_rc or _compute_exit_code(
        args,
        assessments,
        effective_fail_on=effective_fail_on,
        expired=expired,
        regressions=regressions,
    )


__all__ = [
    "EXIT_CLI_ERROR",
    "EXIT_GOVERNANCE_FAILURE",
    "EXIT_OK",
    "EXIT_POLICY_FAILURE",
    "EXIT_SCHEMA_ERROR",
    "build_parser",
    "main",
]
