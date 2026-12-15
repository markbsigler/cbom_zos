"""Command-line interface for cbom-hlasm."""

import argparse
import json
import logging
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import cast

from . import __version__
from .cbom_builder import CycloneDXCBOMDict, build_cyclonedx_cbom
from .config import PolicyConfig, load_policy_config
from .normalizer import SourceFormat
from .policy import PolicyAssessment, RiskLevel, evaluate_findings, exceeds_threshold
from .reporters import (
    build_diff_markdown_report,
    build_markdown_report,
    build_sarif_report,
    diff_cyclonedx_cboms,
    merge_cyclonedx_cboms,
)
from .scanner import HLASM_EXTENSIONS, ScanReport, scan_hlasm_file, scan_paths
from .validation import validate_cyclonedx_cbom


def _positive_int(value: str) -> int:
    parsed = int(value)
    if parsed < 1:
        msg = "must be an integer >= 1"
        raise argparse.ArgumentTypeError(msg)
    return parsed


def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser for the cbom-hlasm CLI."""
    parser = argparse.ArgumentParser(
        prog="cbom-hlasm",
        description="Scan HLASM source files and generate a CycloneDX 1.6 CBOM.",
    )
    parser.add_argument(
        "targets",
        nargs="+",
        type=Path,
        help="HLASM source files/directories to scan (or CBOM JSON files with --merge)",
    )
    parser.add_argument(
        "--app-name",
        default="zOS-HLASM-Application",
        help="Application name in CBOM metadata",
    )
    parser.add_argument(
        "--app-version",
        default="1.0.0",
        help="Application version in CBOM metadata",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        help="Output file path (default: stdout)",
    )
    parser.add_argument(
        "--output-format",
        choices=("cyclonedx", "sarif", "markdown"),
        default="cyclonedx",
        help="Output format: cyclonedx (default), sarif (2.1.0), or markdown",
    )
    parser.add_argument(
        "--encoding",
        default="utf-8",
        help="Source file text encoding (default: utf-8; e.g. cp037, cp500, cp1140)",
    )
    parser.add_argument(
        "--format",
        dest="source_format",
        choices=[fmt.value for fmt in SourceFormat],
        default=SourceFormat.AUTO.value,
        help="HLASM source layout: auto (default), fixed (80-col), free, or listing",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to cbom-hlasm TOML config (custom macros, overrides, suppressions)",
    )
    parser.add_argument(
        "--diff",
        dest="diff_baseline",
        type=Path,
        default=None,
        help="Baseline CycloneDX 1.6 CBOM JSON to diff against current scan results",
    )
    parser.add_argument(
        "-I",
        "--copybook-path",
        dest="copybook_paths",
        action="append",
        type=Path,
        default=[],
        help="Directory to search for HLASM COPY members (repeatable)",
    )
    parser.add_argument(
        "--extensions",
        default=",".join(sorted(HLASM_EXTENSIONS)),
        help="Comma-separated file extensions for directory scans",
    )
    parser.add_argument(
        "--include-extensionless",
        action="store_true",
        help="Include extensionless text files (e.g., extracted z/OS PDS members)",
    )
    parser.add_argument(
        "-j",
        "--jobs",
        type=_positive_int,
        default=1,
        help="Number of parallel worker processes for multi-file scans (default: 1)",
    )
    parser.add_argument(
        "--validate",
        action="store_true",
        help="Validate generated CycloneDX 1.6 CBOM against the official JSON schema",
    )
    parser.add_argument(
        "--fail-on",
        choices=(
            RiskLevel.CRITICAL.value,
            RiskLevel.HIGH.value,
            RiskLevel.MEDIUM.value,
        ),
        default=None,
        help="Exit with code 1 if any finding meets or exceeds this risk level",
    )
    parser.add_argument(
        "--include-low",
        action="store_true",
        help="Include low-risk inventory entries when emitting SARIF output",
    )
    parser.add_argument(
        "--csect-hierarchy",
        action="store_true",
        help="Emit CSECT library components and app->CSECT->asset dependencies",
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
        help="Enable debug logging for parse diagnostics",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def _write_output(rendered: str, output_path: Path | None) -> None:
    if output_path is not None:
        output_path.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)


def _validate_cbom_or_report(cbom: CycloneDXCBOMDict) -> int:
    try:
        errors = validate_cyclonedx_cbom(cbom)
    except (ImportError, RuntimeError) as exc:
        print(f"cbom-hlasm: validation error: {exc}", file=sys.stderr)
        return 3
    if errors:
        for err in errors:
            print(f"cbom-hlasm: schema violation: {err}", file=sys.stderr)
        return 3
    return 0


def _load_cbom_json(target: Path) -> CycloneDXCBOMDict:
    parsed = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(parsed, dict):
        msg = f"Expected JSON object in {target}"
        raise TypeError(msg)
    return cast("CycloneDXCBOMDict", parsed)


def _run_merge_mode(args: argparse.Namespace) -> int:
    try:
        loaded = [_load_cbom_json(target) for target in args.targets]
    except (OSError, ValueError, TypeError) as exc:
        print(f"cbom-hlasm: error: {exc}", file=sys.stderr)
        return 2

    merged = merge_cyclonedx_cboms(
        loaded, app_name=args.app_name, app_version=args.app_version
    )
    if args.validate:
        rc = _validate_cbom_or_report(merged)
        if rc != 0:
            return rc

    _write_output(json.dumps(merged, indent=2), args.output)
    return 0


def _render_diff_output(
    args: argparse.Namespace,
    report: ScanReport,
) -> tuple[str | None, int]:
    try:
        baseline = _load_cbom_json(args.diff_baseline)
    except (OSError, ValueError, TypeError) as exc:
        print(f"cbom-hlasm: error: {exc}", file=sys.stderr)
        return None, 2
    current = build_cyclonedx_cbom(
        report.findings,
        app_name=args.app_name,
        app_version=args.app_version,
        metadata_properties=report.to_metadata_properties(),
        include_csect_hierarchy=args.csect_hierarchy,
    )
    diff = diff_cyclonedx_cboms(baseline, current)
    if args.output_format == "markdown":
        return (
            build_diff_markdown_report(
                diff,
                baseline_label=str(args.diff_baseline),
                current_label=args.app_name,
            ),
            0,
        )
    return json.dumps(diff, indent=2), 0


def _render_output(
    args: argparse.Namespace,
    report: ScanReport,
    assessments: Sequence[PolicyAssessment],
) -> tuple[str | None, int]:
    if args.diff_baseline is not None:
        return _render_diff_output(args, report)

    if args.output_format == "cyclonedx":
        cbom = build_cyclonedx_cbom(
            report.findings,
            app_name=args.app_name,
            app_version=args.app_version,
            metadata_properties=report.to_metadata_properties(),
            include_csect_hierarchy=args.csect_hierarchy,
        )
        if args.validate:
            rc = _validate_cbom_or_report(cbom)
            if rc != 0:
                return None, rc
        return json.dumps(cbom, indent=2), 0

    if args.output_format == "sarif":
        sarif = build_sarif_report(
            assessments,
            include_low=args.include_low,
            diagnostics=report.diagnostics,
        )
        return json.dumps(sarif, indent=2), 0

    return (
        build_markdown_report(
            assessments,
            app_name=args.app_name,
            files_scanned=report.files_scanned,
            parse_errors=report.parse_errors,
            diagnostics=report.diagnostics,
        ),
        0,
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Run the cbom-hlasm CLI and return an exit status code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s: %(message)s",
    )

    if args.merge:
        return _run_merge_mode(args)

    extensions = frozenset(
        ext.strip() for ext in args.extensions.split(",") if ext.strip()
    )
    source_format = SourceFormat(args.source_format)

    try:
        config: PolicyConfig | None = (
            load_policy_config(args.config) if args.config is not None else None
        )
        report = scan_paths(
            args.targets,
            encoding=args.encoding,
            source_format=source_format,
            copybook_paths=args.copybook_paths,
            extensions=extensions,
            include_extensionless=args.include_extensionless,
            jobs=args.jobs,
            config=config,
        )
    except (OSError, ValueError, TypeError) as exc:
        print(f"cbom-hlasm: error: {exc}", file=sys.stderr)
        return 2

    assessments = evaluate_findings(report.findings, config=config)
    rendered, rc = _render_output(args, report, assessments)
    if rc != 0 or rendered is None:
        return rc

    _write_output(rendered, args.output)

    if args.fail_on is not None and exceeds_threshold(
        assessments, RiskLevel(args.fail_on)
    ):
        return 1
    return 0


__all__ = ["build_parser", "main", "scan_hlasm_file"]


if __name__ == "__main__":
    raise SystemExit(main())
