"""Unified command-line interface for cbom-zos."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Iterable, Sequence
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Final, cast

from .cbom_builder import CycloneDXCBOMDict, build_cyclonedx_cbom
from .config import PolicyConfig, ScanSettings, load_policy_config
from .encodings import AUTO_ENCODING, validate_encoding
from .orchestrator import SOURCE_FORMATS, ScanReport, scan_paths
from .plugins import PluginRegistry
from .policy import (
    GateResult,
    PolicyAssessment,
    RiskLevel,
    evaluate_findings,
    find_expired_suppressions,
)
from .reporters import (
    CBOMDiffDict,
    build_diff_markdown_report,
    build_markdown_report,
    build_sarif_report,
    detect_cbom_regressions,
    diff_cyclonedx_cboms,
    merge_cyclonedx_cboms,
    render_junit_xml,
)
from .validation import validate_cyclonedx_cbom

EXIT_OK: Final = 0
EXIT_POLICY_FAILURE: Final = 1
EXIT_CLI_ERROR: Final = 2
EXIT_SCHEMA_ERROR: Final = 3
EXIT_GOVERNANCE_FAILURE: Final = 4
EXIT_SCAN_INCOMPLETE: Final = 5

_REPORT_FILES: Final = {
    "cyclonedx": "cbom.json",
    "sarif": "cbom.sarif.json",
    "markdown": "cbom-report.md",
    "junit": "cbom-junit.xml",
}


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


def _encoding(value: str) -> str:
    try:
        return validate_encoding(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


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
        choices=tuple(_REPORT_FILES),
        help="Single output (default: CycloneDX, or JSON diff with a baseline)",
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
        type=_encoding,
        default=None,
        help=(
            f"Source text encoding (default: {AUTO_ENCODING}, which reads UTF-8 "
            "and falls back to IBM-037 for EBCDIC; e.g. cp037, cp1047, cp1140)"
        ),
    )
    parser.add_argument(
        "--format",
        dest="source_format",
        choices=SOURCE_FORMATS,
        default=None,
        help="Source layout hint (default: auto)",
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
        help="Require --diff or [app].baseline_cbom and exit 4 on regressions",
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


def _load_cbom_json(target: Path, *, baseline: bool = False) -> CycloneDXCBOMDict:
    parsed = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(parsed, dict):
        msg = f"Expected JSON object in {target}"
        raise TypeError(msg)
    if baseline:
        _check_baseline(parsed, target)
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
    if not targets and args.file_list is None and config and config.scan.targets:
        base = config_dir if config_dir is not None else Path()
        for raw_t in config.scan.targets:
            p = Path(raw_t)
            targets.append(p if p.is_absolute() else base / p)
    return targets


def _output_paths(
    args: argparse.Namespace, baseline: Path | None
) -> dict[str, Path | None]:
    formats = _parse_emit_formats(args.emit)
    if args.output_dir is None:
        fmt = args.output_format
        if baseline is not None and fmt in (None, "markdown"):
            fmt = "diff-markdown" if fmt == "markdown" else "diff-json"
        return {fmt or "cyclonedx": args.output}

    directory: Path = args.output_dir
    paths: dict[str, Path | None] = {
        fmt: directory / _REPORT_FILES[fmt] for fmt in formats
    }
    if baseline is not None:
        paths["diff-json"] = directory / "cbom-diff.json"
        paths["diff-markdown"] = directory / "cbom-diff.md"
    return paths


def _protect_baseline(path: Path, outputs: Iterable[Path | None]) -> None:
    resolved = path.resolve()
    for output in outputs:
        if output is not None and (
            output.resolve() == resolved
            or (path.exists() and output.exists() and output.samefile(path))
        ):
            msg = f"Output {output} would overwrite the baseline {path}"
            raise ValueError(msg)


def _check_baseline(baseline: dict[str, object], path: Path) -> None:
    if baseline.get("bomFormat") != "CycloneDX" or baseline.get("specVersion") != "1.6":
        msg = f"Expected a CycloneDX 1.6 baseline in {path}"
        raise ValueError(msg)
    components = baseline.get("components")
    if not isinstance(components, list):
        msg = f"Expected a components array in baseline {path}"
        raise TypeError(msg)
    for index, component in enumerate(components):
        if not _valid_baseline_component(component):
            msg = f"Invalid components[{index}] in baseline {path}"
            raise ValueError(msg)


def _valid_baseline_component(component: object) -> bool:
    if not isinstance(component, dict) or not isinstance(component.get("name"), str):
        return False
    kind = component.get("type")
    if kind != "cryptographic-asset":
        return isinstance(kind, str)
    props = component.get("cryptoProperties")
    return isinstance(props, dict) and isinstance(props.get("assetType"), str)


def _run_merge_mode(args: argparse.Namespace, configured: Path | None) -> int:
    if args.diff_baseline is not None or args.fail_on_regression:
        print("cbom-zos: error: --merge cannot compare baselines", file=sys.stderr)
        return EXIT_CLI_ERROR
    if not args.targets:
        print(
            "cbom-zos: error: --merge requires input CBOM JSON files",
            file=sys.stderr,
        )
        return EXIT_CLI_ERROR
    if configured is not None:
        _protect_baseline(configured, [args.output])
    loaded = [_load_cbom_json(target) for target in args.targets]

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


def _write_reports(  # noqa: PLR0913
    outputs: dict[str, Path | None],
    *,
    cbom: CycloneDXCBOMDict,
    report: ScanReport,
    assessments: Sequence[PolicyAssessment],
    app_name: str,
    include_low: bool,
    gate: GateResult,
    diff: CBOMDiffDict | None,
    baseline_path: Path | None,
) -> None:
    if "cyclonedx" in outputs:
        _write_output(json.dumps(cbom, indent=2), outputs["cyclonedx"])
    if "sarif" in outputs:
        sarif = build_sarif_report(
            assessments,
            include_low=include_low,
            diagnostics=report.diagnostics,
            tool_version=_tool_version(),
        )
        _write_output(json.dumps(sarif, indent=2), outputs["sarif"])
    if "markdown" in outputs:
        md = build_markdown_report(
            assessments,
            app_name=app_name,
            files_scanned=report.files_scanned,
            parse_errors=report.parse_errors,
            diagnostics=report.diagnostics,
        )
        _write_output(md, outputs["markdown"])
    if "junit" in outputs:
        junit_xml = render_junit_xml(assessments, gate, app_name=app_name)
        _write_output(junit_xml, outputs["junit"])
    if diff is not None and "diff-json" in outputs:
        _write_output(json.dumps(diff, indent=2), outputs["diff-json"])
    if diff is not None and "diff-markdown" in outputs:
        _write_output(
            build_diff_markdown_report(
                diff, baseline_label=str(baseline_path), current_label=app_name
            ),
            outputs["diff-markdown"],
        )


def _parse_emit_formats(raw_emit: str) -> list[str]:
    formats = [fmt.strip().lower() for fmt in raw_emit.split(",") if fmt.strip()]
    if not formats:
        msg = "--emit requires at least one format"
        raise ValueError(msg)
    invalid = [fmt for fmt in formats if fmt not in _REPORT_FILES]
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


def _compute_exit_code(gate: GateResult) -> int:
    for supp in gate.expired_suppressions:
        print(
            f"cbom-zos: expired suppression ({supp.expires}): {supp.reason}",
            file=sys.stderr,
        )
    for reg in gate.regressions:
        print(f"cbom-zos: regression: {reg}", file=sys.stderr)
    for error in gate.scan_errors:
        print(f"cbom-zos: scan error: {error}", file=sys.stderr)
    if gate.schema_errors:
        return EXIT_SCHEMA_ERROR
    if gate.expired_suppressions or gate.regressions:
        return EXIT_GOVERNANCE_FAILURE
    if gate.violations:
        return EXIT_POLICY_FAILURE
    return EXIT_SCAN_INCOMPLETE if gate.scan_errors else EXIT_OK


def _resolve_scanners(raw: str | None, settings: ScanSettings) -> tuple[str, ...]:
    if raw is None:
        return settings.scanners
    scanners = tuple(name.strip() for name in raw.split(","))
    if not all(scanners):
        msg = "--scanners requires nonempty scanner names"
        raise ValueError(msg)
    return scanners


def _scan(
    args: argparse.Namespace, config: PolicyConfig | None, config_dir: Path | None
) -> ScanReport:
    targets = _resolve_targets(args, config, config_dir)
    if not targets:
        msg = "No scan targets provided (pass paths, --file-list, or [scan].targets)"
        raise ValueError(msg)
    settings = config.scan if config else ScanSettings()
    include_paths: list[Path] = list(args.include_paths)
    base = config_dir or Path()
    include_paths.extend(base / path for path in settings.include_paths)
    report = scan_paths(
        targets,
        encoding=args.encoding or settings.encoding or AUTO_ENCODING,
        source_format=args.source_format or settings.source_format or "auto",
        include_paths=include_paths,
        scanners=_resolve_scanners(args.scanners, settings),
        include_extensionless=(
            args.include_extensionless or settings.include_extensionless
        ),
        exclude_patterns=[*settings.exclude, *args.excludes],
        jobs=args.jobs or settings.jobs or 1,
        config=config,
    )
    if not report.files_scanned and not report.errors:
        msg = "No files scanned; check targets, scanners, extensions and exclusions"
        raise ValueError(msg)
    return report


def _run_scan(
    args: argparse.Namespace, config: PolicyConfig | None, configured: Path | None
) -> int:
    # A delta must not implicitly compare against or overwrite the full inventory.
    baseline_path: Path | None = args.diff_baseline
    if baseline_path is None and args.file_list is None:
        baseline_path = configured
    if args.fail_on_regression and baseline_path is None:
        msg = "--fail-on-regression requires a baseline (use --diff for a file list)"
        raise ValueError(msg)
    outputs = _output_paths(args, baseline_path)
    for path in {configured, baseline_path}:
        if path is not None:
            _protect_baseline(path, outputs.values())
    baseline = _load_cbom_json(baseline_path, baseline=True) if baseline_path else None
    report = _scan(args, config, args.config.parent if args.config else None)

    app_name = args.app_name or (
        config.app.name if config and config.app.name else "zOS-Application"
    )
    app_version = args.app_version or (
        config.app.version if config and config.app.version else "1.0.0"
    )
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

    try:
        diff = diff_cyclonedx_cboms(baseline, cbom) if baseline is not None else None
    except (KeyError, AttributeError) as exc:
        msg = f"Invalid component data in baseline {baseline_path}: {exc}"
        raise ValueError(msg) from exc
    threshold = _resolve_fail_on(args, config)
    gate = GateResult(
        violations=frozenset(a for a in assessments if a.violates(threshold)),
        expired_suppressions=(
            find_expired_suppressions(config)
            if args.fail_on_expired_suppressions
            else ()
        ),
        regressions=(
            detect_cbom_regressions(diff)
            if args.fail_on_regression and diff is not None
            else ()
        ),
        schema_errors=_validate_cbom(cbom)[0] if args.validate else (),
        scan_errors=report.errors,
    )
    _write_reports(
        outputs,
        cbom=cbom,
        report=report,
        assessments=assessments,
        app_name=app_name,
        include_low=args.include_low,
        gate=gate,
        diff=diff,
        baseline_path=baseline_path,
    )
    return _compute_exit_code(gate)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the unified cbom-zos CLI and return an exit status code."""
    args = build_parser().parse_args(argv)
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

    try:
        config = load_policy_config(args.config) if args.config is not None else None
        configured = (
            args.config.parent / config.app.baseline_cbom
            if config and config.app.baseline_cbom
            else None
        )
        if args.merge:
            return _run_merge_mode(args, configured)
        return _run_scan(args, config, configured)
    except (OSError, ValueError, TypeError) as exc:
        print(f"cbom-zos: error: {exc}", file=sys.stderr)
        return EXIT_CLI_ERROR
    except Exception as exc:
        logging.getLogger(__name__).debug("internal error", exc_info=True)
        print(f"cbom-zos: internal error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_SCAN_INCOMPLETE


__all__ = [
    "EXIT_CLI_ERROR",
    "EXIT_GOVERNANCE_FAILURE",
    "EXIT_OK",
    "EXIT_POLICY_FAILURE",
    "EXIT_SCAN_INCOMPLETE",
    "EXIT_SCHEMA_ERROR",
    "build_parser",
    "main",
]
