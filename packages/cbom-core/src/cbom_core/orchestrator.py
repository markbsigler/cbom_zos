"""Multi-language z/OS CBOM scanning orchestrator backed by PluginRegistry."""

from __future__ import annotations

import logging
import os
from collections.abc import Iterable, Iterator, Sequence
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, replace
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Final

from .config import PolicyConfig, ScanOverrideRule
from .encodings import decode_source, validate_encoding
from .models import CryptoFinding, ParseDiagnostic
from .plugins import PluginRegistry, PluginScanResult, ScanContext

logger = logging.getLogger(__name__)

SOURCE_FORMATS: Final = ("auto", "fixed", "free", "listing")
_BINARY_SNIFF_BYTES: Final = 1024
_HEAD_SNIFF_CHARS: Final = 4096


@dataclass(frozen=True, slots=True)
class ScanReport:
    """Aggregated multi-language scan findings and audit completeness telemetry."""

    findings: tuple[CryptoFinding, ...]
    files_scanned: int
    parse_errors: int
    unresolved_count: int
    diagnostics: tuple[ParseDiagnostic, ...] = ()
    files_by_scanner: tuple[tuple[str, int], ...] = ()
    errors: tuple[str, ...] = ()

    def to_metadata_properties(
        self, *, namespace: str = "cbom:zos"
    ) -> tuple[tuple[str, str], ...]:
        """Return CycloneDX metadata.properties entries summarizing the scan."""
        props: list[tuple[str, str]] = [
            (f"{namespace}:files-scanned", str(self.files_scanned)),
            (f"{namespace}:findings-total", str(len(self.findings))),
            (f"{namespace}:unresolved-sites", str(self.unresolved_count)),
            (f"{namespace}:parse-errors", str(self.parse_errors)),
            (f"{namespace}:scan-errors", str(len(self.errors))),
        ]
        for scanner_name, count in self.files_by_scanner:
            props.append((f"{namespace}:scanner:{scanner_name}:files", str(count)))
        return tuple(props)


def _is_probably_text(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            chunk = fh.read(_BINARY_SNIFF_BYTES)
    except OSError:
        return False
    return b"\x00" not in chunk


def _load_ignore_patterns(root: Path) -> tuple[str, ...]:
    ignore_file = root / ".cbomignore"
    if not ignore_file.is_file():
        return ()
    patterns: list[str] = []
    for raw in ignore_file.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            patterns.append(line)
    return tuple(patterns)


def _is_excluded(path: Path, exclude_patterns: Sequence[str]) -> bool:
    posix = path.as_posix()
    name = path.name
    for pat in exclude_patterns:
        if fnmatchcase(posix, pat) or fnmatchcase(name, pat):
            return True
    return False


def _walk_directory_candidates(
    root: Path,
    *,
    extensions: frozenset[str],
    include_extensionless: bool,
    exclude_patterns: Sequence[str],
    overrides: Sequence[ScanOverrideRule] = (),
) -> Iterator[Path]:
    local_excludes = (*exclude_patterns, *_load_ignore_patterns(root))
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if not d.startswith(".")
            and not _is_excluded(Path(dirpath) / d, local_excludes)
        )
        for fname in sorted(filenames):
            if fname.startswith("."):
                continue
            entry = Path(dirpath) / fname
            if _is_excluded(entry, local_excludes):
                continue
            ov = _match_override(entry, overrides)
            suffix = entry.suffix.lower()
            matched = (ov is not None and ov.scanner is not None) or (
                (suffix in extensions)
                if suffix
                else (include_extensionless and _is_probably_text(entry))
            )
            if matched:
                yield entry


def iter_candidate_files(
    targets: Sequence[Path],
    *,
    extensions: frozenset[str],
    include_extensionless: bool = False,
    exclude_patterns: Sequence[str] = (),
    overrides: Sequence[ScanOverrideRule] = (),
) -> Iterator[Path]:
    """Yield candidate z/OS source files from file/directory targets."""
    seen: set[Path] = set()
    for target in targets:
        if not target.exists():
            msg = f"Target path does not exist: {target}"
            raise FileNotFoundError(msg)
        entries: Iterable[Path] = (
            (target,)
            if target.is_file()
            else _walk_directory_candidates(
                target,
                extensions=extensions,
                include_extensionless=include_extensionless,
                exclude_patterns=exclude_patterns,
                overrides=overrides,
            )
        )
        for entry in entries:
            if target.is_file() and _is_excluded(entry, exclude_patterns):
                continue
            resolved = entry.resolve()
            if resolved not in seen:
                seen.add(resolved)
                yield entry


def _match_override(
    path: Path, overrides: Sequence[ScanOverrideRule]
) -> ScanOverrideRule | None:
    for rule in overrides:
        if rule.matches(path):
            return rule
    return None


@dataclass(frozen=True, slots=True)
class _Outcome:
    scanner: str | None
    result: PluginScanResult
    error: str | None = None


_WORKER_REGISTRY: PluginRegistry | None = None


def _worker_registry() -> PluginRegistry:
    """Discover plugins once per worker process instead of once per file."""
    global _WORKER_REGISTRY  # noqa: PLW0603
    if _WORKER_REGISTRY is None:
        _WORKER_REGISTRY = PluginRegistry.discover()
    return _WORKER_REGISTRY


def _scan_single_worker(
    args: tuple[
        Path,
        str,
        str,
        tuple[Path, ...],
        PolicyConfig | None,
        tuple[str, ...] | None,
        str | None,
    ],
) -> _Outcome:
    (
        file_path,
        encoding,
        source_format,
        include_paths,
        config,
        allowed_scanners,
        forced_scanner,
    ) = args
    return _scan_single_guarded(
        file_path,
        registry=_worker_registry(),
        encoding=encoding,
        source_format=source_format,
        include_paths=include_paths,
        config=config,
        allowed_scanners=allowed_scanners,
        forced_scanner=forced_scanner,
    )


def _scan_single_guarded(  # noqa: PLR0913
    file_path: Path,
    *,
    registry: PluginRegistry,
    encoding: str,
    source_format: str,
    include_paths: tuple[Path, ...],
    config: PolicyConfig | None,
    allowed_scanners: Sequence[str] | None,
    forced_scanner: str | None,
) -> _Outcome:
    """Scan one file, turning any failure into an error so the run fails closed."""
    try:
        name, result = _scan_single_with_registry(
            file_path,
            registry=registry,
            encoding=encoding,
            source_format=source_format,
            include_paths=include_paths,
            config=config,
            allowed_scanners=allowed_scanners,
            forced_scanner=forced_scanner,
        )
    except Exception as exc:
        logger.debug("scan failed for %s", file_path, exc_info=True)
        return _Outcome(None, PluginScanResult(), f"{file_path}: {_describe(exc)}")
    return _Outcome(name, result)


def _describe(exc: Exception) -> str:
    if isinstance(exc, (OSError, ValueError)):
        return str(exc)
    return f"scanner failed ({type(exc).__name__}: {exc})"


def _scan_single_with_registry(  # noqa: PLR0913
    file_path: Path,
    *,
    registry: PluginRegistry,
    encoding: str,
    source_format: str,
    include_paths: tuple[Path, ...],
    config: PolicyConfig | None,
    allowed_scanners: Sequence[str] | None,
    forced_scanner: str | None,
) -> tuple[str | None, PluginScanResult]:
    text, encoding = decode_source(file_path.read_bytes(), encoding)
    head = text[:_HEAD_SNIFF_CHARS]
    plugin = registry.resolve_scanner(
        file_path,
        head,
        allowed_scanners=allowed_scanners,
        forced_scanner=forced_scanner,
    )
    if plugin is None:
        return None, PluginScanResult()
    ctx = ScanContext(
        file_path=file_path,
        text=text,
        encoding=encoding,
        source_format=source_format,
        include_paths=include_paths,
        config=config,
        registry=registry,
    )
    return plugin.name, plugin.scan_file(ctx)


def _prepare_work_items(  # noqa: PLR0913
    files: Sequence[Path],
    *,
    encoding: str,
    source_format: str,
    include_paths: tuple[Path, ...],
    config: PolicyConfig | None,
    allowed_scanners: tuple[str, ...] | None,
) -> list[
    tuple[
        Path,
        str,
        str,
        tuple[Path, ...],
        PolicyConfig | None,
        tuple[str, ...] | None,
        str | None,
    ]
]:
    overrides = config.scan.overrides if config is not None else ()
    items = []
    for path in files:
        ov = _match_override(path, overrides)
        items.append(
            (
                path,
                (ov.encoding if ov and ov.encoding else encoding),
                (ov.source_format if ov and ov.source_format else source_format),
                include_paths,
                config,
                allowed_scanners,
                ov.scanner if ov else None,
            )
        )
    return items


def _validate_options(
    registry: PluginRegistry,
    *,
    allowed: tuple[str, ...] | None,
    overrides: Sequence[ScanOverrideRule],
    encoding: str,
    source_format: str,
) -> None:
    requested = set(allowed or ())
    requested.update(rule.scanner for rule in overrides if rule.scanner is not None)
    unknown = requested.difference(registry.scanner_names)
    if unknown:
        msg = f"Unknown scanner(s): {', '.join(sorted(unknown))}. See --list-scanners."
        raise ValueError(msg)
    for name in (encoding, *(rule.encoding for rule in overrides if rule.encoding)):
        validate_encoding(name)
    for fmt in (
        source_format,
        *(rule.source_format for rule in overrides if rule.source_format),
    ):
        if fmt not in SOURCE_FORMATS:
            msg = f"Unknown source format {fmt!r}; expected one of {SOURCE_FORMATS}"
            raise ValueError(msg)


def scan_paths(  # noqa: PLR0913
    targets: Sequence[Path],
    *,
    registry: PluginRegistry | None = None,
    encoding: str = "utf-8",
    source_format: str = "auto",
    include_paths: Sequence[Path] = (),
    scanners: Sequence[str] | None = None,
    include_extensionless: bool = False,
    exclude_patterns: Sequence[str] = (),
    jobs: int = 1,
    config: PolicyConfig | None = None,
    source_root: Path | None = None,
) -> ScanReport:
    """Scan one or more files/directories across all active z/OS scanner plugins.

    Reported file paths are relative to *source_root* (default: the working
    directory) when they lie beneath it, so reports and baselines are portable.
    """
    active_registry = registry if registry is not None else PluginRegistry.discover()
    allowed = tuple(scanners) if scanners else None
    overrides = config.scan.overrides if config is not None else ()
    _validate_options(
        active_registry,
        allowed=allowed,
        overrides=overrides,
        encoding=encoding,
        source_format=source_format,
    )
    files = list(
        iter_candidate_files(
            targets,
            extensions=active_registry.all_extensions(allowed),
            include_extensionless=include_extensionless,
            exclude_patterns=exclude_patterns,
            overrides=overrides,
        )
    )
    work_items = _prepare_work_items(
        files,
        encoding=encoding,
        source_format=source_format,
        include_paths=tuple(include_paths),
        config=config,
        allowed_scanners=allowed,
    )

    if jobs > 1 and len(work_items) > 1 and registry is None:
        with ProcessPoolExecutor(max_workers=jobs) as pool:
            chunk = max(1, len(work_items) // (jobs * 4))
            results = list(pool.map(_scan_single_worker, work_items, chunksize=chunk))
    else:
        results = [
            _scan_single_guarded(
                item[0],
                registry=active_registry,
                encoding=item[1],
                source_format=item[2],
                include_paths=item[3],
                config=item[4],
                allowed_scanners=item[5],
                forced_scanner=item[6],
            )
            for item in work_items
        ]
    return _relativize(_aggregate(results), source_root or Path())


def _relativize(report: ScanReport, root: Path) -> ScanReport:
    base = Path(os.path.abspath(root))  # noqa: PTH100
    cache: dict[str, str] = {}

    def portable(file_path: str) -> str:
        if not file_path or file_path == "<memory>":
            return file_path
        if file_path not in cache:
            try:
                rel = Path(os.path.abspath(file_path)).relative_to(base)  # noqa: PTH100
                cache[file_path] = rel.as_posix()
            except ValueError:
                cache[file_path] = file_path
        return cache[file_path]

    return replace(
        report,
        findings=tuple(
            replace(f, file_path=portable(f.file_path)) for f in report.findings
        ),
        diagnostics=tuple(
            replace(d, file_path=portable(d.file_path)) for d in report.diagnostics
        ),
    )


def _norm_path(file_path: str, cache: dict[str, str]) -> str:
    if not file_path or file_path == "<memory>":
        return file_path
    if file_path not in cache:
        cache[file_path] = str(Path(file_path).resolve())
    return cache[file_path]


def _aggregate(results: Sequence[_Outcome]) -> ScanReport:
    all_findings: list[CryptoFinding] = []
    all_diagnostics: list[ParseDiagnostic] = []
    seen_findings: set[tuple[object, ...]] = set()
    seen_diags: set[tuple[object, ...]] = set()
    scanner_counts: dict[str, int] = {}
    errors: list[str] = []
    resolved: dict[str, str] = {}
    files_scanned = 0

    for outcome in results:
        if outcome.error is not None:
            errors.append(outcome.error)
        scanner_name, res = outcome.scanner, outcome.result
        if scanner_name is None:
            continue
        files_scanned += 1 + res.extra_files_scanned
        scanner_counts[scanner_name] = (
            scanner_counts.get(scanner_name, 0) + 1 + res.extra_files_scanned
        )
        for finding in res.findings:
            sig = (
                _norm_path(finding.file_path, resolved),
                finding.line_numbers,
                finding.name,
                finding.symbols,
                finding.language,
                finding.asset_type,
            )
            if sig not in seen_findings:
                seen_findings.add(sig)
                all_findings.append(finding)
        for diag in res.diagnostics:
            dsig = (
                _norm_path(diag.file_path, resolved),
                diag.line,
                diag.column,
                diag.message,
            )
            if dsig not in seen_diags:
                seen_diags.add(dsig)
                all_diagnostics.append(diag)

    return ScanReport(
        findings=tuple(all_findings),
        files_scanned=files_scanned,
        parse_errors=len(all_diagnostics),
        unresolved_count=sum(1 for f in all_findings if f.unresolved),
        diagnostics=tuple(all_diagnostics),
        files_by_scanner=tuple(sorted(scanner_counts.items())),
        errors=tuple(errors),
    )


__all__ = [
    "SOURCE_FORMATS",
    "ScanReport",
    "iter_candidate_files",
    "scan_paths",
]
