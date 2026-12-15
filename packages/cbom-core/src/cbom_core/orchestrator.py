"""Multi-language z/OS CBOM scanning orchestrator backed by PluginRegistry."""

from __future__ import annotations

import logging
import os
from collections.abc import Iterable, Iterator, Sequence
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Final

from .config import PolicyConfig, ScanOverrideRule
from .models import CryptoFinding, ParseDiagnostic
from .plugins import PluginRegistry, PluginScanResult, ScanContext

logger = logging.getLogger(__name__)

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

    def to_metadata_properties(
        self, *, namespace: str = "cbom:zos"
    ) -> tuple[tuple[str, str], ...]:
        """Return CycloneDX metadata.properties entries summarizing the scan."""
        props: list[tuple[str, str]] = [
            (f"{namespace}:files-scanned", str(self.files_scanned)),
            (f"{namespace}:findings-total", str(len(self.findings))),
            (f"{namespace}:unresolved-sites", str(self.unresolved_count)),
            (f"{namespace}:parse-errors", str(self.parse_errors)),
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
) -> tuple[str | None, PluginScanResult]:
    (
        file_path,
        encoding,
        source_format,
        include_paths,
        config,
        allowed_scanners,
        forced_scanner,
    ) = args
    registry = PluginRegistry.discover()
    return _scan_single_with_registry(
        file_path,
        registry=registry,
        encoding=encoding,
        source_format=source_format,
        include_paths=include_paths,
        config=config,
        allowed_scanners=allowed_scanners,
        forced_scanner=forced_scanner,
    )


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
    text = file_path.read_text(encoding=encoding, errors="replace")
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
) -> ScanReport:
    """Scan one or more files/directories across all active z/OS scanner plugins."""
    active_registry = registry if registry is not None else PluginRegistry.discover()
    allowed = tuple(scanners) if scanners else None
    overrides = config.scan.overrides if config is not None else ()
    requested = set(allowed or ())
    requested.update(rule.scanner for rule in overrides if rule.scanner is not None)
    unknown = requested.difference(active_registry.scanner_names)
    if unknown:
        msg = f"Unknown scanner(s): {', '.join(sorted(unknown))}. See --list-scanners."
        raise ValueError(msg)
    extensions = active_registry.all_extensions(allowed)
    files = list(
        iter_candidate_files(
            targets,
            extensions=extensions,
            include_extensionless=include_extensionless,
            exclude_patterns=exclude_patterns,
            overrides=overrides,
        )
    )
    inc_tuple = tuple(include_paths)
    work_items = _prepare_work_items(
        files,
        encoding=encoding,
        source_format=source_format,
        include_paths=inc_tuple,
        config=config,
        allowed_scanners=allowed,
    )

    if jobs > 1 and len(work_items) > 1 and registry is None:
        with ProcessPoolExecutor(max_workers=jobs) as pool:
            results = list(pool.map(_scan_single_worker, work_items))
    else:
        results = [
            _scan_single_with_registry(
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

    all_findings: list[CryptoFinding] = []
    all_diagnostics: list[ParseDiagnostic] = []
    seen_findings: set[tuple[object, ...]] = set()
    seen_diags: set[tuple[object, ...]] = set()
    scanner_counts: dict[str, int] = {}
    files_scanned = 0

    for scanner_name, res in results:
        if scanner_name is None:
            continue
        files_scanned += 1 + res.extra_files_scanned
        scanner_counts[scanner_name] = (
            scanner_counts.get(scanner_name, 0) + 1 + res.extra_files_scanned
        )
        for finding in res.findings:
            norm_path = (
                str(Path(finding.file_path).resolve())
                if finding.file_path and finding.file_path != "<memory>"
                else finding.file_path
            )
            sig = (
                norm_path,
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
            norm_dpath = (
                str(Path(diag.file_path).resolve())
                if diag.file_path and diag.file_path != "<memory>"
                else diag.file_path
            )
            dsig = (norm_dpath, diag.line, diag.column, diag.message)
            if dsig not in seen_diags:
                seen_diags.add(dsig)
                all_diagnostics.append(diag)

    unresolved_count = sum(1 for f in all_findings if f.unresolved)
    return ScanReport(
        findings=tuple(all_findings),
        files_scanned=files_scanned,
        parse_errors=len(all_diagnostics),
        unresolved_count=unresolved_count,
        diagnostics=tuple(all_diagnostics),
        files_by_scanner=tuple(sorted(scanner_counts.items())),
    )


__all__ = [
    "ScanReport",
    "iter_candidate_files",
    "scan_paths",
]
