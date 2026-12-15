"""High-level HLASM file and source scanning orchestration."""

import logging
import os
import re
from collections.abc import Iterator, Mapping, Sequence
from collections.abc import Set as AbstractSet
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from antlr4 import CommonTokenStream, InputStream, ParseTreeWalker
from antlr4.error.ErrorListener import ErrorListener

from .config import CustomMacroRule, PolicyConfig
from .generated.HLASMCryptoLexer import HLASMCryptoLexer
from .generated.HLASMCryptoParser import HLASMCryptoParser
from .listener import HLASMCBOMListener, SymbolContext
from .models import CryptoFinding, LogicalLine, ParseDiagnostic
from .normalizer import SourceFormat, normalize_hlasm

logger = logging.getLogger(__name__)

HLASM_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {".asm", ".hlasm", ".s", ".mac", ".cpy", ".lst"}
)
_COPYBOOK_SUFFIXES: Final[tuple[str, ...]] = (
    "",
    ".mac",
    ".cpy",
    ".asm",
    ".hlasm",
    ".s",
)
_COPY_DIRECTIVE_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s+COPY\s+([A-Za-z@#$_.][A-Za-z0-9@#$_.]*)\b", re.IGNORECASE
)
_BINARY_SNIFF_BYTES: Final = 1024


@dataclass(frozen=True, slots=True)
class ScanReport:
    """Aggregated scan findings and audit completeness telemetry."""

    findings: tuple[CryptoFinding, ...]
    files_scanned: int
    parse_errors: int
    unresolved_count: int
    diagnostics: tuple[ParseDiagnostic, ...] = ()

    def to_metadata_properties(self) -> tuple[tuple[str, str], ...]:
        """Return CycloneDX metadata.properties entries summarizing the scan."""
        return (
            ("cbom:hlasm:files-scanned", str(self.files_scanned)),
            ("cbom:hlasm:findings-total", str(len(self.findings))),
            ("cbom:hlasm:unresolved-sites", str(self.unresolved_count)),
            ("cbom:hlasm:parse-errors", str(self.parse_errors)),
        )


@dataclass(frozen=True, slots=True)
class _CopybookCacheEntry:
    symbols: SymbolContext
    results: tuple[
        tuple[Path, tuple[CryptoFinding, ...], tuple[ParseDiagnostic, ...]], ...
    ]


class _LoggingErrorListener(ErrorListener):
    """Routes ANTLR4 syntax diagnostics to Python logging and structured records."""

    def __init__(self, file_path: str, line_map: Mapping[int, LogicalLine]) -> None:
        self._file_path = file_path
        self._line_map = line_map
        self.diagnostics: list[ParseDiagnostic] = []

    @property
    def error_count(self) -> int:
        return len(self.diagnostics)

    def syntaxError(  # noqa: N802, PLR0913, PLR0917
        self,
        recognizer: object,  # noqa: ARG002
        offendingSymbol: object,  # noqa: ARG002, N803
        line: int,
        column: int,
        msg: str,
        e: object,  # noqa: ARG002
    ) -> None:
        orig_info = self._line_map.get(line)
        orig_line = orig_info.start_line if orig_info is not None else line
        self.diagnostics.append(
            ParseDiagnostic(
                file_path=self._file_path,
                line=orig_line,
                column=column,
                message=msg,
            )
        )
        logger.debug("%s:%d:%d: %s", self._file_path, orig_line, column, msg)


def _resolve_copybook_path(
    member_name: str, copybook_paths: Sequence[Path]
) -> Path | None:
    """Resolve an HLASM COPY member name across search directories."""
    member_upper = member_name.upper()
    for base in copybook_paths:
        if not base.is_dir():
            continue
        for suffix in _COPYBOOK_SUFFIXES:
            for candidate_name in (
                f"{member_name}{suffix}",
                f"{member_name.lower()}{suffix}",
                f"{member_upper}{suffix}",
            ):
                candidate = base / candidate_name
                if candidate.is_file():
                    return candidate
        # Case-insensitive fallback scan for mixed-case filenames
        for entry in sorted(base.iterdir()):
            if entry.is_file() and entry.stem.upper() == member_upper:
                return entry
    return None


def _merge_symbol_context(target: SymbolContext, source: SymbolContext) -> None:
    target.equ_symbols.update(source.equ_symbols)
    target.dc_rule_tokens.update(source.dc_rule_tokens)
    target.dc_ints.update(source.dc_ints)
    target.vcon_map.update(source.vcon_map)
    target.dc_strings.update(source.dc_strings)
    target.dc_key_labels.update(source.dc_key_labels)
    target.addr_list_syms.update(source.addr_list_syms)


def _run_listener(
    normalized_text: str,
    line_map: Mapping[int, LogicalLine],
    *,
    file_path: str,
    initial_symbols: SymbolContext | None = None,
    custom_macros: Mapping[str, CustomMacroRule] | None = None,
) -> tuple[HLASMCBOMListener, tuple[ParseDiagnostic, ...]]:
    input_stream = InputStream(normalized_text)
    error_listener = _LoggingErrorListener(file_path, line_map)

    lexer = HLASMCryptoLexer(input_stream)
    lexer.removeErrorListeners()
    lexer.addErrorListener(error_listener)

    token_stream = CommonTokenStream(lexer)
    parser = HLASMCryptoParser(token_stream)
    parser.removeErrorListeners()
    parser.addErrorListener(error_listener)

    tree = parser.program()
    listener = HLASMCBOMListener(
        file_path=file_path,
        line_map=line_map,
        initial_symbols=initial_symbols,
        custom_macros=custom_macros,
    )
    ParseTreeWalker().walk(listener, tree)
    return listener, tuple(error_listener.diagnostics)


_CopyResult = tuple[Path, tuple[CryptoFinding, ...], tuple[ParseDiagnostic, ...]]


def _load_copybook_symbols(  # noqa: PLR0913
    normalized_text: str,
    *,
    copybook_paths: Sequence[Path],
    encoding: str,
    source_format: SourceFormat,
    seen: set[Path],
    cache: dict[Path, _CopybookCacheEntry] | None = None,
    custom_macros: Mapping[str, CustomMacroRule] | None = None,
) -> tuple[SymbolContext, list[_CopyResult]]:
    """Pre-scan COPY members referenced by *normalized_text* and collect symbols."""
    merged = SymbolContext()
    copy_results: list[_CopyResult] = []
    if not copybook_paths:
        return merged, copy_results

    for line in normalized_text.splitlines():
        match = _COPY_DIRECTIVE_RE.match(line)
        if match is None:
            continue
        member = match.group(1)
        resolved = _resolve_copybook_path(member, copybook_paths)
        if resolved is None:
            logger.debug("COPY member not found in copybook paths: %s", member)
            continue
        canonical = resolved.resolve()
        if canonical in seen:
            continue
        seen.add(canonical)

        if cache is not None and canonical in cache:
            entry = cache[canonical]
            _merge_symbol_context(merged, entry.symbols)
            copy_results.extend(entry.results)
            continue

        raw_copy = resolved.read_text(encoding=encoding, errors="replace")
        norm_copy, copy_line_map = normalize_hlasm(
            raw_copy, source_format=source_format
        )
        nested_syms, nested_results = _load_copybook_symbols(
            norm_copy,
            copybook_paths=copybook_paths,
            encoding=encoding,
            source_format=source_format,
            seen=seen,
            cache=cache,
            custom_macros=custom_macros,
        )
        copy_listener, copy_diags = _run_listener(
            norm_copy,
            copy_line_map,
            file_path=str(resolved),
            initial_symbols=nested_syms,
            custom_macros=custom_macros,
        )

        exported = copy_listener.export_symbols()
        combined_results: list[_CopyResult] = [
            *nested_results,
            (canonical, tuple(copy_listener.findings), copy_diags),
        ]
        if cache is not None:
            cache[canonical] = _CopybookCacheEntry(
                symbols=exported, results=tuple(combined_results)
            )
        _merge_symbol_context(merged, exported)
        copy_results.extend(combined_results)

    return merged, copy_results


def _scan_source_detailed(  # noqa: PLR0913
    raw_source: str,
    *,
    file_path: str = "<memory>",
    source_format: SourceFormat = SourceFormat.AUTO,
    copybook_paths: Sequence[Path] = (),
    encoding: str = "utf-8",
    copybook_cache: dict[Path, _CopybookCacheEntry] | None = None,
    config: PolicyConfig | None = None,
) -> tuple[list[CryptoFinding], tuple[ParseDiagnostic, ...], list[_CopyResult]]:
    normalized_text, line_map = normalize_hlasm(raw_source, source_format=source_format)
    custom_macros = config.custom_macro_map() if config is not None else None

    seen_copybooks: set[Path] = set()
    if file_path != "<memory>":
        candidate = Path(file_path)
        if candidate.exists():
            seen_copybooks.add(candidate.resolve())

    copy_symbols, copy_results = _load_copybook_symbols(
        normalized_text,
        copybook_paths=copybook_paths,
        encoding=encoding,
        source_format=source_format,
        seen=seen_copybooks,
        cache=copybook_cache,
        custom_macros=custom_macros,
    )
    listener, parse_diags = _run_listener(
        normalized_text,
        line_map,
        file_path=file_path,
        initial_symbols=copy_symbols,
        custom_macros=custom_macros,
    )
    return list(listener.findings), parse_diags, copy_results


def scan_hlasm_source(  # noqa: PLR0913
    raw_source: str,
    *,
    file_path: str = "<memory>",
    source_format: SourceFormat = SourceFormat.AUTO,
    copybook_paths: Sequence[Path] = (),
    encoding: str = "utf-8",
    config: PolicyConfig | None = None,
) -> list[CryptoFinding]:
    """Scan raw HLASM source text and return extracted cryptographic findings."""
    own_findings, _, copy_results = _scan_source_detailed(
        raw_source,
        file_path=file_path,
        source_format=source_format,
        copybook_paths=copybook_paths,
        encoding=encoding,
        config=config,
    )
    all_findings: list[CryptoFinding] = []
    for _, cb_findings, _ in copy_results:
        all_findings.extend(cb_findings)
    all_findings.extend(own_findings)
    return all_findings


def _scan_file_with_cache(  # noqa: PLR0913
    path: Path,
    encoding: str,
    source_format: SourceFormat,
    copybook_paths: tuple[Path, ...],
    *,
    copybook_cache: dict[Path, _CopybookCacheEntry] | None = None,
    config: PolicyConfig | None = None,
) -> tuple[Path, list[CryptoFinding], tuple[ParseDiagnostic, ...], list[_CopyResult]]:
    raw_source = path.read_text(encoding=encoding, errors="replace")
    own_findings, parse_diags, copy_results = _scan_source_detailed(
        raw_source,
        file_path=str(path),
        source_format=source_format,
        copybook_paths=copybook_paths,
        encoding=encoding,
        copybook_cache=copybook_cache,
        config=config,
    )
    return path.resolve(), own_findings, parse_diags, copy_results


def _scan_file_worker(
    args: tuple[Path, str, SourceFormat, tuple[Path, ...], PolicyConfig | None],
) -> tuple[Path, list[CryptoFinding], tuple[ParseDiagnostic, ...], list[_CopyResult]]:
    path, encoding, source_format, copybook_paths, config = args
    return _scan_file_with_cache(
        path, encoding, source_format, copybook_paths, config=config
    )


def scan_hlasm_file(
    path: Path,
    *,
    encoding: str = "utf-8",
    source_format: SourceFormat = SourceFormat.AUTO,
    copybook_paths: Sequence[Path] = (),
    config: PolicyConfig | None = None,
) -> list[CryptoFinding]:
    """Read and scan a single HLASM source file."""
    _, own_findings, _, copy_results = _scan_file_with_cache(
        path, encoding, source_format, tuple(copybook_paths), config=config
    )
    all_findings: list[CryptoFinding] = []
    for _, cb_findings, _ in copy_results:
        all_findings.extend(cb_findings)
    all_findings.extend(own_findings)
    return all_findings


def scan_paths(  # noqa: PLR0913
    targets: Sequence[Path],
    *,
    encoding: str = "utf-8",
    source_format: SourceFormat = SourceFormat.AUTO,
    copybook_paths: Sequence[Path] = (),
    extensions: AbstractSet[str] = HLASM_EXTENSIONS,
    include_extensionless: bool = False,
    jobs: int = 1,
    config: PolicyConfig | None = None,
) -> ScanReport:
    """Scan files/directories (optionally in parallel) and return a ScanReport."""
    if jobs < 1:
        msg = f"jobs must be >= 1, got {jobs}"
        raise ValueError(msg)

    files = list(
        iter_hlasm_files(
            targets,
            extensions=extensions,
            include_extensionless=include_extensionless,
        )
    )
    cp_tuple = tuple(copybook_paths)

    if jobs > 1 and len(files) > 1:
        tasks = [(path, encoding, source_format, cp_tuple, config) for path in files]
        with ProcessPoolExecutor(max_workers=min(jobs, len(tasks))) as pool:
            raw_results = list(pool.map(_scan_file_worker, tasks))
    else:
        copybook_cache: dict[Path, _CopybookCacheEntry] = {}
        raw_results = [
            _scan_file_with_cache(
                path,
                encoding,
                source_format,
                cp_tuple,
                copybook_cache=copybook_cache,
                config=config,
            )
            for path in files
        ]

    all_findings: list[CryptoFinding] = []
    all_diags: list[ParseDiagnostic] = []
    emitted_paths: set[Path] = set()

    for canonical_path, own_findings, own_diags, copy_results in raw_results:
        for cb_path, cb_findings, cb_diags in copy_results:
            if cb_path not in emitted_paths:
                emitted_paths.add(cb_path)
                all_findings.extend(cb_findings)
                all_diags.extend(cb_diags)
        if canonical_path not in emitted_paths:
            emitted_paths.add(canonical_path)
            all_findings.extend(own_findings)
            all_diags.extend(own_diags)

    unresolved = sum(1 for f in all_findings if f.unresolved)
    return ScanReport(
        findings=tuple(all_findings),
        files_scanned=len(files),
        parse_errors=len(all_diags),
        unresolved_count=unresolved,
        diagnostics=tuple(all_diags),
    )


def _is_likely_text_file(path: Path) -> bool:
    """Return False if a file appears binary (contains NUL bytes in prefix)."""
    try:
        with path.open("rb") as fh:
            sample = fh.read(_BINARY_SNIFF_BYTES)
    except OSError:
        return False
    return b"\x00" not in sample


def iter_hlasm_files(
    targets: Sequence[Path],
    *,
    extensions: AbstractSet[str] = HLASM_EXTENSIONS,
    include_extensionless: bool = False,
) -> Iterator[Path]:
    """Yield HLASM source files from file and directory targets.

    Raises FileNotFoundError if any target does not exist.
    """
    normalized_exts = frozenset(
        ext.lower() if ext.startswith(".") else f".{ext.lower()}" for ext in extensions
    )
    for target in targets:
        if not target.exists():
            msg = f"Target path does not exist: {target}"
            raise FileNotFoundError(msg)
        if target.is_dir():
            for root, dirnames, filenames in os.walk(target):
                dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
                root_path = Path(root)
                for filename in sorted(filenames):
                    if filename.startswith("."):
                        continue
                    file_path = root_path / filename
                    suffix = file_path.suffix.lower()
                    if suffix in normalized_exts or (
                        include_extensionless
                        and suffix == ""
                        and _is_likely_text_file(file_path)
                    ):
                        yield file_path
        elif target.is_file():
            yield target


__all__ = [
    "HLASM_EXTENSIONS",
    "ScanReport",
    "SourceFormat",
    "iter_hlasm_files",
    "scan_hlasm_file",
    "scan_hlasm_source",
    "scan_paths",
]
