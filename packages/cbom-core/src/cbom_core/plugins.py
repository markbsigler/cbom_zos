"""Plugin SDK and entry-point discovery for cbom-zos language/subsystem scanners."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from importlib.metadata import entry_points
from pathlib import Path
from typing import Final, Protocol, runtime_checkable

from .config import PolicyConfig
from .models import CryptoFinding, EmbeddedBlock, ParseDiagnostic

PLUGIN_API_VERSION: Final = 1
"""Plugin contract version. Plugins may declare ``plugin_api_version`` to opt in."""

SCANNER_ENTRY_POINT_GROUP: Final = "cbom_zos.scanners"
EMBEDDED_ENTRY_POINT_GROUP: Final = "cbom_zos.embedded_scanners"


class PluginAPIError(RuntimeError):
    """Raised when an installed plugin targets an incompatible plugin API version."""


@dataclass(frozen=True, slots=True)
class PluginScanResult:
    """Findings and diagnostics emitted by a scanner plugin for one file or block."""

    findings: tuple[CryptoFinding, ...] = ()
    diagnostics: tuple[ParseDiagnostic, ...] = ()
    extra_files_scanned: int = 0


@dataclass(frozen=True, slots=True)
class ScanContext:
    """Contextual inputs provided to a scanner plugin."""

    file_path: Path
    text: str
    encoding: str = "utf-8"
    source_format: str = "auto"
    include_paths: tuple[Path, ...] = ()
    config: PolicyConfig | None = None
    registry: PluginRegistry | None = None


@runtime_checkable
class ScannerPlugin(Protocol):
    """Protocol implemented by file-level mainframe language/subsystem scanners."""

    @property
    def name(self) -> str: ...

    @property
    def language(self) -> str: ...

    @property
    def supported_extensions(self) -> frozenset[str]: ...

    def sniff_confidence(self, path: Path, head_text: str) -> float:
        """Return confidence in [0.0, 1.0] that *path* belongs to this scanner."""
        ...

    def scan_file(self, ctx: ScanContext) -> PluginScanResult:
        """Analyze *ctx.text* and return cryptographic findings and diagnostics."""
        ...


@runtime_checkable
class EmbeddedBlockScanner(Protocol):
    """Protocol for embedded subsystem scanners (EXEC SQL/CICS/DLI, SYSIN)."""

    @property
    def name(self) -> str: ...

    @property
    def block_kinds(self) -> frozenset[str]: ...

    def scan_block(self, block: EmbeddedBlock, ctx: ScanContext) -> PluginScanResult:
        """Analyze an embedded *block* extracted by a host language scanner."""
        ...


class PluginRegistry:
    """Registry for file-level and embedded-block z/OS CBOM scanner plugins."""

    def __init__(self) -> None:
        self._scanners: dict[str, ScannerPlugin] = {}
        self._embedded: dict[str, list[EmbeddedBlockScanner]] = {}

    def register(self, plugin: ScannerPlugin) -> None:
        """Register a file-level scanner plugin (and embedded capability if present)."""
        self._scanners[plugin.name] = plugin
        if isinstance(plugin, EmbeddedBlockScanner):
            self.register_embedded(plugin)

    def register_embedded(self, plugin: EmbeddedBlockScanner) -> None:
        """Register an embedded-block scanner plugin for its declared block kinds."""
        for kind in plugin.block_kinds:
            bucket = self._embedded.setdefault(kind, [])
            if all(existing.name != plugin.name for existing in bucket):
                bucket.append(plugin)

    @property
    def scanner_names(self) -> tuple[str, ...]:
        """Return registered file-level scanner names in sorted order."""
        return tuple(sorted(self._scanners))

    def get_scanner(self, name: str) -> ScannerPlugin | None:
        """Look up a registered file-level scanner by name."""
        return self._scanners.get(name)

    def all_extensions(
        self, allowed_scanners: Sequence[str] | None = None
    ) -> frozenset[str]:
        """Return union of supported file extensions across active scanners."""
        allowed = set(allowed_scanners) if allowed_scanners else None
        exts: set[str] = set()
        for name, plugin in self._scanners.items():
            if allowed is not None and name not in allowed:
                continue
            exts.update(ext.lower() for ext in plugin.supported_extensions)
        return frozenset(exts)

    def resolve_scanner(
        self,
        path: Path,
        head_text: str,
        *,
        allowed_scanners: Sequence[str] | None = None,
        forced_scanner: str | None = None,
    ) -> ScannerPlugin | None:
        """Choose the highest-confidence scanner plugin for *path* and *head_text*."""
        if forced_scanner is not None:
            return self._scanners.get(forced_scanner)

        allowed = set(allowed_scanners) if allowed_scanners else None
        best_plugin: ScannerPlugin | None = None
        best_score = 0.0
        for name in sorted(self._scanners):
            if allowed is not None and name not in allowed:
                continue
            plugin = self._scanners[name]
            score = plugin.sniff_confidence(path, head_text)
            if score > best_score:
                best_score = score
                best_plugin = plugin
        return best_plugin

    def scan_embedded(self, block: EmbeddedBlock, ctx: ScanContext) -> PluginScanResult:
        """Delegate an embedded block to all matching embedded-block scanners."""
        scanners = self._embedded.get(block.block_kind, [])
        if not scanners:
            return PluginScanResult()
        findings: list[CryptoFinding] = []
        diagnostics: list[ParseDiagnostic] = []
        for scanner in scanners:
            res = scanner.scan_block(block, ctx)
            findings.extend(res.findings)
            diagnostics.extend(res.diagnostics)
        return PluginScanResult(
            findings=tuple(findings),
            diagnostics=tuple(diagnostics),
        )

    @staticmethod
    def _check_api_version(plugin: object, entry_point_name: str) -> None:
        declared = getattr(plugin, "plugin_api_version", PLUGIN_API_VERSION)
        if declared != PLUGIN_API_VERSION:
            msg = (
                f"Plugin {entry_point_name!r} targets plugin API {declared!r}, "
                f"but cbom-core provides API {PLUGIN_API_VERSION}. "
                "Upgrade or remove the plugin."
            )
            raise PluginAPIError(msg)

    @classmethod
    def discover(cls) -> PluginRegistry:
        """Discover all installed cbom-zos plugins via Python entry points."""
        registry = cls()
        for ep in entry_points(group=SCANNER_ENTRY_POINT_GROUP):
            loaded = ep.load()
            plugin = loaded() if callable(loaded) else loaded
            cls._check_api_version(plugin, ep.name)
            registry.register(plugin)
        for ep in entry_points(group=EMBEDDED_ENTRY_POINT_GROUP):
            loaded = ep.load()
            plugin = loaded() if callable(loaded) else loaded
            cls._check_api_version(plugin, ep.name)
            registry.register_embedded(plugin)
        return registry


__all__ = [
    "EMBEDDED_ENTRY_POINT_GROUP",
    "PLUGIN_API_VERSION",
    "SCANNER_ENTRY_POINT_GROUP",
    "EmbeddedBlockScanner",
    "PluginAPIError",
    "PluginRegistry",
    "PluginScanResult",
    "ScanContext",
    "ScannerPlugin",
]
