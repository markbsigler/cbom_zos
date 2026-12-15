"""CycloneDX 1.6 CBOM builder wrapper preserving cbom-hlasm tool defaults."""

from collections.abc import Callable, Iterable
from datetime import datetime

from cbom_core.cbom_builder import (
    CryptoAssetComponentDict,
    CycloneDXCBOMDict,
    DependencyDict,
    PropertyDict,
    UnitComponentDict,
)
from cbom_core.cbom_builder import (
    build_cyclonedx_cbom as _core_build_cyclonedx_cbom,
)
from cbom_core.models import CryptoFinding

CsectComponentDict = UnitComponentDict


def build_cyclonedx_cbom(  # noqa: PLR0913
    findings: Iterable[CryptoFinding],
    app_name: str = "HLASM-Application",
    app_version: str = "1.0.0",
    *,
    timestamp: datetime | None = None,
    id_factory: Callable[[], str] | None = None,
    metadata_properties: Iterable[tuple[str, str]] = (),
    include_csect_hierarchy: bool = False,
    deterministic: bool = False,
) -> CycloneDXCBOMDict:
    """Build a CycloneDX 1.6 CBOM document with cbom-hlasm tool metadata."""
    return _core_build_cyclonedx_cbom(
        findings,
        app_name=app_name,
        app_version=app_version,
        timestamp=timestamp,
        id_factory=id_factory,
        metadata_properties=metadata_properties,
        include_csect_hierarchy=include_csect_hierarchy,
        deterministic=deterministic,
        tool_name="cbom-hlasm",
        tool_version="0.1.0",
    )


__all__ = [
    "CryptoAssetComponentDict",
    "CsectComponentDict",
    "CycloneDXCBOMDict",
    "DependencyDict",
    "PropertyDict",
    "build_cyclonedx_cbom",
]
