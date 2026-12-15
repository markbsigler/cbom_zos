"""Baseline CBOM loading and overwrite protection shared by the CLIs."""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import cast

from .cbom_builder import CycloneDXCBOMDict


def load_cbom_json(target: Path, *, baseline: bool = False) -> CycloneDXCBOMDict:
    parsed = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(parsed, dict):
        msg = f"Expected JSON object in {target}"
        raise TypeError(msg)
    if baseline:
        _check_baseline(parsed, target)
    return cast("CycloneDXCBOMDict", parsed)


def protect_baseline(path: Path, outputs: Iterable[Path | None]) -> None:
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


__all__ = ["load_cbom_json", "protect_baseline"]
