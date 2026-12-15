"""Offline CycloneDX 1.6 JSON Schema validation."""

import json
from collections.abc import Iterable, Mapping, Sequence
from functools import cache
from importlib.resources import files
from typing import Protocol


class _ValidationError(Protocol):
    @property
    def path(self) -> Sequence[str | int]: ...

    @property
    def message(self) -> str: ...


class _SchemaValidator(Protocol):
    def iter_errors(self, instance: object) -> Iterable[_ValidationError]: ...


@cache
def _load_validator() -> _SchemaValidator:
    try:
        from jsonschema import Draft7Validator, FormatChecker  # noqa: PLC0415
        from referencing import Registry, Resource  # noqa: PLC0415
        from referencing.jsonschema import DRAFT7  # noqa: PLC0415
    except ImportError as exc:
        msg = (
            "CycloneDX schema validation requires 'jsonschema'. "
            "Install with: pip install 'cbom-hlasm[validate]'"
        )
        raise ImportError(msg) from exc

    schema_dir = files("cbom_hlasm.schemas")
    bom_schema = json.loads(
        (schema_dir / "bom-1.6.schema.json").read_text(encoding="utf-8")
    )
    spdx_schema = json.loads(
        (schema_dir / "spdx.schema.json").read_text(encoding="utf-8")
    )
    jsf_schema = json.loads(
        (schema_dir / "jsf-0.82.schema.json").read_text(encoding="utf-8")
    )

    registry = Registry().with_resources(
        [
            ("spdx.schema.json", Resource.from_contents(spdx_schema, DRAFT7)),
            ("jsf-0.82.schema.json", Resource.from_contents(jsf_schema, DRAFT7)),
            (
                "http://cyclonedx.org/schema/spdx.schema.json",
                Resource.from_contents(spdx_schema, DRAFT7),
            ),
            (
                "http://cyclonedx.org/schema/jsf-0.82.schema.json",
                Resource.from_contents(jsf_schema, DRAFT7),
            ),
        ]
    )
    validator: _SchemaValidator = Draft7Validator(
        bom_schema,
        registry=registry,
        format_checker=FormatChecker(),
    )
    return validator


def validate_cyclonedx_cbom(cbom: Mapping[str, object]) -> list[str]:
    """Validate a CBOM dict against the bundled CycloneDX 1.6 schema.

    Returns a list of human-readable validation error strings (empty if valid).
    """
    validator = _load_validator()
    errors: list[str] = []
    for err in sorted(validator.iter_errors(cbom), key=lambda e: list(e.path)):
        path = ".".join(str(p) for p in err.path) or "<root>"
        errors.append(f"{path}: {err.message}")
    return errors


__all__ = ["validate_cyclonedx_cbom"]
