"""Re-export of offline CycloneDX 1.6 JSON Schema validation from cbom-core."""

from cbom_core.validation import _load_validator, validate_cyclonedx_cbom

__all__ = ["_load_validator", "validate_cyclonedx_cbom"]
