"""Pytest-friendly compliance assertion helpers for application test automation."""

from __future__ import annotations

from collections.abc import Sequence

from .cbom_builder import CycloneDXCBOMDict
from .config import PolicyConfig
from .policy import (
    RISK_RANK,
    PolicyAssessment,
    RiskLevel,
    find_expired_suppressions,
)
from .reporters import detect_cbom_regressions, diff_cyclonedx_cboms
from .validation import validate_cyclonedx_cbom


def assert_no_findings_at_or_above(
    assessments: Sequence[PolicyAssessment],
    threshold: RiskLevel = RiskLevel.CRITICAL,
) -> None:
    """Assert that no active (non-suppressed) finding meets or exceeds *threshold*."""
    min_rank = RISK_RANK[threshold]
    violations = [
        item
        for item in assessments
        if not item.suppressed and RISK_RANK[item.risk] >= min_rank
    ]
    if violations:
        summary = "\n".join(
            f"  - [{v.risk.value.upper()}] {v.rule_id.value} {v.finding.name} "
            f"({v.finding.file_path})"
            for v in violations
        )
        msg = (
            f"Found {len(violations)} active crypto finding(s) >= "
            f"{threshold.value}:\n{summary}"
        )
        raise AssertionError(msg)


def assert_no_expired_suppressions(config: PolicyConfig) -> None:
    """Assert that every policy suppression in *config* is still active."""
    expired = find_expired_suppressions(config)
    if expired:
        details = "\n".join(
            f"  - expired {s.expires}: {s.asset or s.file} ({s.reason})"
            for s in expired
        )
        msg = f"Found {len(expired)} expired CBOM suppression(s):\n{details}"
        raise AssertionError(msg)


def assert_no_cbom_regressions(
    baseline: CycloneDXCBOMDict,
    current: CycloneDXCBOMDict,
) -> None:
    """Assert that *current* introduces no risky cryptographic regressions."""
    diff = diff_cyclonedx_cboms(baseline, current)
    regressions = detect_cbom_regressions(diff)
    if regressions:
        details = "\n".join(f"  - {r}" for r in regressions)
        msg = f"Detected {len(regressions)} CBOM regression(s):\n{details}"
        raise AssertionError(msg)


def assert_cbom_schema_valid(cbom: CycloneDXCBOMDict) -> None:
    """Assert that *cbom* passes CycloneDX 1.6 JSON Schema validation."""
    errors = validate_cyclonedx_cbom(cbom)
    if errors:
        details = "\n".join(f"  - {err}" for err in errors)
        msg = f"CycloneDX 1.6 schema validation failed:\n{details}"
        raise AssertionError(msg)


__all__ = [
    "assert_cbom_schema_valid",
    "assert_no_cbom_regressions",
    "assert_no_expired_suppressions",
    "assert_no_findings_at_or_above",
]
