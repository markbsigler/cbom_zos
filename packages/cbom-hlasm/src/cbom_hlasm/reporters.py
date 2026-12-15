"""SARIF 2.1.0, Markdown, merge, and diff wrappers with cbom-hlasm defaults."""

from collections.abc import Sequence

from cbom_core.models import ParseDiagnostic
from cbom_core.policy import PolicyAssessment
from cbom_core.reporters import (
    CBOMComponentChangeDict,
    CBOMDiffDict,
    SarifReportDict,
    diff_cyclonedx_cboms,
    merge_cyclonedx_cboms,
)
from cbom_core.reporters import (
    build_diff_markdown_report as _core_build_diff_markdown_report,
)
from cbom_core.reporters import (
    build_markdown_report as _core_build_markdown_report,
)
from cbom_core.reporters import (
    build_sarif_report as _core_build_sarif_report,
)


def build_sarif_report(
    assessments: Sequence[PolicyAssessment],
    *,
    tool_version: str = "0.1.0",
    include_low: bool = False,
    diagnostics: Sequence[ParseDiagnostic] = (),
) -> SarifReportDict:
    """Build a SARIF 2.1.0 report attributed to cbom-hlasm."""
    return _core_build_sarif_report(
        assessments,
        tool_name="cbom-hlasm",
        tool_version=tool_version,
        include_low=include_low,
        diagnostics=diagnostics,
    )


def build_markdown_report(
    assessments: Sequence[PolicyAssessment],
    *,
    app_name: str = "HLASM-Application",
    files_scanned: int = 0,
    parse_errors: int = 0,
    diagnostics: Sequence[ParseDiagnostic] = (),
) -> str:
    """Build a Markdown CBOM report with the HLASM heading."""
    return _core_build_markdown_report(
        assessments,
        app_name=app_name,
        files_scanned=files_scanned,
        parse_errors=parse_errors,
        diagnostics=diagnostics,
        title_prefix="HLASM",
    )


def build_diff_markdown_report(
    diff: CBOMDiffDict,
    *,
    baseline_label: str = "baseline",
    current_label: str = "current",
) -> str:
    """Build a Markdown CBOM diff summary with the HLASM heading."""
    return _core_build_diff_markdown_report(
        diff,
        baseline_label=baseline_label,
        current_label=current_label,
        title_prefix="HLASM",
    )


__all__ = [
    "CBOMComponentChangeDict",
    "CBOMDiffDict",
    "SarifReportDict",
    "build_diff_markdown_report",
    "build_markdown_report",
    "build_sarif_report",
    "diff_cyclonedx_cboms",
    "merge_cyclonedx_cboms",
]
