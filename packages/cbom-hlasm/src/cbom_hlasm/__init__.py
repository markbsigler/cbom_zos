"""ANTLR4-based HLASM CycloneDX 1.6 CBOM scanner."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("cbom-hlasm")
except PackageNotFoundError:
    __version__ = "0.0.0.dev0"

from .cbom_builder import build_cyclonedx_cbom
from .config import (
    CustomMacroRule,
    PolicyConfig,
    SuppressionRule,
    load_policy_config,
    loads_policy_config,
)
from .models import ParseDiagnostic
from .normalizer import SourceFormat
from .policy import (
    PolicyAssessment,
    PolicyRuleId,
    RiskLevel,
    evaluate_finding,
    evaluate_findings,
    exceeds_threshold,
)
from .reporters import (
    CBOMComponentChangeDict,
    CBOMDiffDict,
    build_diff_markdown_report,
    build_markdown_report,
    build_sarif_report,
    diff_cyclonedx_cboms,
    merge_cyclonedx_cboms,
)
from .scanner import (
    ScanReport,
    iter_hlasm_files,
    scan_hlasm_file,
    scan_hlasm_source,
    scan_paths,
)
from .validation import validate_cyclonedx_cbom

__all__ = [
    "CBOMComponentChangeDict",
    "CBOMDiffDict",
    "CustomMacroRule",
    "ParseDiagnostic",
    "PolicyAssessment",
    "PolicyConfig",
    "PolicyRuleId",
    "RiskLevel",
    "ScanReport",
    "SourceFormat",
    "SuppressionRule",
    "__version__",
    "build_cyclonedx_cbom",
    "build_diff_markdown_report",
    "build_markdown_report",
    "build_sarif_report",
    "diff_cyclonedx_cboms",
    "evaluate_finding",
    "evaluate_findings",
    "exceeds_threshold",
    "iter_hlasm_files",
    "load_policy_config",
    "loads_policy_config",
    "merge_cyclonedx_cboms",
    "scan_hlasm_file",
    "scan_hlasm_source",
    "scan_paths",
    "validate_cyclonedx_cbom",
]
