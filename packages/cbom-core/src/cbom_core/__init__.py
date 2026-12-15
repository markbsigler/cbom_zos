"""Core CycloneDX 1.6 CBOM engine, z/OS crypto catalog, policy, and plugin SDK."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("cbom-core")
except PackageNotFoundError:
    __version__ = "0.0.0.dev0"

from .cbom_builder import (
    CryptoAssetComponentDict,
    CsectComponentDict,
    CycloneDXCBOMDict,
    UnitComponentDict,
    build_cyclonedx_cbom,
    make_deterministic_id_factory,
)
from .config import (
    AppSettings,
    CustomMacroRule,
    PolicyConfig,
    ScanOverrideRule,
    ScanSettings,
    SuppressionRule,
    load_policy_config,
    loads_policy_config,
)
from .models import (
    AssetType,
    CipherMode,
    CipherSuiteSpec,
    CryptoFinding,
    CryptoPrimitive,
    EmbeddedBlock,
    ExecutionEnvironment,
    LogicalLine,
    MaterialType,
    ParseDiagnostic,
)
from .orchestrator import ScanReport, iter_candidate_files, scan_paths
from .plugins import (
    EMBEDDED_ENTRY_POINT_GROUP,
    PLUGIN_API_VERSION,
    SCANNER_ENTRY_POINT_GROUP,
    EmbeddedBlockScanner,
    PluginAPIError,
    PluginRegistry,
    PluginScanResult,
    ScanContext,
    ScannerPlugin,
)
from .policy import (
    PolicyAssessment,
    PolicyRuleId,
    RiskLevel,
    evaluate_finding,
    evaluate_findings,
    exceeds_threshold,
    find_expired_suppressions,
)
from .reporters import (
    CBOMComponentChangeDict,
    CBOMDiffDict,
    build_diff_markdown_report,
    build_junit_xml_report,
    build_markdown_report,
    build_sarif_report,
    detect_cbom_regressions,
    diff_cyclonedx_cboms,
    merge_cyclonedx_cboms,
)
from .validation import validate_cyclonedx_cbom

__all__ = [
    "EMBEDDED_ENTRY_POINT_GROUP",
    "PLUGIN_API_VERSION",
    "SCANNER_ENTRY_POINT_GROUP",
    "AppSettings",
    "AssetType",
    "CBOMComponentChangeDict",
    "CBOMDiffDict",
    "CipherMode",
    "CipherSuiteSpec",
    "CryptoAssetComponentDict",
    "CryptoFinding",
    "CryptoPrimitive",
    "CsectComponentDict",
    "CustomMacroRule",
    "CycloneDXCBOMDict",
    "EmbeddedBlock",
    "EmbeddedBlockScanner",
    "ExecutionEnvironment",
    "LogicalLine",
    "MaterialType",
    "ParseDiagnostic",
    "PluginAPIError",
    "PluginRegistry",
    "PluginScanResult",
    "PolicyAssessment",
    "PolicyConfig",
    "PolicyRuleId",
    "RiskLevel",
    "ScanContext",
    "ScanOverrideRule",
    "ScanReport",
    "ScanSettings",
    "ScannerPlugin",
    "SuppressionRule",
    "UnitComponentDict",
    "__version__",
    "build_cyclonedx_cbom",
    "build_diff_markdown_report",
    "build_junit_xml_report",
    "build_markdown_report",
    "build_sarif_report",
    "detect_cbom_regressions",
    "diff_cyclonedx_cboms",
    "evaluate_finding",
    "evaluate_findings",
    "exceeds_threshold",
    "find_expired_suppressions",
    "iter_candidate_files",
    "load_policy_config",
    "loads_policy_config",
    "make_deterministic_id_factory",
    "merge_cyclonedx_cboms",
    "scan_paths",
    "validate_cyclonedx_cbom",
]
