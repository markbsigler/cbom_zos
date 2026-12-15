"""Enterprise output reporters (SARIF 2.1.0, Markdown) and CycloneDX CBOM merging."""

import copy
import uuid
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Final, NotRequired, TypedDict, cast

from . import __version__
from .cbom_builder import (
    CryptoAssetComponentDict,
    CsectComponentDict,
    CycloneDXCBOMDict,
    OccurrenceDict,
    PropertyDict,
)
from .models import ParseDiagnostic
from .policy import PolicyAssessment, PolicyRuleId, RiskLevel

_SARIF_SCHEMA: Final = "https://json.schemastore.org/sarif-2.1.0.json"
_SARIF_RULE_META: Final[Mapping[PolicyRuleId, tuple[str, str, str]]] = {
    PolicyRuleId.WEAK_ALGORITHM: (
        "WeakOrDeprecatedAlgorithm",
        "Weak or deprecated cryptographic algorithm",
        "error",
    ),
    PolicyRuleId.INSECURE_MODE: (
        "InsecureCipherMode",
        "Insecure block cipher mode (ECB)",
        "error",
    ),
    PolicyRuleId.HARDCODED_MATERIAL: (
        "HardcodedCryptographicMaterial",
        "Hardcoded cryptographic key or IV in HLASM DC statement",
        "error",
    ),
    PolicyRuleId.DEPRECATED_PROTOCOL: (
        "DeprecatedTLSProtocol",
        "Deprecated SSL/TLS protocol version",
        "error",
    ),
    PolicyRuleId.QUANTUM_VULNERABLE: (
        "QuantumVulnerableAsymmetric",
        "Quantum-vulnerable asymmetric cryptography (Shor-susceptible)",
        "warning",
    ),
    PolicyRuleId.UNRESOLVED_SITE: (
        "UnresolvedCryptoCallSite",
        "Unresolved CPACF R0 function code or ICSF RULEARY",
        "warning",
    ),
    PolicyRuleId.APPROVED: (
        "CryptographicAssetInventory",
        "Informational cryptographic asset inventory entry",
        "note",
    ),
}


class SarifResultDict(TypedDict):
    ruleId: str
    level: str
    message: dict[str, str]
    locations: list[dict[str, object]]
    properties: dict[str, str]
    suppressions: NotRequired[list[dict[str, str]]]


class SarifRunDict(TypedDict):
    tool: dict[str, object]
    results: list[SarifResultDict]
    invocations: NotRequired[list[dict[str, object]]]


SarifReportDict = TypedDict(
    "SarifReportDict",
    {
        "$schema": str,
        "version": str,
        "runs": list[SarifRunDict],
    },
)


class CBOMComponentChangeDict(TypedDict):
    """Summary of attribute/occurrence drift for a single cryptographic asset."""

    name: str
    assetType: str
    changedFields: list[str]
    before: dict[str, object]
    after: dict[str, object]


class CBOMDiffDict(TypedDict):
    """Structured diff between baseline and current CycloneDX 1.6 CBOMs."""

    baselineComponents: int
    currentComponents: int
    added: list[CryptoAssetComponentDict]
    removed: list[CryptoAssetComponentDict]
    changed: list[CBOMComponentChangeDict]
    unchanged: int
    hasChanges: bool


def _risk_to_sarif_level(risk: RiskLevel) -> str:
    if risk is RiskLevel.CRITICAL:
        return "error"
    if risk in {RiskLevel.HIGH, RiskLevel.MEDIUM}:
        return "warning"
    return "note"


def build_sarif_report(
    assessments: Sequence[PolicyAssessment],
    *,
    include_low: bool = False,
    diagnostics: Sequence[ParseDiagnostic] = (),
) -> SarifReportDict:
    """Generate a SARIF 2.1.0 report compatible with GitHub Code Scanning."""
    rules: list[dict[str, object]] = [
        {
            "id": rule_id.value,
            "name": name,
            "shortDescription": {"text": desc},
            "defaultConfiguration": {"level": default_level},
        }
        for rule_id, (name, desc, default_level) in _SARIF_RULE_META.items()
    ]

    results: list[SarifResultDict] = []
    for item in assessments:
        if not include_low and item.risk is RiskLevel.LOW:
            continue
        finding = item.finding
        region: dict[str, int] = {}
        if finding.line_numbers:
            region["startLine"] = finding.line_numbers[0]
            if len(finding.line_numbers) > 1:
                region["endLine"] = finding.line_numbers[-1]

        physical: dict[str, object] = {
            "artifactLocation": {"uri": finding.file_path or "<memory>"}
        }
        if region:
            physical["region"] = region

        props = {
            "assetName": finding.name,
            "risk": item.risk.value,
            "quantumStatus": item.quantum_status,
            "csect": finding.csect or "",
        }
        if item.suppressed:
            props["suppressed"] = "true"
        result_entry: SarifResultDict = {
            "ruleId": item.rule_id.value,
            "level": _risk_to_sarif_level(item.risk),
            "message": {"text": f"{item.message} {item.recommendation}"},
            "locations": [{"physicalLocation": physical}],
            "properties": props,
        }
        if item.suppressed:
            result_entry["suppressions"] = [
                {
                    "kind": "external",
                    "justification": (
                        item.suppression_reason or "Suppressed by policy configuration"
                    ),
                }
            ]
        results.append(result_entry)

    run: SarifRunDict = {
        "tool": {
            "driver": {
                "name": "cbom-hlasm",
                "version": __version__,
                "informationUri": "https://github.com/CycloneDX/specification",
                "rules": rules,
            }
        },
        "results": results,
    }
    if diagnostics:
        run["invocations"] = [
            {
                "executionSuccessful": True,
                "toolExecutionNotifications": [
                    {
                        "level": "warning",
                        "message": {"text": diag.message},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": diag.file_path},
                                    "region": {
                                        "startLine": diag.line,
                                        "startColumn": diag.column + 1,
                                    },
                                }
                            }
                        ],
                    }
                    for diag in diagnostics
                ],
            }
        ]

    return {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [run],
    }


def build_markdown_report(
    assessments: Sequence[PolicyAssessment],
    *,
    app_name: str = "zOS-HLASM-Application",
    files_scanned: int = 0,
    parse_errors: int = 0,
    diagnostics: Sequence[ParseDiagnostic] = (),
) -> str:
    """Render an executive Markdown CBOM & PQC readiness report."""
    counts = dict.fromkeys(RiskLevel, 0)
    q_counts = {
        "quantum-safe": 0,
        "quantum-vulnerable": 0,
        "broken": 0,
        "review-required": 0,
    }
    suppressed_count = 0
    for item in assessments:
        if item.suppressed:
            suppressed_count += 1
            continue
        counts[item.risk] += 1
        q_counts[item.quantum_status] = q_counts.get(item.quantum_status, 0) + 1

    lines = [
        f"# HLASM Cryptographic Bill of Materials — {app_name}",
        "",
        "## Executive Summary",
        "",
        "| Metric | Count |",
        "| --- | ---: |",
        f"| Files scanned | {files_scanned} |",
        f"| Total findings | {len(assessments)} |",
        f"| Critical (weak/broken/hardcoded) | {counts[RiskLevel.CRITICAL]} |",
        f"| High (quantum-vulnerable asymmetric) | {counts[RiskLevel.HIGH]} |",
        f"| Medium (unresolved / review required) | {counts[RiskLevel.MEDIUM]} |",
        f"| Low (baseline compliant) | {counts[RiskLevel.LOW]} |",
        f"| Suppressed (policy) | {suppressed_count} |",
        f"| Quantum-safe findings | {q_counts['quantum-safe']} |",
        f"| Parse diagnostics | {parse_errors} |",
        "",
        "## Cryptographic Inventory",
        "",
        "| Risk | Quantum Status | Asset | CSECT | Location | Rule |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for item in assessments:
        f = item.finding
        line_str = f":{f.line_numbers[0]}" if f.line_numbers else ""
        loc = f"`{f.file_path}{line_str}`"
        csect = f.csect or "-"
        risk_cell = (
            f"{item.risk.value.upper()} (suppressed)"
            if item.suppressed
            else item.risk.value.upper()
        )
        lines.append(
            f"| {risk_cell} | {item.quantum_status} | "
            f"{f.name} | {csect} | {loc} | {item.rule_id.value} |"
        )
    if diagnostics:
        lines.extend(
            [
                "",
                "## Parse Diagnostics",
                "",
                "| File | Line | Column | Message |",
                "| --- | ---: | ---: | --- |",
            ]
        )
        for diag in diagnostics:
            lines.append(
                f"| `{diag.file_path}` | {diag.line} | {diag.column} | {diag.message} |"
            )
    lines.append("")
    return "\n".join(lines)


def _component_merge_key(comp: Mapping[str, object]) -> tuple[object, ...]:
    cp = cast("Mapping[str, object]", comp.get("cryptoProperties", {}))
    algo = cast("Mapping[str, object]", cp.get("algorithmProperties", {}))
    mat = cast("Mapping[str, object]", cp.get("relatedCryptoMaterialProperties", {}))
    proto = cast("Mapping[str, object]", cp.get("protocolProperties", {}))
    return (
        comp.get("type"),
        comp.get("name"),
        cp.get("assetType"),
        cp.get("oid"),
        algo.get("primitive"),
        algo.get("parameterSetIdentifier"),
        algo.get("mode"),
        algo.get("curve"),
        mat.get("type"),
        mat.get("size"),
        proto.get("version"),
    )


def _merge_occurrences(
    target: CryptoAssetComponentDict, incoming: CryptoAssetComponentDict
) -> None:
    in_occ = incoming.get("evidence", {}).get("occurrences", [])
    if not in_occ:
        return
    existing_ev = target.setdefault("evidence", {"occurrences": []})
    existing_occ: list[OccurrenceDict] = existing_ev.setdefault("occurrences", [])
    seen_occ = {
        (
            o.get("location"),
            o.get("line"),
            o.get("symbol"),
            o.get("additionalContext"),
        )
        for o in existing_occ
    }
    for occ in in_occ:
        sig = (
            occ.get("location"),
            occ.get("line"),
            occ.get("symbol"),
            occ.get("additionalContext"),
        )
        if sig not in seen_occ:
            seen_occ.add(sig)
            existing_occ.append(copy.deepcopy(occ))


def _merge_component_into(
    target: CryptoAssetComponentDict, incoming: CryptoAssetComponentDict
) -> None:
    _merge_occurrences(target, incoming)

    in_algo = incoming.get("cryptoProperties", {}).get("algorithmProperties")
    tgt_algo = target.get("cryptoProperties", {}).get("algorithmProperties")
    if in_algo and tgt_algo:
        tgt_funcs = tgt_algo.setdefault("cryptoFunctions", [])
        for fn in in_algo.get("cryptoFunctions", []):
            if fn not in tgt_funcs:
                tgt_funcs.append(fn)

    in_props = incoming.get("properties", [])
    if in_props:
        tgt_props: list[PropertyDict] = target.setdefault("properties", [])
        seen_props = {(p["name"], p["value"]) for p in tgt_props}
        for prop in in_props:
            pair = (prop["name"], prop["value"])
            if pair not in seen_props:
                seen_props.add(pair)
                tgt_props.append({"name": prop["name"], "value": prop["value"]})


def _clone_component(
    comp: CryptoAssetComponentDict, new_ref: str
) -> CryptoAssetComponentDict:
    cloned = copy.deepcopy(comp)
    cloned["bom-ref"] = new_ref
    return cloned


def merge_cyclonedx_cboms(
    cboms: Iterable[CycloneDXCBOMDict],
    *,
    app_name: str = "zOS-HLASM-Enterprise-Portfolio",
    app_version: str = "1.0.0",
    timestamp: datetime | None = None,
    id_factory: Callable[[], str] = lambda: str(uuid.uuid4()),
) -> CycloneDXCBOMDict:
    """Merge multiple CycloneDX 1.6 CBOM documents into a deduplicated CBOM."""
    merged: dict[tuple[object, ...], CryptoAssetComponentDict] = {}
    source_count = 0

    for cbom in cboms:
        source_count += 1
        for comp in cbom.get("components", []):
            if comp["type"] != "cryptographic-asset":
                continue
            key = _component_merge_key(comp)
            if key not in merged:
                merged[key] = _clone_component(comp, f"crypto-{id_factory()}")
            else:
                _merge_component_into(merged[key], comp)

    components: list[CryptoAssetComponentDict | CsectComponentDict] = list(
        merged.values()
    )
    app_ref = f"app-{id_factory()}"
    ts = (timestamp or datetime.now(UTC)).isoformat()

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{id_factory()}",
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "cbom-hlasm",
                        "version": __version__,
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": app_ref,
                "name": app_name,
                "version": app_version,
            },
            "properties": [
                {"name": "cbom:hlasm:merged-boms", "value": str(source_count)},
                {"name": "cbom:hlasm:merged-components", "value": str(len(components))},
            ],
        },
        "components": components,
        "dependencies": [
            {
                "ref": app_ref,
                "dependsOn": [c["bom-ref"] for c in components],
            }
        ],
    }


def _component_diff_snapshot(comp: CryptoAssetComponentDict) -> dict[str, object]:
    cp = comp.get("cryptoProperties", {})
    algo = cp.get("algorithmProperties", {})
    proto = cp.get("protocolProperties", {})
    occ_list = comp.get("evidence", {}).get("occurrences", [])
    locations = sorted(
        f"{o.get('location', '')}:{o.get('line', '')}:{o.get('symbol', '')}"
        for o in occ_list
    )
    props = sorted(f"{p['name']}={p['value']}" for p in comp.get("properties", []))
    suites = sorted(str(s.get("name", "")) for s in proto.get("cipherSuites", []))
    return {
        "cryptoFunctions": sorted(algo.get("cryptoFunctions", [])),
        "padding": algo.get("padding"),
        "classicalSecurityLevel": algo.get("classicalSecurityLevel"),
        "nistQuantumSecurityLevel": algo.get("nistQuantumSecurityLevel"),
        "cipherSuites": suites,
        "locations": locations,
        "properties": props,
    }


def diff_cyclonedx_cboms(
    baseline: CycloneDXCBOMDict,
    current: CycloneDXCBOMDict,
) -> CBOMDiffDict:
    """Compare a baseline and current CycloneDX 1.6 CBOM for cryptographic drift."""
    base_map: dict[tuple[object, ...], CryptoAssetComponentDict] = {}
    for comp in baseline.get("components", []):
        if comp["type"] == "cryptographic-asset":
            base_map[_component_merge_key(comp)] = comp

    curr_map: dict[tuple[object, ...], CryptoAssetComponentDict] = {}
    for comp in current.get("components", []):
        if comp["type"] == "cryptographic-asset":
            curr_map[_component_merge_key(comp)] = comp

    added = [
        copy.deepcopy(comp) for key, comp in curr_map.items() if key not in base_map
    ]
    removed = [
        copy.deepcopy(comp) for key, comp in base_map.items() if key not in curr_map
    ]

    changed: list[CBOMComponentChangeDict] = []
    unchanged = 0
    for key, base_comp in base_map.items():
        curr_comp = curr_map.get(key)
        if curr_comp is None:
            continue
        before_snap = _component_diff_snapshot(base_comp)
        after_snap = _component_diff_snapshot(curr_comp)
        diff_fields = [k for k in before_snap if before_snap[k] != after_snap[k]]
        if diff_fields:
            changed.append(
                {
                    "name": curr_comp["name"],
                    "assetType": str(curr_comp["cryptoProperties"]["assetType"]),
                    "changedFields": diff_fields,
                    "before": {k: before_snap[k] for k in diff_fields},
                    "after": {k: after_snap[k] for k in diff_fields},
                }
            )
        else:
            unchanged += 1

    return {
        "baselineComponents": len(base_map),
        "currentComponents": len(curr_map),
        "added": added,
        "removed": removed,
        "changed": changed,
        "unchanged": unchanged,
        "hasChanges": bool(added or removed or changed),
    }


def build_diff_markdown_report(
    diff: CBOMDiffDict,
    *,
    baseline_label: str = "baseline",
    current_label: str = "current",
) -> str:
    """Render a human-readable Markdown drift report from a CBOMDiffDict."""
    lines = [
        f"# HLASM CBOM Diff — `{baseline_label}` -> `{current_label}`",
        "",
        "| Metric | Count |",
        "| --- | ---: |",
        f"| Baseline assets | {diff['baselineComponents']} |",
        f"| Current assets | {diff['currentComponents']} |",
        f"| Added | {len(diff['added'])} |",
        f"| Removed | {len(diff['removed'])} |",
        f"| Changed | {len(diff['changed'])} |",
        f"| Unchanged | {diff['unchanged']} |",
    ]
    if diff["added"]:
        lines.extend(["", "## Added Assets", ""])
        for comp in diff["added"]:
            asset_type = comp["cryptoProperties"]["assetType"]
            lines.append(f"- **{comp['name']}** (`{asset_type}`)")
    if diff["removed"]:
        lines.extend(["", "## Removed Assets", ""])
        for comp in diff["removed"]:
            asset_type = comp["cryptoProperties"]["assetType"]
            lines.append(f"- **{comp['name']}** (`{asset_type}`)")
    if diff["changed"]:
        lines.extend(["", "## Changed Assets", ""])
        for change in diff["changed"]:
            fields_str = ", ".join(change["changedFields"])
            lines.append(
                f"- **{change['name']}** (`{change['assetType']}`): "
                f"changed {fields_str}"
            )
    lines.append("")
    return "\n".join(lines)


__all__ = [
    "CBOMComponentChangeDict",
    "CBOMDiffDict",
    "build_diff_markdown_report",
    "build_markdown_report",
    "build_sarif_report",
    "diff_cyclonedx_cboms",
    "merge_cyclonedx_cboms",
]
