"""Output reporters (SARIF 2.1.0, Markdown, JUnit XML) and CBOM diff/merge."""

import copy
import hashlib
import uuid
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Final, NotRequired, TypedDict, cast

from .cbom_builder import (
    CryptoAssetComponentDict,
    CycloneDXCBOMDict,
    OccurrenceDict,
    PropertyDict,
    UnitComponentDict,
    make_deterministic_id_factory,
)
from .config import SuppressionRule
from .models import ParseDiagnostic
from .policy import GateResult, PolicyAssessment, PolicyRuleId, RiskLevel

_SARIF_SCHEMA: Final = "https://json.schemastore.org/sarif-2.1.0.json"
_DETERMINISTIC_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)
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
        "Hardcoded cryptographic key, IV, or password in source",
        "error",
    ),
    PolicyRuleId.DEPRECATED_PROTOCOL: (
        "DeprecatedTLSProtocol",
        "Deprecated SSL/TLS protocol version or plaintext transport",
        "error",
    ),
    PolicyRuleId.QUANTUM_VULNERABLE: (
        "QuantumVulnerableAsymmetric",
        "Quantum-vulnerable asymmetric cryptography (Shor-susceptible)",
        "warning",
    ),
    PolicyRuleId.UNRESOLVED_SITE: (
        "UnresolvedCryptoCallSite",
        "Unresolved cryptographic function code or rule array",
        "warning",
    ),
    PolicyRuleId.APPROVED: (
        "CryptographicAssetInventory",
        "Informational cryptographic asset inventory entry",
        "note",
    ),
}
_SARIF_HELP_URI: Final = "https://github.com/markbsigler/cbom_zos#sarif-rule-reference"
_SARIF_SECURITY_SEVERITY: Final = {"error": "9.0", "warning": "6.0", "note": "3.0"}
_REGRESSION_BROKEN_TOKENS: Final = (
    "DEA",
    "TDEA",
    "DES",
    "3DES",
    "RC2",
    "RC4",
    "SHA-1",
    "SHA1",
    "MD5",
)
_DEPRECATED_VERSIONS: Final = frozenset(
    {"SSLv2", "SSLv3", "1.0", "1.1", "TLS10", "TLS11", "TLSv1.0", "TLSv1.1"}
)


class SarifResultDict(TypedDict):
    ruleId: str
    level: str
    message: dict[str, str]
    locations: list[dict[str, object]]
    properties: dict[str, str]
    partialFingerprints: dict[str, str]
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
    riskyAfter: NotRequired[bool]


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


def _fingerprint(item: PolicyAssessment) -> str:
    """Line-independent identity so code-scanning alerts survive code motion."""
    finding = item.finding
    parts = (
        item.rule_id.value,
        finding.file_path,
        finding.name,
        finding.effective_unit_name or "",
        ",".join(finding.symbols),
    )
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:32]


def build_sarif_report(  # noqa: PLR0913
    assessments: Sequence[PolicyAssessment],
    *,
    include_low: bool = False,
    diagnostics: Sequence[ParseDiagnostic] = (),
    scan_errors: Sequence[str] = (),
    tool_name: str = "cbom-zos",
    tool_version: str = "0.1.0",
) -> SarifReportDict:
    """Generate a SARIF 2.1.0 report compatible with GitHub Code Scanning."""
    rules: list[dict[str, object]] = [
        {
            "id": rule_id.value,
            "name": name,
            "shortDescription": {"text": desc},
            "help": {"text": f"{desc}. See {_SARIF_HELP_URI}."},
            "helpUri": _SARIF_HELP_URI,
            "defaultConfiguration": {"level": default_level},
            "properties": {
                "tags": ["security", "cryptography", "cbom"],
                "security-severity": _SARIF_SECURITY_SEVERITY[default_level],
            },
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

        unit = finding.effective_unit_name or ""
        props = {
            "assetName": finding.name,
            "risk": item.risk.value,
            "quantumStatus": item.quantum_status,
            "csect": unit,
            "unit": unit,
            "language": finding.language,
        }
        if item.suppressed:
            props["suppressed"] = "true"
        result_entry: SarifResultDict = {
            "ruleId": item.rule_id.value,
            "level": _risk_to_sarif_level(item.risk),
            "message": {"text": f"{item.message} {item.recommendation}"},
            "locations": [{"physicalLocation": physical}],
            "properties": props,
            "partialFingerprints": {"cbomAsset/v1": _fingerprint(item)},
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
                "name": tool_name,
                "version": tool_version,
                "informationUri": "https://github.com/markbsigler/cbom_zos",
                "rules": rules,
            }
        },
        "results": results,
    }
    notifications: list[dict[str, object]] = [
        {"level": "error", "message": {"text": error}} for error in scan_errors
    ]
    notifications.extend(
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
    )
    if notifications:
        run["invocations"] = [
            {
                "executionSuccessful": not scan_errors,
                "toolExecutionNotifications": notifications,
            }
        ]

    return {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [run],
    }


def build_markdown_report(  # noqa: PLR0913
    assessments: Sequence[PolicyAssessment],
    *,
    app_name: str = "zOS-Application",
    files_scanned: int = 0,
    parse_errors: int = 0,
    diagnostics: Sequence[ParseDiagnostic] = (),
    title_prefix: str = "z/OS",
) -> str:
    """Render an executive Markdown CBOM & PQC readiness report."""
    counts = dict.fromkeys(RiskLevel, 0)
    q_counts = {
        "quantum-safe": 0,
        "quantum-vulnerable": 0,
        "broken": 0,
        "review-required": 0,
    }
    lang_counts: dict[str, int] = {}
    suppressed_count = 0
    for item in assessments:
        lang = item.finding.language
        lang_counts[lang] = lang_counts.get(lang, 0) + 1
        if item.suppressed:
            suppressed_count += 1
            continue
        counts[item.risk] += 1
        q_counts[item.quantum_status] = q_counts.get(item.quantum_status, 0) + 1

    lines = [
        f"# {title_prefix} Cryptographic Bill of Materials — {app_name}",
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
    ]
    if len(lang_counts) > 1:
        lines.extend(
            [
                "",
                "## Findings by Language / Subsystem",
                "",
                "| Language / Subsystem | Findings |",
                "| --- | ---: |",
            ]
        )
        for lang_name, cnt in sorted(lang_counts.items()):
            lines.append(f"| `{lang_name}` | {cnt} |")

    lines.extend(
        [
            "",
            "## Cryptographic Inventory",
            "",
            "| Risk | Quantum Status | Language | Asset | Unit | Location | Rule |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for item in assessments:
        f = item.finding
        line_str = f":{f.line_numbers[0]}" if f.line_numbers else ""
        loc = f"`{f.file_path}{line_str}`"
        unit = f.effective_unit_name or "-"
        risk_cell = (
            f"{item.risk.value.upper()} (suppressed)"
            if item.suppressed
            else item.risk.value.upper()
        )
        lines.append(
            f"| {risk_cell} | {item.quantum_status} | {f.language} | "
            f"{f.name} | {unit} | {loc} | {item.rule_id.value} |"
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


def build_junit_xml_report(
    assessments: Sequence[PolicyAssessment],
    *,
    app_name: str = "zOS-Application",
    fail_on: RiskLevel | None = RiskLevel.CRITICAL,
    expired_suppressions: Sequence[SuppressionRule] = (),
    schema_errors: Sequence[str] = (),
) -> str:
    """Render a JUnit XML compliance test report for CI/CD test dashboards."""
    gate = GateResult(
        violations=frozenset(item for item in assessments if item.violates(fail_on)),
        expired_suppressions=expired_suppressions,
        schema_errors=schema_errors,
    )
    return render_junit_xml(assessments, gate, app_name=app_name)


def render_junit_xml(
    assessments: Sequence[PolicyAssessment], gate: GateResult, *, app_name: str
) -> str:
    """Render the same enabled failures used for the process exit code."""
    suite = ET.Element("testsuite", name=f"cbom-zos:{app_name}")

    total = 0
    failures = 0
    skipped = 0

    for item in assessments:
        total += 1
        f = item.finding
        line_str = f":{f.line_numbers[0]}" if f.line_numbers else ""
        tc = ET.SubElement(
            suite,
            "testcase",
            classname=f"cbom.{f.language}.{item.rule_id.value}",
            name=f"{f.name} ({f.file_path}{line_str})",
        )
        if item.suppressed:
            skipped += 1
            ET.SubElement(
                tc,
                "skipped",
                message=item.suppression_reason or "Suppressed by policy",
            )
        elif item in gate.violations:
            failures += 1
            fail_el = ET.SubElement(
                tc,
                "failure",
                type=item.rule_id.value,
                message=f"[{item.risk.value.upper()}] {item.message}",
            )
            fail_el.text = f"{item.message}\nRecommendation: {item.recommendation}"

    for regression in gate.regressions:
        total += 1
        failures += 1
        tc = ET.SubElement(
            suite,
            "testcase",
            classname="cbom.governance.regression",
            name=regression,
        )
        ET.SubElement(tc, "failure", type="Regression", message=regression)

    for supp in gate.expired_suppressions:
        total += 1
        failures += 1
        tc = ET.SubElement(
            suite,
            "testcase",
            classname="cbom.governance.expired-suppression",
            name=f"Suppression expired ({supp.expires}): {supp.asset or supp.file}",
        )
        ET.SubElement(
            tc,
            "failure",
            type="ExpiredSuppression",
            message=f"Suppression expired on {supp.expires}: {supp.reason}",
        )

    for scan_error in gate.scan_errors:
        total += 1
        failures += 1
        tc = ET.SubElement(
            suite,
            "testcase",
            classname="cbom.scan.incomplete",
            name=scan_error,
        )
        ET.SubElement(tc, "failure", type="ScanError", message=scan_error)

    if gate.schema_errors:
        total += 1
        failures += 1
        tc = ET.SubElement(
            suite,
            "testcase",
            classname="cbom.schema.cyclonedx-1.6",
            name="CycloneDX 1.6 JSON Schema validation",
        )
        fail_el = ET.SubElement(
            tc,
            "failure",
            type="SchemaViolation",
            message=f"{len(gate.schema_errors)} schema violation(s)",
        )
        fail_el.text = "\n".join(gate.schema_errors)

    suite.set("tests", str(total))
    suite.set("failures", str(failures))
    suite.set("skipped", str(skipped))
    suite.set("errors", "0")

    root = ET.Element("testsuites")
    root.append(suite)
    ET.indent(root, space="  ")
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(
        root, encoding="unicode"
    )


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
        algo.get("padding"),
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


def _merge_protocol_cipher_suites(
    target: CryptoAssetComponentDict, incoming: CryptoAssetComponentDict
) -> None:
    in_proto = incoming.get("cryptoProperties", {}).get("protocolProperties")
    tgt_proto = target.get("cryptoProperties", {}).get("protocolProperties")
    if not (in_proto and tgt_proto):
        return
    in_suites = in_proto.get("cipherSuites", [])
    if not in_suites:
        return
    tgt_suites = tgt_proto.setdefault("cipherSuites", [])
    seen_suites = {s["name"] for s in tgt_suites}
    for suite in in_suites:
        if suite["name"] not in seen_suites:
            seen_suites.add(suite["name"])
            tgt_suites.append(copy.deepcopy(suite))


def _merge_component_into(
    target: CryptoAssetComponentDict, incoming: CryptoAssetComponentDict
) -> None:
    _merge_occurrences(target, incoming)
    _merge_protocol_cipher_suites(target, incoming)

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


def merge_cyclonedx_cboms(  # noqa: PLR0913
    cboms: Iterable[CycloneDXCBOMDict],
    *,
    app_name: str = "zOS-Enterprise-Portfolio",
    app_version: str = "1.0.0",
    timestamp: datetime | None = None,
    id_factory: Callable[[], str] | None = None,
    deterministic: bool = False,
    tool_name: str = "cbom-zos",
    tool_version: str = "0.1.0",
) -> CycloneDXCBOMDict:
    """Merge multiple CycloneDX 1.6 CBOM documents into a deduplicated CBOM."""
    resolved_id = (
        id_factory
        if id_factory is not None
        else (
            make_deterministic_id_factory(f"merge:{app_name}:{app_version}")
            if deterministic
            else lambda: str(uuid.uuid4())
        )
    )
    resolved_ts = (
        timestamp
        if timestamp is not None
        else (_DETERMINISTIC_EPOCH if deterministic else datetime.now(UTC))
    )

    merged: dict[tuple[object, ...], CryptoAssetComponentDict] = {}
    source_count = 0

    for cbom in cboms:
        source_count += 1
        for comp in cbom.get("components", []):
            if comp["type"] != "cryptographic-asset":
                continue
            key = _component_merge_key(comp)
            if key not in merged:
                merged[key] = _clone_component(comp, f"crypto-{resolved_id()}")
            else:
                _merge_component_into(merged[key], comp)

    components: list[CryptoAssetComponentDict | UnitComponentDict] = list(
        merged.values()
    )
    app_ref = f"app-{resolved_id()}"

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{resolved_id()}",
        "version": 1,
        "metadata": {
            "timestamp": resolved_ts.isoformat(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": tool_name,
                        "version": tool_version,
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
                {"name": "cbom:zos:merged-boms", "value": str(source_count)},
                {"name": "cbom:zos:merged-components", "value": str(len(components))},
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
                    "riskyAfter": _is_risky_component(curr_comp),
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


_WEAK_CIPHER_NAME_TOKENS: Final[tuple[str, ...]] = (
    "3DES",
    "DES",
    "RC4",
    "NULL",
    "EXPORT",
    "MD5",
    "ANON",
)


def _is_weak_cipher_suite_name(name: str) -> bool:
    upper = name.upper()
    if any(tok in upper for tok in _WEAK_CIPHER_NAME_TOKENS):
        return True
    return upper.endswith("_SHA") or "_SHA_" in upper


def _is_risky_component(comp: CryptoAssetComponentDict) -> bool:
    props = {p["name"]: p["value"] for p in comp.get("properties", [])}
    if (
        props.get("cbom:zos:hardcoded") == "true"
        or props.get("cbom:hlasm:hardcoded") == "true"
        or props.get("cbom:zos:plaintext-protocol") == "true"
    ):
        return True
    cp = comp.get("cryptoProperties", {})
    proto = cp.get("protocolProperties", {})
    if proto.get("version") in _DEPRECATED_VERSIONS or any(
        _is_weak_cipher_suite_name(str(s.get("name", "")))
        for s in proto.get("cipherSuites", [])
    ):
        return True
    algo = cp.get("algorithmProperties", {})
    if algo.get("mode") == "ecb":
        return True
    upper_name = comp["name"].upper()
    if any(tok in upper_name for tok in _REGRESSION_BROKEN_TOKENS):
        return True
    csl = algo.get("classicalSecurityLevel")
    if isinstance(csl, int) and csl < 112:  # noqa: PLR2004
        return True
    qsl = algo.get("nistQuantumSecurityLevel")
    return qsl == 0 and algo.get("primitive") in {"pke", "signature", "key-agree"}


def _new_locations(change: CBOMComponentChangeDict) -> list[str]:
    before = change["before"].get("locations")
    after = change["after"].get("locations")
    if not isinstance(before, list) or not isinstance(after, list):
        return []
    known = {str(loc) for loc in before}
    return [str(loc) for loc in after if str(loc) not in known]


def detect_cbom_regressions(diff: CBOMDiffDict) -> list[str]:
    """Identify newly added risky assets or downgraded security levels in a diff."""
    regressions: list[str] = []
    for comp in diff["added"]:
        if _is_risky_component(comp):
            regressions.append(
                f"Added risky cryptographic asset: {comp['name']} "
                f"({comp['cryptoProperties']['assetType']})"
            )
    for change in diff["changed"]:
        new_sites = _new_locations(change)
        if change.get("riskyAfter") and new_sites:
            regressions.append(
                f"New usage of risky cryptographic asset {change['name']}: "
                f"{', '.join(new_sites)}"
            )
        before_csl = change["before"].get("classicalSecurityLevel")
        after_csl = change["after"].get("classicalSecurityLevel")
        if (
            isinstance(before_csl, int)
            and isinstance(after_csl, int)
            and after_csl < before_csl
        ):
            regressions.append(
                f"Security level downgraded for {change['name']}: "
                f"{before_csl} -> {after_csl} bits"
            )
        before_suites = change["before"].get("cipherSuites")
        after_suites = change["after"].get("cipherSuites")
        if isinstance(before_suites, list) and isinstance(after_suites, list):
            before_set = {str(s) for s in before_suites}
            for suite_name in after_suites:
                sname = str(suite_name)
                if sname not in before_set and _is_weak_cipher_suite_name(sname):
                    regressions.append(
                        f"Added weak cipher suite for {change['name']}: {sname}"
                    )
    return regressions


def build_diff_markdown_report(
    diff: CBOMDiffDict,
    *,
    baseline_label: str = "baseline",
    current_label: str = "current",
    title_prefix: str = "z/OS",
) -> str:
    """Render a human-readable Markdown drift report from a CBOMDiffDict."""
    lines = [
        f"# {title_prefix} CBOM Diff — `{baseline_label}` -> `{current_label}`",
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
    regressions = detect_cbom_regressions(diff)
    if regressions:
        lines.extend(["", "## Regressions Detected", ""])
        for reg in regressions:
            lines.append(f"- {reg}")
    lines.append("")
    return "\n".join(lines)


__all__ = [
    "CBOMComponentChangeDict",
    "CBOMDiffDict",
    "build_diff_markdown_report",
    "build_junit_xml_report",
    "build_markdown_report",
    "build_sarif_report",
    "detect_cbom_regressions",
    "diff_cyclonedx_cboms",
    "merge_cyclonedx_cboms",
]
