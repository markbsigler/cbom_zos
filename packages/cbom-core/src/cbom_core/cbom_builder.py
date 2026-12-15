"""CycloneDX 1.6 Cryptography Bill of Materials (CBOM) serializer."""

import uuid
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from typing import Final, Literal, NotRequired, TypeAlias, TypedDict

from .models import (
    AssetType,
    CipherMode,
    CryptoFinding,
    CryptoPrimitive,
    MaterialType,
)

_DETERMINISTIC_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)
_DETERMINISTIC_NS: Final = uuid.UUID("a3f1f58c-94b3-5c21-9b8e-cb0a20510001")


class PropertyDict(TypedDict):
    name: str
    value: str


class OccurrenceDict(TypedDict):
    location: str
    line: NotRequired[int]
    symbol: NotRequired[str]
    additionalContext: NotRequired[str]


class EvidenceDict(TypedDict):
    occurrences: list[OccurrenceDict]


class AlgorithmPropertiesDict(TypedDict):
    primitive: str
    parameterSetIdentifier: NotRequired[str]
    curve: NotRequired[str]
    executionEnvironment: NotRequired[str]
    implementationPlatform: str
    mode: NotRequired[str]
    padding: NotRequired[str]
    cryptoFunctions: list[str]
    classicalSecurityLevel: NotRequired[int]
    nistQuantumSecurityLevel: NotRequired[int]


class SecuredByDict(TypedDict):
    mechanism: str


class RelatedCryptoMaterialPropertiesDict(TypedDict):
    type: str
    id: NotRequired[str]
    state: NotRequired[str]
    size: NotRequired[int]
    securedBy: NotRequired[SecuredByDict]


class CipherSuiteDict(TypedDict):
    name: str
    identifiers: list[str]


class ProtocolPropertiesDict(TypedDict):
    type: str
    version: NotRequired[str]
    cipherSuites: NotRequired[list[CipherSuiteDict]]


class CryptoPropertiesDict(TypedDict):
    assetType: str
    algorithmProperties: NotRequired[AlgorithmPropertiesDict]
    relatedCryptoMaterialProperties: NotRequired[RelatedCryptoMaterialPropertiesDict]
    protocolProperties: NotRequired[ProtocolPropertiesDict]
    oid: NotRequired[str]


ApplicationComponentDict = TypedDict(
    "ApplicationComponentDict",
    {
        "bom-ref": str,
        "type": str,
        "name": str,
        "version": str,
    },
)

UnitComponentDict = TypedDict(
    "UnitComponentDict",
    {
        "bom-ref": str,
        "type": Literal["library"],
        "name": str,
        "properties": NotRequired[list[PropertyDict]],
    },
)

CsectComponentDict: TypeAlias = UnitComponentDict

CryptoAssetComponentDict = TypedDict(
    "CryptoAssetComponentDict",
    {
        "bom-ref": str,
        "type": Literal["cryptographic-asset"],
        "name": str,
        "cryptoProperties": CryptoPropertiesDict,
        "evidence": EvidenceDict,
        "properties": NotRequired[list[PropertyDict]],
    },
)


class ToolComponentDict(TypedDict):
    type: str
    name: str
    version: str


class ToolsDict(TypedDict):
    components: list[ToolComponentDict]


class MetadataDict(TypedDict):
    timestamp: str
    tools: ToolsDict
    component: ApplicationComponentDict
    properties: NotRequired[list[PropertyDict]]


class DependencyDict(TypedDict):
    ref: str
    dependsOn: list[str]


class CycloneDXCBOMDict(TypedDict):
    bomFormat: str
    specVersion: str
    serialNumber: str
    version: int
    metadata: MetadataDict
    components: list[CryptoAssetComponentDict | UnitComponentDict]
    dependencies: list[DependencyDict]


FindingKey: TypeAlias = tuple[
    AssetType,
    str,
    CryptoPrimitive | None,
    str | None,
    CipherMode | None,
    str | None,
    str | None,
    MaterialType | None,
    int | None,
    str | None,
]


def _default_id_factory() -> str:
    return str(uuid.uuid4())


def make_deterministic_id_factory(seed: str = "cbom-zos") -> Callable[[], str]:
    """Return a deterministic UUIDv5 generator for reproducible CBOM output."""
    counter = 0

    def _next() -> str:
        nonlocal counter
        counter += 1
        return str(uuid.uuid5(_DETERMINISTIC_NS, f"{seed}:{counter}"))

    return _next


def _build_occurrence(finding: CryptoFinding) -> OccurrenceDict:
    occurrence: OccurrenceDict = {"location": finding.file_path or "<memory>"}
    if finding.line_numbers:
        occurrence["line"] = finding.line_numbers[0]
    if finding.symbols:
        occurrence["symbol"] = ", ".join(finding.symbols)

    context_parts: list[str] = []
    unit_name = finding.effective_unit_name
    if unit_name:
        unit_type = finding.effective_unit_type
        if unit_type == "csect":
            context_parts.append(f"CSECT={unit_name}")
        else:
            context_parts.append(f"{unit_type.upper()}={unit_name}")
    if len(finding.line_numbers) > 1:
        context_parts.append(
            f"lines={finding.line_numbers[0]}-{finding.line_numbers[-1]}"
        )
    if finding.context_snippet:
        context_parts.append(finding.context_snippet)
    if context_parts:
        occurrence["additionalContext"] = " | ".join(context_parts)
    return occurrence


def _build_algorithm_properties(finding: CryptoFinding) -> AlgorithmPropertiesDict:
    algo_props: AlgorithmPropertiesDict = {
        "primitive": (finding.primitive or CryptoPrimitive.OTHER).value,
        "implementationPlatform": "s390x",
        "cryptoFunctions": list(finding.crypto_functions) or ["other"],
    }
    if finding.parameter_set_id is not None:
        algo_props["parameterSetIdentifier"] = finding.parameter_set_id
    if finding.curve is not None:
        algo_props["curve"] = finding.curve
    if finding.execution_environment is not None:
        algo_props["executionEnvironment"] = finding.execution_environment.value
    if finding.mode is not None:
        algo_props["mode"] = finding.mode.value
    if finding.padding is not None:
        algo_props["padding"] = finding.padding
    if finding.classical_security_level is not None:
        algo_props["classicalSecurityLevel"] = finding.classical_security_level
    if finding.nist_quantum_security_level is not None:
        algo_props["nistQuantumSecurityLevel"] = finding.nist_quantum_security_level
    return algo_props


def _build_material_properties(
    finding: CryptoFinding,
) -> RelatedCryptoMaterialPropertiesDict:
    mat_props: RelatedCryptoMaterialPropertiesDict = {
        "type": (finding.material_type or MaterialType.OTHER).value
    }
    if finding.material_id is not None:
        mat_props["id"] = finding.material_id
    if finding.material_state is not None:
        mat_props["state"] = finding.material_state
    if finding.material_size_bits is not None:
        mat_props["size"] = finding.material_size_bits
    if finding.secured_by_mechanism is not None:
        mat_props["securedBy"] = {"mechanism": finding.secured_by_mechanism}
    return mat_props


def _build_protocol_properties(finding: CryptoFinding) -> ProtocolPropertiesDict:
    props = dict(finding.properties)
    if finding.protocol_type is not None:
        proto_type = finding.protocol_type
    elif props.get("cbom:zos:plaintext-protocol") == "true":
        proto_type = "other"
    else:
        proto_type = "tls"
    proto_props: ProtocolPropertiesDict = {"type": proto_type}
    if finding.protocol_version is not None:
        proto_props["version"] = finding.protocol_version
    if finding.cipher_suites:
        proto_props["cipherSuites"] = [
            {"name": cs.name, "identifiers": list(cs.identifiers)}
            for cs in finding.cipher_suites
        ]
    return proto_props


def _build_crypto_properties(finding: CryptoFinding) -> CryptoPropertiesDict:
    crypto_props: CryptoPropertiesDict = {"assetType": finding.asset_type.value}

    if finding.asset_type is AssetType.ALGORITHM:
        crypto_props["algorithmProperties"] = _build_algorithm_properties(finding)
    elif finding.asset_type is AssetType.RELATED_CRYPTO_MATERIAL:
        crypto_props["relatedCryptoMaterialProperties"] = _build_material_properties(
            finding
        )
    elif finding.asset_type is AssetType.PROTOCOL:
        crypto_props["protocolProperties"] = _build_protocol_properties(finding)

    if finding.oid is not None:
        crypto_props["oid"] = finding.oid
    return crypto_props


def _merge_cipher_suites(
    existing: CryptoAssetComponentDict, finding: CryptoFinding
) -> None:
    if finding.asset_type is not AssetType.PROTOCOL or not finding.cipher_suites:
        return
    proto = existing["cryptoProperties"].get("protocolProperties")
    if proto is None:
        return
    existing_suites = proto.setdefault("cipherSuites", [])
    seen_suites = {s["name"] for s in existing_suites}
    for cs in finding.cipher_suites:
        if cs.name not in seen_suites:
            existing_suites.append(
                {"name": cs.name, "identifiers": list(cs.identifiers)}
            )
            seen_suites.add(cs.name)


def _finding_properties(finding: CryptoFinding) -> tuple[tuple[str, str], ...]:
    props: list[tuple[str, str]] = list(finding.properties)
    if finding.language:
        lang_prop = ("cbom:zos:language", finding.language)
        if lang_prop not in props:
            props.append(lang_prop)
    return tuple(dict.fromkeys(props))


def _occurrence_signature(occurrence: OccurrenceDict) -> tuple[object, ...]:
    return (
        occurrence.get("location"),
        occurrence.get("line"),
        occurrence.get("symbol"),
        occurrence.get("additionalContext"),
    )


def _merge_component(
    existing: CryptoAssetComponentDict,
    finding: CryptoFinding,
    occurrence: OccurrenceDict,
    seen_occurrences: set[tuple[object, ...]],
) -> None:
    occ_sig = _occurrence_signature(occurrence)
    if occ_sig not in seen_occurrences:
        seen_occurrences.add(occ_sig)
        existing["evidence"]["occurrences"].append(occurrence)

    if finding.asset_type is AssetType.ALGORITHM and finding.crypto_functions:
        algo = existing["cryptoProperties"].get("algorithmProperties")
        if algo is not None:
            merged_funcs = list(
                dict.fromkeys([*algo["cryptoFunctions"], *finding.crypto_functions])
            )
            algo["cryptoFunctions"] = merged_funcs

    _merge_cipher_suites(existing, finding)

    merged_props = _finding_properties(finding)
    if merged_props:
        existing_props = existing.setdefault("properties", [])
        seen = {(p["name"], p["value"]) for p in existing_props}
        for name, value in merged_props:
            if (name, value) not in seen:
                existing_props.append({"name": name, "value": value})
                seen.add((name, value))


def _build_hierarchy_dependencies(
    app_ref: str,
    all_crypto_refs: list[str],
    unit_map: dict[tuple[str, str], tuple[list[str], list[str]]],
    unattributed_refs: list[str],
) -> tuple[list[UnitComponentDict], list[DependencyDict]]:
    unit_components: list[UnitComponentDict] = []
    dependencies: list[DependencyDict] = []
    app_depends_on: list[str] = []

    for (unit_type, unit_name), (refs, languages) in unit_map.items():
        if unit_type == "csect":
            unit_ref = f"csect-{unit_name}"
            props: list[PropertyDict] = [
                {"name": "cbom:hlasm:component-kind", "value": "csect"}
            ]
        else:
            unit_ref = f"unit-{unit_type}-{unit_name}"
            props = [
                {"name": "cbom:zos:component-kind", "value": unit_type},
                {"name": "cbom:zos:language", "value": ",".join(languages)},
            ]
        unit_components.append(
            {
                "bom-ref": unit_ref,
                "type": "library",
                "name": unit_name,
                "properties": props,
            }
        )
        app_depends_on.append(unit_ref)
        dependencies.append({"ref": unit_ref, "dependsOn": refs})

    listed = set(app_depends_on)
    for ref in unattributed_refs:
        if ref not in listed:
            listed.add(ref)
            app_depends_on.append(ref)

    if not unit_components:
        return [], [{"ref": app_ref, "dependsOn": all_crypto_refs}]

    return unit_components, [
        {"ref": app_ref, "dependsOn": app_depends_on},
        *dependencies,
    ]


def build_cyclonedx_cbom(  # noqa: PLR0913
    findings: Iterable[CryptoFinding],
    app_name: str = "zOS-Application",
    app_version: str = "1.0.0",
    *,
    timestamp: datetime | None = None,
    id_factory: Callable[[], str] | None = None,
    metadata_properties: Iterable[tuple[str, str]] = (),
    include_csect_hierarchy: bool = False,
    include_unit_hierarchy: bool = False,
    deterministic: bool = False,
    tool_name: str = "cbom-zos",
    tool_version: str = "0.1.0",
) -> CycloneDXCBOMDict:
    """Build a CycloneDX 1.6-compliant CBOM document from crypto findings."""
    resolved_id_factory = (
        id_factory
        if id_factory is not None
        else (
            make_deterministic_id_factory(f"{app_name}:{app_version}")
            if deterministic
            else _default_id_factory
        )
    )
    resolved_ts = (
        timestamp
        if timestamp is not None
        else (_DETERMINISTIC_EPOCH if deterministic else datetime.now(UTC))
    )

    app_ref = f"app-{resolved_id_factory()}"
    app_component: ApplicationComponentDict = {
        "bom-ref": app_ref,
        "type": "application",
        "name": app_name,
        "version": app_version,
    }
    depends_on: list[str] = []
    grouped: dict[FindingKey, CryptoAssetComponentDict] = {}
    unit_map: dict[tuple[str, str], tuple[list[str], list[str]]] = {}
    unattributed_refs: list[str] = []
    # Membership sets keep per-finding dedup O(1) instead of rescanning lists.
    seen_occurrences: dict[str, set[tuple[object, ...]]] = {}
    seen_unit_refs: set[tuple[tuple[str, str], str]] = set()
    seen_unattributed: set[str] = set()

    for finding in findings:
        key: FindingKey = (
            finding.asset_type,
            finding.name,
            finding.primitive,
            finding.parameter_set_id,
            finding.mode,
            finding.curve,
            finding.padding,
            finding.material_type,
            finding.material_size_bits,
            finding.protocol_version,
        )
        occurrence = _build_occurrence(finding)

        if key in grouped:
            comp_ref = grouped[key]["bom-ref"]
            _merge_component(
                grouped[key], finding, occurrence, seen_occurrences[comp_ref]
            )
        else:
            comp_ref = f"crypto-{resolved_id_factory()}"
            comp: CryptoAssetComponentDict = {
                "bom-ref": comp_ref,
                "type": "cryptographic-asset",
                "name": finding.name,
                "cryptoProperties": _build_crypto_properties(finding),
                "evidence": {"occurrences": [occurrence]},
            }
            comp_props = _finding_properties(finding)
            if comp_props:
                comp["properties"] = [{"name": k, "value": v} for k, v in comp_props]
            grouped[key] = comp
            seen_occurrences[comp_ref] = {_occurrence_signature(occurrence)}
            depends_on.append(comp_ref)

        unit_name = finding.effective_unit_name
        if unit_name:
            ukey = (finding.effective_unit_type, unit_name)
            bucket, langs = unit_map.setdefault(ukey, ([], []))
            if (ukey, comp_ref) not in seen_unit_refs:
                seen_unit_refs.add((ukey, comp_ref))
                bucket.append(comp_ref)
            if finding.language not in langs:
                langs.append(finding.language)
        elif comp_ref not in seen_unattributed:
            seen_unattributed.add(comp_ref)
            unattributed_refs.append(comp_ref)

    metadata: MetadataDict = {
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
        "component": app_component,
    }
    meta_props: list[PropertyDict] = [
        {"name": k, "value": v} for k, v in metadata_properties
    ]
    if meta_props:
        metadata["properties"] = meta_props

    crypto_components: list[CryptoAssetComponentDict | UnitComponentDict] = list(
        grouped.values()
    )
    if include_unit_hierarchy or include_csect_hierarchy:
        unit_components, dependencies = _build_hierarchy_dependencies(
            app_ref, depends_on, unit_map, unattributed_refs
        )
        all_components: list[CryptoAssetComponentDict | UnitComponentDict] = [
            *unit_components,
            *crypto_components,
        ]
    else:
        all_components = crypto_components
        dependencies = [{"ref": app_ref, "dependsOn": depends_on}]

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{resolved_id_factory()}",
        "version": 1,
        "metadata": metadata,
        "components": all_components,
        "dependencies": dependencies,
    }


__all__ = [
    "CryptoAssetComponentDict",
    "CsectComponentDict",
    "CycloneDXCBOMDict",
    "UnitComponentDict",
    "build_cyclonedx_cbom",
    "make_deterministic_id_factory",
]
