"""CycloneDX 1.6 Cryptography Bill of Materials (CBOM) serializer."""

import uuid
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from typing import Literal, NotRequired, TypeAlias, TypedDict

from . import __version__
from .models import (
    AssetType,
    CipherMode,
    CryptoFinding,
    CryptoPrimitive,
    MaterialType,
)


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

CsectComponentDict = TypedDict(
    "CsectComponentDict",
    {
        "bom-ref": str,
        "type": Literal["library"],
        "name": str,
        "properties": NotRequired[list[PropertyDict]],
    },
)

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
    components: list[CryptoAssetComponentDict | CsectComponentDict]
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


def _build_occurrence(finding: CryptoFinding) -> OccurrenceDict:
    occurrence: OccurrenceDict = {"location": finding.file_path or "<memory>"}
    if finding.line_numbers:
        occurrence["line"] = finding.line_numbers[0]
    if finding.symbols:
        occurrence["symbol"] = ", ".join(finding.symbols)

    context_parts: list[str] = []
    if finding.csect:
        context_parts.append(f"CSECT={finding.csect}")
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
    proto_props: ProtocolPropertiesDict = {"type": "tls"}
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


def _merge_component(
    existing: CryptoAssetComponentDict,
    finding: CryptoFinding,
    occurrence: OccurrenceDict,
) -> None:
    occurrences = existing["evidence"]["occurrences"]
    occ_sig = (
        occurrence.get("location"),
        occurrence.get("line"),
        occurrence.get("symbol"),
        occurrence.get("additionalContext"),
    )
    existing_sigs = {
        (
            o.get("location"),
            o.get("line"),
            o.get("symbol"),
            o.get("additionalContext"),
        )
        for o in occurrences
    }
    if occ_sig not in existing_sigs:
        occurrences.append(occurrence)

    if finding.asset_type is AssetType.ALGORITHM and finding.crypto_functions:
        algo = existing["cryptoProperties"].get("algorithmProperties")
        if algo is not None:
            merged_funcs = list(
                dict.fromkeys([*algo["cryptoFunctions"], *finding.crypto_functions])
            )
            algo["cryptoFunctions"] = merged_funcs

    _merge_cipher_suites(existing, finding)

    if finding.properties:
        existing_props = existing.setdefault("properties", [])
        seen = {(p["name"], p["value"]) for p in existing_props}
        for name, value in finding.properties:
            if (name, value) not in seen:
                existing_props.append({"name": name, "value": value})
                seen.add((name, value))


def _build_hierarchy_dependencies(
    app_ref: str,
    all_crypto_refs: list[str],
    csect_map: dict[str, list[str]],
    unattributed_refs: list[str],
) -> tuple[list[CsectComponentDict], list[DependencyDict]]:
    csect_components: list[CsectComponentDict] = []
    dependencies: list[DependencyDict] = []
    app_depends_on: list[str] = []

    for csect_name, refs in csect_map.items():
        csect_ref = f"csect-{csect_name}"
        csect_components.append(
            {
                "bom-ref": csect_ref,
                "type": "library",
                "name": csect_name,
                "properties": [{"name": "cbom:hlasm:component-kind", "value": "csect"}],
            }
        )
        app_depends_on.append(csect_ref)
        dependencies.append({"ref": csect_ref, "dependsOn": refs})

    for ref in unattributed_refs:
        if ref not in app_depends_on:
            app_depends_on.append(ref)

    if not csect_components:
        return [], [{"ref": app_ref, "dependsOn": all_crypto_refs}]

    return csect_components, [
        {"ref": app_ref, "dependsOn": app_depends_on},
        *dependencies,
    ]


def build_cyclonedx_cbom(  # noqa: PLR0913
    findings: Iterable[CryptoFinding],
    app_name: str = "zOS-HLASM-Application",
    app_version: str = "1.0.0",
    *,
    timestamp: datetime | None = None,
    id_factory: Callable[[], str] = _default_id_factory,
    metadata_properties: Iterable[tuple[str, str]] = (),
    include_csect_hierarchy: bool = False,
) -> CycloneDXCBOMDict:
    """Build a CycloneDX 1.6-compliant CBOM document from crypto findings."""
    app_ref = f"app-{id_factory()}"
    app_component: ApplicationComponentDict = {
        "bom-ref": app_ref,
        "type": "application",
        "name": app_name,
        "version": app_version,
    }
    depends_on: list[str] = []
    grouped: dict[FindingKey, CryptoAssetComponentDict] = {}
    csect_map: dict[str, list[str]] = {}
    unattributed_refs: list[str] = []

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
            _merge_component(grouped[key], finding, occurrence)
            comp_ref = grouped[key]["bom-ref"]
        else:
            comp_ref = f"crypto-{id_factory()}"
            comp: CryptoAssetComponentDict = {
                "bom-ref": comp_ref,
                "type": "cryptographic-asset",
                "name": finding.name,
                "cryptoProperties": _build_crypto_properties(finding),
                "evidence": {"occurrences": [occurrence]},
            }
            if finding.properties:
                comp["properties"] = [
                    {"name": k, "value": v}
                    for k, v in dict.fromkeys(finding.properties)
                ]
            grouped[key] = comp
            depends_on.append(comp_ref)

        if finding.csect:
            csect_refs = csect_map.setdefault(finding.csect, [])
            if comp_ref not in csect_refs:
                csect_refs.append(comp_ref)
        elif comp_ref not in unattributed_refs:
            unattributed_refs.append(comp_ref)

    bom_timestamp = (timestamp or datetime.now(UTC)).isoformat()
    metadata: MetadataDict = {
        "timestamp": bom_timestamp,
        "tools": {
            "components": [
                {
                    "type": "application",
                    "name": "cbom-hlasm",
                    "version": __version__,
                }
            ]
        },
        "component": app_component,
    }
    meta_props_list: list[PropertyDict] = [
        {"name": k, "value": v} for k, v in metadata_properties
    ]
    if meta_props_list:
        metadata["properties"] = meta_props_list

    components: list[CryptoAssetComponentDict | CsectComponentDict] = list(
        grouped.values()
    )
    dependencies: list[DependencyDict] = [{"ref": app_ref, "dependsOn": depends_on}]
    if include_csect_hierarchy:
        csect_components, dependencies = _build_hierarchy_dependencies(
            app_ref, depends_on, csect_map, unattributed_refs
        )
        components = [*csect_components, *components]

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{id_factory()}",
        "version": 1,
        "metadata": metadata,
        "components": components,
        "dependencies": dependencies,
    }


__all__ = ["CycloneDXCBOMDict", "build_cyclonedx_cbom"]
