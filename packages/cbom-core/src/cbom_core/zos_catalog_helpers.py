"""Shared finding constructors backed by the canonical z/OS crypto knowledge base."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Final

from .knowledge_base import (
    ATTLS_SYMBOLS,
    GSK_TLS_VERSION_TOKENS,
    ICSF_RULE_KEY_SIZES,
    ICSF_RULE_KEYWORDS,
    ICSF_RULE_MODES,
    ICSF_RULE_PADDINGS,
    ICSF_SERVICES,
    RACF_SERVICES,
    classify_gsk_symbol,
    parse_gsk_cipher_specs,
)
from .models import (
    AssetType,
    CipherMode,
    CipherSuiteSpec,
    CryptoFinding,
    MaterialType,
)

HARDCODED_MATERIAL_NAME_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:^|[_-])(?:KEY|AESKEY|DESKEY|HMACKEY|SECRET|PRIVKEY|IV|INITVEC|"
    r"NONCE|SALT|SEED|PASSWD|PASSWORD|PASSPHRASE)(?:[_-]|$|\d)",
    re.IGNORECASE,
)


def resolve_rule_array_tokens(
    tokens: Sequence[str],
) -> tuple[str | None, CipherMode | None, str | None, tuple[str, int, int] | None]:
    """Return (algo_kw, mode, padding, key_size_info) from ICSF rule-array tokens."""
    algo_kw: str | None = None
    mode: CipherMode | None = None
    padding: str | None = None
    key_size_info: tuple[str, int, int] | None = None
    for raw in tokens:
        tok = raw.strip().upper()
        if not tok:
            continue
        if algo_kw is None and tok in ICSF_RULE_KEYWORDS:
            algo_kw = tok
        if mode is None and tok in ICSF_RULE_MODES:
            mode = ICSF_RULE_MODES[tok]
        if padding is None and tok in ICSF_RULE_PADDINGS:
            padding = ICSF_RULE_PADDINGS[tok]
        if key_size_info is None and tok in ICSF_RULE_KEY_SIZES:
            key_size_info = ICSF_RULE_KEY_SIZES[tok]
    return algo_kw, mode, padding, key_size_info


def build_icsf_finding(  # noqa: PLR0913
    service: str,
    *,
    file_path: str,
    line_no: int,
    language: str,
    unit_name: str | None = None,
    unit_type: str | None = None,
    rule_tokens: Sequence[str] = (),
    context_snippet: str = "",
) -> CryptoFinding | None:
    """Build a CryptoFinding for a z/OS ICSF service call (from any language)."""
    svc_upper = service.upper()
    spec = ICSF_SERVICES.get(svc_upper)
    if spec is None:
        return None

    algo_kw, mode, padding, key_size_info = resolve_rule_array_tokens(rule_tokens)
    props: list[tuple[str, str]] = [
        ("cbom:zos:language", language),
        ("cbom:zos:icsf-service", svc_upper),
        ("cbom:zos:icsf-api", spec.api_family),
        ("cbom:zos:addressing-mode", spec.addressing_mode),
    ]
    if algo_kw is not None:
        rule_spec = ICSF_RULE_KEYWORDS[algo_kw]
        props.append(("cbom:zos:icsf-rule-keyword", algo_kw))
        return CryptoFinding(
            asset_type=AssetType.ALGORITHM,
            name=f"{rule_spec.variant} ({svc_upper})",
            primitive=rule_spec.primitive,
            parameter_set_id=(
                key_size_info[0] if key_size_info else rule_spec.parameter_set_id
            ),
            mode=mode or rule_spec.mode,
            curve=rule_spec.curve,
            padding=padding,
            execution_environment=spec.execution_environment,
            classical_security_level=(
                key_size_info[1]
                if key_size_info
                else rule_spec.classical_security_level
            ),
            nist_quantum_security_level=(
                key_size_info[2]
                if key_size_info
                else rule_spec.nist_quantum_security_level
            ),
            oid=rule_spec.oid,
            crypto_functions=spec.functions,
            unit_name=unit_name,
            unit_type=unit_type,
            language=language,
            properties=tuple(props),
            file_path=file_path,
            line_numbers=(line_no,),
            symbols=(svc_upper,),
            context_snippet=context_snippet,
        )

    return CryptoFinding(
        asset_type=AssetType.ALGORITHM,
        name=spec.name,
        primitive=spec.primitive,
        parameter_set_id=key_size_info[0] if key_size_info else None,
        mode=mode,
        padding=padding,
        execution_environment=spec.execution_environment,
        classical_security_level=key_size_info[1] if key_size_info else None,
        nist_quantum_security_level=(
            key_size_info[2] if key_size_info else spec.nist_quantum_security_level
        ),
        crypto_functions=spec.functions,
        unit_name=unit_name,
        unit_type=unit_type,
        language=language,
        unresolved=not rule_tokens and spec.api_family == "cca",
        properties=tuple(props),
        file_path=file_path,
        line_numbers=(line_no,),
        symbols=(svc_upper,),
        context_snippet=context_snippet,
    )


def build_gsk_or_racf_finding(  # noqa: PLR0913
    service: str,
    *,
    file_path: str,
    line_no: int,
    language: str,
    unit_name: str | None = None,
    unit_type: str | None = None,
    cipher_spec_string: str | None = None,
    context_snippet: str = "",
) -> CryptoFinding | None:
    """Build a CryptoFinding for a System SSL (GSK*), AT-TLS, or RACF (IRR*) call."""
    svc_upper = service.upper()
    if svc_upper in RACF_SERVICES:
        racf_spec = RACF_SERVICES[svc_upper]
        return CryptoFinding(
            asset_type=AssetType.RELATED_CRYPTO_MATERIAL,
            name=racf_spec.name,
            material_type=racf_spec.material_type,
            unit_name=unit_name,
            unit_type=unit_type,
            language=language,
            properties=(
                ("cbom:zos:language", language),
                ("cbom:zos:provider", "RACF"),
                ("cbom:zos:service", svc_upper),
                ("cbom:zos:service-kind", racf_spec.service_kind),
            ),
            file_path=file_path,
            line_numbers=(line_no,),
            symbols=(svc_upper,),
            context_snippet=context_snippet,
        )
    if svc_upper in GSK_TLS_VERSION_TOKENS:
        ver = GSK_TLS_VERSION_TOKENS[svc_upper]
        return CryptoFinding(
            asset_type=AssetType.PROTOCOL,
            name=f"System-SSL TLS {ver} ({svc_upper})",
            protocol_version=ver,
            unit_name=unit_name,
            unit_type=unit_type,
            language=language,
            properties=(
                ("cbom:zos:language", language),
                ("cbom:zos:provider", "System SSL"),
                ("cbom:zos:tls-constant", svc_upper),
            ),
            file_path=file_path,
            line_numbers=(line_no,),
            symbols=(svc_upper,),
            context_snippet=context_snippet,
        )
    if svc_upper.startswith("GSK") or svc_upper in ATTLS_SYMBOLS:
        gsk_spec = classify_gsk_symbol(svc_upper)
        suites: tuple[CipherSuiteSpec, ...] = ()
        if cipher_spec_string:
            suites = parse_gsk_cipher_specs(
                cipher_spec_string, expanded=True
            ) or parse_gsk_cipher_specs(cipher_spec_string, expanded=False)
        return CryptoFinding(
            asset_type=gsk_spec.asset_type,
            name=gsk_spec.name,
            primitive=gsk_spec.primitive,
            crypto_functions=gsk_spec.functions,
            protocol_version=gsk_spec.protocol_version,
            cipher_suites=suites,
            unit_name=unit_name,
            unit_type=unit_type,
            language=language,
            properties=(
                ("cbom:zos:language", language),
                (
                    "cbom:zos:provider",
                    "AT-TLS" if svc_upper in ATTLS_SYMBOLS else "System SSL",
                ),
                ("cbom:zos:service", svc_upper),
            ),
            file_path=file_path,
            line_numbers=(line_no,),
            symbols=(svc_upper,),
            context_snippet=context_snippet,
        )
    return None


def build_key_label_finding(  # noqa: PLR0913
    label: str,
    *,
    key_store: str,
    file_path: str,
    line_no: int,
    language: str,
    unit_name: str | None = None,
    unit_type: str | None = None,
    symbol: str | None = None,
    context_snippet: str = "",
) -> CryptoFinding:
    """Build a CryptoFinding for a managed z/OS key label (CKDS/PKDS/DSKEYLBL)."""
    return CryptoFinding(
        asset_type=AssetType.RELATED_CRYPTO_MATERIAL,
        name=f"{key_store}-KeyLabel:{label}",
        material_type=MaterialType.SECRET_KEY,
        material_id=label,
        material_state="active",
        secured_by_mechanism=f"ICSF {key_store}",
        unit_name=unit_name,
        unit_type=unit_type,
        language=language,
        properties=(
            ("cbom:zos:language", language),
            ("cbom:zos:key-store", key_store),
            ("cbom:zos:key-label", label),
        ),
        file_path=file_path,
        line_numbers=(line_no,),
        symbols=(symbol or label,),
        context_snippet=context_snippet,
    )


def build_hardcoded_material_finding(  # noqa: PLR0913
    var_name: str,
    *,
    size_bits: int | None,
    file_path: str,
    line_no: int,
    language: str,
    unit_name: str | None = None,
    unit_type: str | None = None,
    context_snippet: str = "",
) -> CryptoFinding:
    """Build a CryptoFinding for hardcoded key/IV/password material in source."""
    upper = var_name.upper()
    if "INITVEC" in upper or re.search(r"(?:^|[^A-Z])IV(?:[^A-Z]|$)", upper):
        mat_type = MaterialType.INITIALIZATION_VECTOR
    elif "NONCE" in upper:
        mat_type = MaterialType.NONCE
    elif "SALT" in upper:
        mat_type = MaterialType.SALT
    elif "PASS" in upper:
        mat_type = MaterialType.PASSWORD
    elif "PRIV" in upper:
        mat_type = MaterialType.PRIVATE_KEY
    else:
        mat_type = MaterialType.SECRET_KEY

    return CryptoFinding(
        asset_type=AssetType.RELATED_CRYPTO_MATERIAL,
        name=var_name,
        material_type=mat_type,
        material_size_bits=size_bits,
        material_state="compromised",
        unit_name=unit_name,
        unit_type=unit_type,
        language=language,
        properties=(
            ("cbom:zos:language", language),
            ("cbom:zos:hardcoded", "true"),
        ),
        file_path=file_path,
        line_numbers=(line_no,),
        symbols=(var_name,),
        context_snippet=context_snippet,
    )


__all__ = [
    "HARDCODED_MATERIAL_NAME_RE",
    "build_gsk_or_racf_finding",
    "build_hardcoded_material_finding",
    "build_icsf_finding",
    "build_key_label_finding",
    "resolve_rule_array_tokens",
]
