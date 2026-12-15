"""Cryptographic risk and post-quantum readiness policy engine."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import date
from enum import StrEnum
from types import MappingProxyType
from typing import TYPE_CHECKING, Final

from .models import AssetType, CipherMode, CryptoFinding, CryptoPrimitive

if TYPE_CHECKING:
    from .config import PolicyConfig, SuppressionRule


class RiskLevel(StrEnum):
    """Severity levels for cryptographic policy assessments."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class PolicyRuleId(StrEnum):
    """Stable rule identifiers used in SARIF, JUnit, and audit reports."""

    WEAK_ALGORITHM = "ZOS-CRYPTO-001"
    INSECURE_MODE = "ZOS-CRYPTO-002"
    HARDCODED_MATERIAL = "ZOS-CRYPTO-003"
    DEPRECATED_PROTOCOL = "ZOS-CRYPTO-004"
    QUANTUM_VULNERABLE = "ZOS-CRYPTO-005"
    UNRESOLVED_SITE = "ZOS-CRYPTO-006"
    APPROVED = "ZOS-CRYPTO-007"

    @classmethod
    def _missing_(cls, value: object) -> PolicyRuleId | None:
        if not isinstance(value, str):
            return None
        normalized = value.strip().upper()
        if normalized.startswith("HLASM-CRYPTO-"):
            mapped = "ZOS-CRYPTO-" + normalized.removeprefix("HLASM-CRYPTO-")
            for member in cls:
                if member.value == mapped:
                    return member
        for member in cls:
            if member.value == normalized:
                return member
        return None


RISK_RANK: Final[Mapping[RiskLevel, int]] = MappingProxyType(
    {
        RiskLevel.LOW: 0,
        RiskLevel.MEDIUM: 1,
        RiskLevel.HIGH: 2,
        RiskLevel.CRITICAL: 3,
    }
)

_MIN_CLASSICAL_BITS: Final = 112
_BROKEN_NAME_TOKENS: Final = (
    "DEA",
    "TDEA",
    "DES",
    "3DES",
    "RC2",
    "RC4",
    "SHA-1",
    "SHA1",
    "MD5",
    "PRNG-TDES",
)
_DEPRECATED_TLS_VERSIONS: Final = frozenset(
    {"SSLv2", "SSLv3", "1.0", "1.1", "TLS10", "TLS11", "TLSv1.0", "TLSv1.1"}
)
_ASYMMETRIC_PRIMITIVES: Final = frozenset(
    {CryptoPrimitive.PKE, CryptoPrimitive.SIGNATURE, CryptoPrimitive.KEY_AGREE}
)


@dataclass(frozen=True, slots=True)
class PolicyAssessment:
    """Result of evaluating a single CryptoFinding against policy rules."""

    finding: CryptoFinding
    rule_id: PolicyRuleId
    risk: RiskLevel
    quantum_status: str
    message: str
    recommendation: str
    suppressed: bool = False
    suppression_reason: str | None = None

    def violates(self, threshold: RiskLevel | None) -> bool:
        return (
            threshold is not None
            and not self.suppressed
            and RISK_RANK[self.risk] >= RISK_RANK[threshold]
        )


@dataclass(frozen=True, slots=True)
class GateResult:
    """Failures from the enabled checks, shared by the CLI and JUnit."""

    violations: frozenset[PolicyAssessment]
    expired_suppressions: Sequence[SuppressionRule] = ()
    regressions: Sequence[str] = ()
    schema_errors: Sequence[str] = ()
    scan_errors: Sequence[str] = ()


def _is_broken_algorithm(finding: CryptoFinding) -> bool:
    upper = finding.name.upper()
    if any(tok in upper for tok in _BROKEN_NAME_TOKENS):
        return True
    return (
        finding.classical_security_level is not None
        and finding.classical_security_level < _MIN_CLASSICAL_BITS
    )


def _evaluate_critical_protocol(
    finding: CryptoFinding, props: dict[str, str]
) -> PolicyAssessment | None:
    if props.get("cbom:zos:plaintext-protocol") == "true":
        return PolicyAssessment(
            finding=finding,
            rule_id=PolicyRuleId.DEPRECATED_PROTOCOL,
            risk=RiskLevel.CRITICAL,
            quantum_status="broken",
            message=f"Plaintext / unencrypted transport protocol '{finding.name}'.",
            recommendation=(
                "Enable TLS 1.3 (or TLS 1.2) via AT-TLS, System SSL, or CICS/IMS "
                "SSL configuration."
            ),
        )

    if (
        finding.asset_type is AssetType.PROTOCOL
        and finding.protocol_version in _DEPRECATED_TLS_VERSIONS
    ):
        return PolicyAssessment(
            finding=finding,
            rule_id=PolicyRuleId.DEPRECATED_PROTOCOL,
            risk=RiskLevel.CRITICAL,
            quantum_status="broken",
            message=(
                f"Deprecated SSL/TLS protocol version '{finding.protocol_version}' "
                f"referenced by {finding.name}."
            ),
            recommendation="Upgrade TLS configuration to TLS 1.3 (or TLS 1.2).",
        )

    weak_suites = [cs.name for cs in finding.cipher_suites if cs.weak]
    if finding.asset_type is AssetType.PROTOCOL and weak_suites:
        return PolicyAssessment(
            finding=finding,
            rule_id=PolicyRuleId.WEAK_ALGORITHM,
            risk=RiskLevel.CRITICAL,
            quantum_status="broken",
            message=(
                f"Weak TLS/SSL cipher suites ({', '.join(weak_suites)}) "
                f"configured by {finding.name}."
            ),
            recommendation=(
                "Restrict cipher specs to TLS 1.3 or ECDHE-AEAD suites "
                "(e.g. 1301, 1302, C02F, C030)."
            ),
        )
    return None


def _evaluate_critical(finding: CryptoFinding) -> PolicyAssessment | None:
    props = dict(finding.properties)

    if (
        props.get("cbom:zos:hardcoded") == "true"
        or props.get("cbom:hlasm:hardcoded") == "true"
    ):
        return PolicyAssessment(
            finding=finding,
            rule_id=PolicyRuleId.HARDCODED_MATERIAL,
            risk=RiskLevel.CRITICAL,
            quantum_status="review-required",
            message=f"Hardcoded crypto material '{finding.name}' detected in source.",
            recommendation=(
                "Move key/IV/password material out of source code into ICSF "
                "CKDS/PKDS or RACF keyrings."
            ),
        )

    proto_assessment = _evaluate_critical_protocol(finding, props)
    if proto_assessment is not None:
        return proto_assessment

    if finding.asset_type is AssetType.ALGORITHM and _is_broken_algorithm(finding):
        return PolicyAssessment(
            finding=finding,
            rule_id=PolicyRuleId.WEAK_ALGORITHM,
            risk=RiskLevel.CRITICAL,
            quantum_status="broken",
            message=f"Deprecated or weak cryptographic algorithm '{finding.name}'.",
            recommendation="Migrate to AES-256-GCM/CBC, SHA-256/SHA-512, or SHA-3.",
        )

    if finding.mode is CipherMode.ECB and not finding.unresolved:
        return PolicyAssessment(
            finding=finding,
            rule_id=PolicyRuleId.INSECURE_MODE,
            risk=RiskLevel.CRITICAL,
            quantum_status="review-required",
            message=f"Block cipher '{finding.name}' uses insecure ECB mode.",
            recommendation="Replace ECB with authenticated encryption (AES-256-GCM).",
        )

    return None


def _apply_policy_config(
    assessment: PolicyAssessment,
    config: PolicyConfig | None,
    today: date | None,
) -> PolicyAssessment:
    if config is None:
        return assessment

    overrides = config.override_map()
    if assessment.rule_id in overrides:
        assessment = replace(assessment, risk=overrides[assessment.rule_id])

    for supp in config.suppressions:
        if supp.matches(assessment.finding, assessment.rule_id, today=today):
            return replace(
                assessment,
                suppressed=True,
                suppression_reason=supp.reason,
            )
    return assessment


def _evaluate_base(finding: CryptoFinding) -> PolicyAssessment:
    critical = _evaluate_critical(finding)
    if critical is not None:
        return critical

    if (
        finding.asset_type is AssetType.ALGORITHM
        and finding.nist_quantum_security_level == 0
        and (finding.primitive in _ASYMMETRIC_PRIMITIVES or finding.curve is not None)
    ):
        return PolicyAssessment(
            finding=finding,
            rule_id=PolicyRuleId.QUANTUM_VULNERABLE,
            risk=RiskLevel.HIGH,
            quantum_status="quantum-vulnerable",
            message=(
                f"Quantum-vulnerable asymmetric algorithm '{finding.name}' "
                "(NIST quantum security level 0)."
            ),
            recommendation=(
                "Plan migration to NIST PQC algorithms (ML-KEM / ML-DSA) via ICSF."
            ),
        )

    if finding.unresolved:
        return PolicyAssessment(
            finding=finding,
            rule_id=PolicyRuleId.UNRESOLVED_SITE,
            risk=RiskLevel.MEDIUM,
            quantum_status="review-required",
            message=(
                f"Unresolved cryptographic call site '{finding.name}' "
                "(dynamic parameter or untraced rule array)."
            ),
            recommendation=(
                "Inspect calling context or supply copybook/include paths (-I) to "
                "resolve the exact algorithm."
            ),
        )

    q_status = (
        "quantum-safe"
        if (finding.nist_quantum_security_level or 0) >= 1
        else "review-required"
    )
    return PolicyAssessment(
        finding=finding,
        rule_id=PolicyRuleId.APPROVED,
        risk=RiskLevel.LOW,
        quantum_status=q_status,
        message=f"Cryptographic asset '{finding.name}' meets baseline policy.",
        recommendation="No immediate remediation required.",
    )


def evaluate_finding(
    finding: CryptoFinding,
    *,
    config: PolicyConfig | None = None,
    today: date | None = None,
) -> PolicyAssessment:
    """Evaluate a cryptographic finding for classical risk and PQC readiness."""
    return _apply_policy_config(_evaluate_base(finding), config, today)


def evaluate_findings(
    findings: Iterable[CryptoFinding],
    *,
    config: PolicyConfig | None = None,
    today: date | None = None,
) -> list[PolicyAssessment]:
    """Evaluate a sequence of findings against the policy engine."""
    return [evaluate_finding(f, config=config, today=today) for f in findings]


def exceeds_threshold(
    assessments: Iterable[PolicyAssessment], threshold: RiskLevel
) -> bool:
    """Return True if any non-suppressed assessment has risk >= *threshold*."""
    return any(item.violates(threshold) for item in assessments)


def find_expired_suppressions(
    config: PolicyConfig | None,
    *,
    today: date | None = None,
) -> list[SuppressionRule]:
    """Return all suppression rules in *config* whose expiry date has passed."""
    if config is None:
        return []
    return [supp for supp in config.suppressions if not supp.is_active(today)]


__all__ = [
    "RISK_RANK",
    "PolicyAssessment",
    "PolicyRuleId",
    "RiskLevel",
    "evaluate_finding",
    "evaluate_findings",
    "exceeds_threshold",
    "find_expired_suppressions",
]
