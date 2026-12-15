"""TOML configuration for custom site macros, policy overrides, and suppressions."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from datetime import UTC, date, datetime
from fnmatch import fnmatchcase
from pathlib import Path
from typing import cast

from .models import (
    AssetType,
    CipherMode,
    CryptoFinding,
    CryptoPrimitive,
    ExecutionEnvironment,
    MaterialType,
)
from .policy import PolicyRuleId, RiskLevel


@dataclass(frozen=True, slots=True)
class CustomMacroRule:
    """Site-specific HLASM macro opcode mapped to a cryptographic asset."""

    opcode: str
    name: str
    asset_type: AssetType = AssetType.ALGORITHM
    primitive: CryptoPrimitive | None = CryptoPrimitive.OTHER
    mode: CipherMode | None = None
    parameter_set_id: str | None = None
    curve: str | None = None
    oid: str | None = None
    classical_security_level: int | None = None
    nist_quantum_security_level: int | None = None
    crypto_functions: tuple[str, ...] = ()
    execution_environment: ExecutionEnvironment | None = None
    protocol_version: str | None = None
    material_type: MaterialType | None = None


@dataclass(frozen=True, slots=True)
class SuppressionRule:
    """Audited, optionally time-bounded policy suppression rule."""

    reason: str
    asset: str | None = None
    csect: str | None = None
    file: str | None = None
    rule_id: PolicyRuleId | None = None
    expires: date | None = None

    def is_active(self, today: date | None = None) -> bool:
        """Return True if this suppression has not expired."""
        if self.expires is None:
            return True
        current = today if today is not None else datetime.now(UTC).date()
        return current <= self.expires

    def matches(
        self,
        finding: CryptoFinding,
        rule_id: PolicyRuleId,
        *,
        today: date | None = None,
    ) -> bool:
        """Return True if this active suppression matches *finding* and *rule_id*."""
        if not self.is_active(today):
            return False
        if self.rule_id is not None and rule_id is not self.rule_id:
            return False
        if self.asset is not None and not fnmatchcase(
            finding.name.upper(), self.asset.upper()
        ):
            return False
        if self.csect is not None and (
            finding.csect is None
            or not fnmatchcase(finding.csect.upper(), self.csect.upper())
        ):
            return False
        if self.file is not None:
            file_str = finding.file_path
            if not (
                fnmatchcase(file_str, self.file)
                or fnmatchcase(Path(file_str).name, self.file)
            ):
                return False
        return True


@dataclass(frozen=True, slots=True)
class PolicyConfig:
    """Parsed cbom-hlasm TOML configuration."""

    custom_macros: tuple[CustomMacroRule, ...] = ()
    rule_overrides: tuple[tuple[PolicyRuleId, RiskLevel], ...] = ()
    suppressions: tuple[SuppressionRule, ...] = ()

    def custom_macro_map(self) -> dict[str, CustomMacroRule]:
        """Return an opcode -> CustomMacroRule lookup dictionary."""
        return {rule.opcode: rule for rule in self.custom_macros}

    def override_map(self) -> dict[PolicyRuleId, RiskLevel]:
        """Return a PolicyRuleId -> RiskLevel lookup dictionary."""
        return dict(self.rule_overrides)


def _require_str(entry: dict[str, object], key: str, ctx: str) -> str:
    val = entry.get(key)
    if not isinstance(val, str) or not val.strip():
        msg = f"{ctx}: '{key}' must be a non-empty string"
        raise ValueError(msg)
    return val.strip()


def _optional_str(entry: dict[str, object], key: str, ctx: str) -> str | None:
    val = entry.get(key)
    if val is None:
        return None
    if not isinstance(val, str):
        msg = f"{ctx}: '{key}' must be a string"
        raise TypeError(msg)
    stripped = val.strip()
    return stripped or None


def _optional_int(entry: dict[str, object], key: str, ctx: str) -> int | None:
    val = entry.get(key)
    if val is None:
        return None
    if isinstance(val, bool) or not isinstance(val, int):
        msg = f"{ctx}: '{key}' must be an integer"
        raise TypeError(msg)
    return val


def _optional_str_tuple(
    entry: dict[str, object], key: str, ctx: str
) -> tuple[str, ...]:
    val = entry.get(key)
    if val is None:
        return ()
    if not isinstance(val, list) or not all(isinstance(item, str) for item in val):
        msg = f"{ctx}: '{key}' must be a list of strings"
        raise TypeError(msg)
    return tuple(item.strip() for item in val if item.strip())


def _parse_custom_macro(raw: object, idx: int) -> CustomMacroRule:
    ctx = f"custom_macros[{idx}]"
    if not isinstance(raw, dict):
        msg = f"{ctx}: expected a table"
        raise TypeError(msg)
    entry = cast("dict[str, object]", raw)
    opcode = _require_str(entry, "opcode", ctx).upper()
    name = _require_str(entry, "name", ctx)

    asset_raw = _optional_str(entry, "asset_type", ctx)
    asset_type = AssetType(asset_raw) if asset_raw else AssetType.ALGORITHM

    prim_raw = _optional_str(entry, "primitive", ctx)
    primitive: CryptoPrimitive | None
    if prim_raw is not None:
        primitive = CryptoPrimitive(prim_raw)
    elif asset_type is AssetType.ALGORITHM:
        primitive = CryptoPrimitive.OTHER
    else:
        primitive = None

    mode_raw = _optional_str(entry, "mode", ctx)
    env_raw = _optional_str(entry, "execution_environment", ctx)
    mat_raw = _optional_str(entry, "material_type", ctx)

    return CustomMacroRule(
        opcode=opcode,
        name=name,
        asset_type=asset_type,
        primitive=primitive,
        mode=CipherMode(mode_raw) if mode_raw else None,
        parameter_set_id=_optional_str(entry, "parameter_set_id", ctx),
        curve=_optional_str(entry, "curve", ctx),
        oid=_optional_str(entry, "oid", ctx),
        classical_security_level=_optional_int(entry, "classical_security_level", ctx),
        nist_quantum_security_level=_optional_int(
            entry, "nist_quantum_security_level", ctx
        ),
        crypto_functions=_optional_str_tuple(entry, "crypto_functions", ctx),
        execution_environment=ExecutionEnvironment(env_raw) if env_raw else None,
        protocol_version=_optional_str(entry, "protocol_version", ctx),
        material_type=MaterialType(mat_raw) if mat_raw else None,
    )


def _parse_expires(entry: dict[str, object], ctx: str) -> date | None:
    raw = entry.get("expires")
    if raw is None:
        return None
    if isinstance(raw, date) and not isinstance(raw, datetime):
        return raw
    if isinstance(raw, str):
        return date.fromisoformat(raw.strip())
    msg = f"{ctx}: 'expires' must be a YYYY-MM-DD date"
    raise ValueError(msg)


def _parse_suppression(raw: object, idx: int) -> SuppressionRule:
    ctx = f"suppressions[{idx}]"
    if not isinstance(raw, dict):
        msg = f"{ctx}: expected a table"
        raise TypeError(msg)
    entry = cast("dict[str, object]", raw)
    reason = _require_str(entry, "reason", ctx)
    asset = _optional_str(entry, "asset", ctx)
    csect = _optional_str(entry, "csect", ctx)
    file_pat = _optional_str(entry, "file", ctx)
    rule_raw = _optional_str(entry, "rule_id", ctx)
    rule_id = PolicyRuleId(rule_raw) if rule_raw else None
    expires = _parse_expires(entry, ctx)

    if asset is None and csect is None and file_pat is None and rule_id is None:
        msg = f"{ctx}: must specify at least one of asset, csect, file, or rule_id"
        raise ValueError(msg)

    return SuppressionRule(
        reason=reason,
        asset=asset,
        csect=csect,
        file=file_pat,
        rule_id=rule_id,
        expires=expires,
    )


def _parse_overrides(raw_policy: object) -> tuple[tuple[PolicyRuleId, RiskLevel], ...]:
    if raw_policy is None:
        return ()
    if not isinstance(raw_policy, dict):
        msg = "policy: expected a table"
        raise TypeError(msg)
    policy_tbl = cast("dict[str, object]", raw_policy)
    raw_overrides = policy_tbl.get("overrides")
    if raw_overrides is None:
        return ()
    if not isinstance(raw_overrides, dict):
        msg = "policy.overrides: expected a table"
        raise TypeError(msg)
    pairs: list[tuple[PolicyRuleId, RiskLevel]] = []
    for k, v in raw_overrides.items():
        if not isinstance(k, str) or not isinstance(v, str):
            msg = "policy.overrides: keys and values must be strings"
            raise TypeError(msg)
        pairs.append((PolicyRuleId(k.strip()), RiskLevel(v.strip().lower())))
    return tuple(pairs)


def loads_policy_config(text: str) -> PolicyConfig:
    """Parse a cbom-hlasm TOML configuration string into a PolicyConfig."""
    data = tomllib.loads(text)

    raw_macros = data.get("custom_macros", [])
    if not isinstance(raw_macros, list):
        msg = "custom_macros: expected an array of tables"
        raise TypeError(msg)
    macros = tuple(
        _parse_custom_macro(item, idx) for idx, item in enumerate(raw_macros)
    )

    raw_suppressions = data.get("suppressions", [])
    if not isinstance(raw_suppressions, list):
        msg = "suppressions: expected an array of tables"
        raise TypeError(msg)
    suppressions = tuple(
        _parse_suppression(item, idx) for idx, item in enumerate(raw_suppressions)
    )

    overrides = _parse_overrides(data.get("policy"))
    return PolicyConfig(
        custom_macros=macros,
        rule_overrides=overrides,
        suppressions=suppressions,
    )


def load_policy_config(path: Path) -> PolicyConfig:
    """Load and parse a cbom-hlasm TOML configuration file."""
    return loads_policy_config(path.read_text(encoding="utf-8"))


__all__ = [
    "CustomMacroRule",
    "PolicyConfig",
    "SuppressionRule",
    "load_policy_config",
    "loads_policy_config",
]
