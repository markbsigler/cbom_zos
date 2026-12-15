"""TOML configuration for cbom-zos application manifests, custom macros, and policy."""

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
class AppSettings:
    """Optional [app] metadata from cbom-zos.toml."""

    name: str | None = None
    version: str | None = None
    baseline_cbom: str | None = None


@dataclass(frozen=True, slots=True)
class ScanOverrideRule:
    """Per-glob scanner/encoding/format override from [[scan.overrides]]."""

    glob: str
    encoding: str | None = None
    source_format: str | None = None
    scanner: str | None = None

    def matches(self, path: Path) -> bool:
        path_str = path.as_posix()
        return fnmatchcase(path_str, self.glob) or fnmatchcase(path.name, self.glob)


@dataclass(frozen=True, slots=True)
class ScanSettings:
    """Declarative [scan] configuration from cbom-zos.toml."""

    targets: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    include_paths: tuple[str, ...] = ()
    scanners: tuple[str, ...] = ()
    include_extensionless: bool = False
    jobs: int | None = None
    encoding: str | None = None
    source_format: str | None = None
    overrides: tuple[ScanOverrideRule, ...] = ()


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
    unit: str | None = None
    language: str | None = None
    file: str | None = None
    rule_id: PolicyRuleId | None = None
    expires: date | None = None

    def is_active(self, today: date | None = None) -> bool:
        """Return True if this suppression has not expired."""
        if self.expires is None:
            return True
        current = today if today is not None else datetime.now(UTC).date()
        return current <= self.expires

    def _matches_unit(self, finding: CryptoFinding) -> bool:
        unit_selector = self.unit or self.csect
        if unit_selector is None:
            return True
        actual_unit = finding.effective_unit_name
        return actual_unit is not None and fnmatchcase(
            actual_unit.upper(), unit_selector.upper()
        )

    def _matches_file(self, finding: CryptoFinding) -> bool:
        if self.file is None:
            return True
        file_str = finding.file_path
        return fnmatchcase(file_str, self.file) or fnmatchcase(
            Path(file_str).name, self.file
        )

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
        if self.language is not None and not fnmatchcase(
            finding.language.lower(), self.language.lower()
        ):
            return False
        if self.asset is not None and not fnmatchcase(
            finding.name.upper(), self.asset.upper()
        ):
            return False
        return self._matches_unit(finding) and self._matches_file(finding)


@dataclass(frozen=True, slots=True)
class PolicyConfig:
    """Parsed cbom-zos / cbom-hlasm TOML configuration."""

    custom_macros: tuple[CustomMacroRule, ...] = ()
    rule_overrides: tuple[tuple[PolicyRuleId, RiskLevel], ...] = ()
    suppressions: tuple[SuppressionRule, ...] = ()
    app: AppSettings = AppSettings()
    scan: ScanSettings = ScanSettings()
    fail_on: RiskLevel | None = None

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


def _optional_bool(entry: dict[str, object], key: str, ctx: str) -> bool:
    val = entry.get(key)
    if val is None:
        return False
    if not isinstance(val, bool):
        msg = f"{ctx}: '{key}' must be a boolean"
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
    unit = _optional_str(entry, "unit", ctx)
    language = _optional_str(entry, "language", ctx)
    file_pat = _optional_str(entry, "file", ctx)
    rule_raw = _optional_str(entry, "rule_id", ctx)
    rule_id = PolicyRuleId(rule_raw) if rule_raw else None
    expires = _parse_expires(entry, ctx)

    if (
        asset is None
        and csect is None
        and unit is None
        and language is None
        and file_pat is None
        and rule_id is None
    ):
        msg = (
            f"{ctx}: must specify at least one of asset, unit, csect, "
            "language, file, or rule_id"
        )
        raise ValueError(msg)

    return SuppressionRule(
        reason=reason,
        asset=asset,
        csect=csect,
        unit=unit,
        language=language,
        file=file_pat,
        rule_id=rule_id,
        expires=expires,
    )


def _parse_policy_fail_on(raw_policy: object) -> RiskLevel | None:
    if raw_policy is None:
        return None
    if not isinstance(raw_policy, dict):
        msg = "policy: expected a table"
        raise TypeError(msg)
    policy_tbl = cast("dict[str, object]", raw_policy)
    raw_fail_on = _optional_str(policy_tbl, "fail_on", "policy")
    if raw_fail_on is None or raw_fail_on.lower() == "none":
        return None
    level = RiskLevel(raw_fail_on.lower())
    if level is RiskLevel.LOW:
        msg = "policy.fail_on: expected one of critical, high, medium, or none"
        raise ValueError(msg)
    return level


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


def _parse_app_settings(raw_app: object) -> AppSettings:
    if raw_app is None:
        return AppSettings()
    if not isinstance(raw_app, dict):
        msg = "app: expected a table"
        raise TypeError(msg)
    entry = cast("dict[str, object]", raw_app)
    return AppSettings(
        name=_optional_str(entry, "name", "app"),
        version=_optional_str(entry, "version", "app"),
        baseline_cbom=_optional_str(entry, "baseline_cbom", "app"),
    )


def _parse_scan_override(raw: object, idx: int) -> ScanOverrideRule:
    ctx = f"scan.overrides[{idx}]"
    if not isinstance(raw, dict):
        msg = f"{ctx}: expected a table"
        raise TypeError(msg)
    entry = cast("dict[str, object]", raw)
    return ScanOverrideRule(
        glob=_require_str(entry, "glob", ctx),
        encoding=_optional_str(entry, "encoding", ctx),
        source_format=_optional_str(entry, "source_format", ctx),
        scanner=_optional_str(entry, "scanner", ctx),
    )


def _parse_scan_settings(raw_scan: object) -> ScanSettings:
    if raw_scan is None:
        return ScanSettings()
    if not isinstance(raw_scan, dict):
        msg = "scan: expected a table"
        raise TypeError(msg)
    entry = cast("dict[str, object]", raw_scan)
    raw_ov = entry.get("overrides", [])
    if not isinstance(raw_ov, list):
        msg = "scan.overrides: expected an array of tables"
        raise TypeError(msg)
    overrides = tuple(
        _parse_scan_override(item, idx) for idx, item in enumerate(raw_ov)
    )
    return ScanSettings(
        targets=_optional_str_tuple(entry, "targets", "scan"),
        exclude=_optional_str_tuple(entry, "exclude", "scan"),
        include_paths=_optional_str_tuple(entry, "include_paths", "scan"),
        scanners=_optional_str_tuple(entry, "scanners", "scan"),
        include_extensionless=_optional_bool(entry, "include_extensionless", "scan"),
        jobs=_optional_int(entry, "jobs", "scan"),
        encoding=_optional_str(entry, "encoding", "scan"),
        source_format=_optional_str(entry, "source_format", "scan"),
        overrides=overrides,
    )


def _collect_custom_macros(data: dict[str, object]) -> tuple[CustomMacroRule, ...]:
    raw_list: list[object] = []
    top_macros = data.get("custom_macros", [])
    if not isinstance(top_macros, list):
        msg = "custom_macros: expected an array of tables"
        raise TypeError(msg)
    raw_list.extend(top_macros)

    raw_plugins = data.get("plugins")
    if raw_plugins is not None:
        if not isinstance(raw_plugins, dict):
            msg = "plugins: expected a table"
            raise TypeError(msg)
        hlasm_tbl = cast("dict[str, object]", raw_plugins).get("hlasm")
        if hlasm_tbl is not None:
            if not isinstance(hlasm_tbl, dict):
                msg = "plugins.hlasm: expected a table"
                raise TypeError(msg)
            plugin_macros = cast("dict[str, object]", hlasm_tbl).get(
                "custom_macros", []
            )
            if not isinstance(plugin_macros, list):
                msg = "plugins.hlasm.custom_macros: expected an array of tables"
                raise TypeError(msg)
            raw_list.extend(plugin_macros)

    return tuple(_parse_custom_macro(item, idx) for idx, item in enumerate(raw_list))


def loads_policy_config(text: str) -> PolicyConfig:
    """Parse a cbom-zos / cbom-hlasm TOML configuration string."""
    data = tomllib.loads(text)
    macros = _collect_custom_macros(data)

    raw_suppressions = data.get("suppressions", [])
    if not isinstance(raw_suppressions, list):
        msg = "suppressions: expected an array of tables"
        raise TypeError(msg)
    suppressions = tuple(
        _parse_suppression(item, idx) for idx, item in enumerate(raw_suppressions)
    )

    return PolicyConfig(
        custom_macros=macros,
        rule_overrides=_parse_overrides(data.get("policy")),
        suppressions=suppressions,
        app=_parse_app_settings(data.get("app")),
        scan=_parse_scan_settings(data.get("scan")),
        fail_on=_parse_policy_fail_on(data.get("policy")),
    )


def load_policy_config(path: Path) -> PolicyConfig:
    """Load and parse a cbom-zos / cbom-hlasm TOML configuration file."""
    return loads_policy_config(path.read_text(encoding="utf-8"))


__all__ = [
    "AppSettings",
    "CustomMacroRule",
    "PolicyConfig",
    "ScanOverrideRule",
    "ScanSettings",
    "SuppressionRule",
    "load_policy_config",
    "loads_policy_config",
]
