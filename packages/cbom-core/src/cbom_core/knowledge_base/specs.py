"""Specification dataclasses shared by the z/OS cryptographic catalogs."""

from __future__ import annotations

from dataclasses import dataclass

from ..models import (
    AssetType,
    CipherMode,
    CryptoPrimitive,
    ExecutionEnvironment,
    MaterialType,
)


@dataclass(frozen=True, slots=True)
class CpacfSpec:
    variant: str
    primitive: CryptoPrimitive
    mode: CipherMode | None
    functions: tuple[str, ...]
    supports_decrypt_modifier: bool = False
    parameter_set_id: str | None = None
    curve: str | None = None
    oid: str | None = None
    classical_security_level: int | None = None
    nist_quantum_security_level: int | None = None
    extra_properties: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True, slots=True)
class IcsfServiceSpec:
    name: str
    primitive: CryptoPrimitive
    functions: tuple[str, ...]
    api_family: str = "cca"
    addressing_mode: str = "31-bit"
    execution_environment: ExecutionEnvironment = ExecutionEnvironment.HARDWARE
    nist_quantum_security_level: int | None = None


@dataclass(frozen=True, slots=True)
class RacfServiceSpec:
    name: str
    material_type: MaterialType
    service_kind: str


@dataclass(frozen=True, slots=True)
class GskProtocolSpec:
    name: str
    asset_type: AssetType
    category: str
    protocol_version: str | None = None
    primitive: CryptoPrimitive | None = None
    functions: tuple[str, ...] = ()
