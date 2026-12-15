"""Domain models for HLASM crypto scanning, backed by cbom-core."""

from dataclasses import dataclass

from cbom_core.models import (
    AssetType,
    CipherMode,
    CipherSuiteSpec,
    CryptoFinding,
    CryptoPrimitive,
    ExecutionEnvironment,
    MaterialType,
    ParseDiagnostic,
)


@dataclass(frozen=True, slots=True)
class LogicalLine:
    text: str
    start_line: int
    end_line: int


__all__ = [
    "AssetType",
    "CipherMode",
    "CipherSuiteSpec",
    "CryptoFinding",
    "CryptoPrimitive",
    "ExecutionEnvironment",
    "LogicalLine",
    "MaterialType",
    "ParseDiagnostic",
]
