"""Shared immutable domain models for multi-language z/OS CBOM scanning."""

from dataclasses import dataclass
from enum import StrEnum


class AssetType(StrEnum):
    ALGORITHM = "algorithm"
    CERTIFICATE = "certificate"
    RELATED_CRYPTO_MATERIAL = "related-crypto-material"
    PROTOCOL = "protocol"


class CryptoPrimitive(StrEnum):
    AE = "ae"
    BLOCK_CIPHER = "block-cipher"
    COMBINER = "combiner"
    DRBG = "drbg"
    HASH = "hash"
    KDF = "kdf"
    KEM = "kem"
    KEY_AGREE = "key-agree"
    MAC = "mac"
    PKE = "pke"
    SIGNATURE = "signature"
    STREAM_CIPHER = "stream-cipher"
    XOF = "xof"
    OTHER = "other"
    UNKNOWN = "unknown"


class CipherMode(StrEnum):
    CBC = "cbc"
    CCM = "ccm"
    CFB = "cfb"
    CTR = "ctr"
    ECB = "ecb"
    GCM = "gcm"
    OFB = "ofb"
    OTHER = "other"
    UNKNOWN = "unknown"


class ExecutionEnvironment(StrEnum):
    SOFTWARE_PLAIN_RAM = "software-plain-ram"
    SOFTWARE_ENCRYPTED_RAM = "software-encrypted-ram"
    SOFTWARE_TEE = "software-tee"
    HARDWARE = "hardware"
    OTHER = "other"
    UNKNOWN = "unknown"


class MaterialType(StrEnum):
    PRIVATE_KEY = "private-key"
    PUBLIC_KEY = "public-key"
    SECRET_KEY = "secret-key"  # noqa: S105
    KEY = "key"
    INITIALIZATION_VECTOR = "initialization-vector"
    NONCE = "nonce"
    SEED = "seed"
    SALT = "salt"
    PASSWORD = "password"  # noqa: S105
    CREDENTIAL = "credential"
    TOKEN = "token"  # noqa: S105
    OTHER = "other"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class LogicalLine:
    text: str
    start_line: int
    end_line: int


@dataclass(frozen=True, slots=True)
class ParseDiagnostic:
    """Structured lexer/parser syntax diagnostic mapped to original source lines."""

    file_path: str
    line: int
    column: int
    message: str


@dataclass(frozen=True, slots=True)
class CipherSuiteSpec:
    """TLS/SSL cipher suite metadata for CycloneDX protocolProperties.cipherSuites."""

    name: str
    identifiers: tuple[str, ...]
    weak: bool = False


@dataclass(frozen=True, slots=True)
class EmbeddedBlock:
    """Embedded subsystem block (e.g. EXEC SQL, EXEC CICS, EXEC DLI, SYSIN)."""

    block_kind: str
    text: str
    file_path: str
    start_line: int
    end_line: int
    unit_name: str | None = None
    unit_type: str | None = None
    host_language: str = ""


@dataclass(frozen=True, slots=True)
class CryptoFinding:
    asset_type: AssetType
    name: str
    primitive: CryptoPrimitive | None = None
    parameter_set_id: str | None = None
    mode: CipherMode | None = None
    curve: str | None = None
    padding: str | None = None
    execution_environment: ExecutionEnvironment | None = None
    classical_security_level: int | None = None
    nist_quantum_security_level: int | None = None
    oid: str | None = None
    crypto_functions: tuple[str, ...] = ()
    material_type: MaterialType | None = None
    material_size_bits: int | None = None
    material_id: str | None = None
    material_state: str | None = None
    secured_by_mechanism: str | None = None
    protocol_type: str | None = None
    protocol_version: str | None = None
    cipher_suites: tuple[CipherSuiteSpec, ...] = ()
    csect: str | None = None
    unit_name: str | None = None
    unit_type: str | None = None
    language: str = "hlasm"
    unresolved: bool = False
    properties: tuple[tuple[str, str], ...] = ()
    file_path: str = ""
    line_numbers: tuple[int, ...] = ()
    symbols: tuple[str, ...] = ()
    context_snippet: str = ""

    @property
    def effective_unit_name(self) -> str | None:
        """Return canonical program/subsystem unit name (falling back to csect)."""
        return self.unit_name or self.csect

    @property
    def effective_unit_type(self) -> str:
        """Return canonical unit type (e.g. csect, cobol-program, jcl-step)."""
        if self.unit_type:
            return self.unit_type
        if self.csect:
            return "csect"
        return "module"
