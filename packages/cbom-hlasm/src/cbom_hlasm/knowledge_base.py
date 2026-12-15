"""Static cryptographic knowledge base for IBM z/OS CPACF, ICSF, RACF, and SSL."""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from .models import (
    AssetType,
    CipherMode,
    CipherSuiteSpec,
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


_ENC_DEC: Final = ("encrypt", "decrypt")
_DIGEST: Final = ("digest",)
_PROTECTED_PROP: Final = (("cbom:hlasm:key-protection", "protected"),)
_XTS_PROP: Final = (("cbom:hlasm:mode", "xts"),)
_XTS_PROTECTED_PROPS: Final = (
    ("cbom:hlasm:mode", "xts"),
    ("cbom:hlasm:key-protection", "protected"),
)


def _block_cipher_table(
    mode: CipherMode,
    *,
    suffix: str,
    oids: Mapping[str, str] | None = None,
) -> dict[int, CpacfSpec]:
    """Build standard clear + protected CPACF block-cipher function code entries."""
    oid_map = oids or {}
    des_oid = oid_map.get("des")
    tdes_oid = oid_map.get("tdes")
    aes128_oid = oid_map.get("aes128")
    aes192_oid = oid_map.get("aes192")
    aes256_oid = oid_map.get("aes256")
    entries: dict[int, CpacfSpec] = {
        1: CpacfSpec(
            f"DEA{suffix}",
            CryptoPrimitive.BLOCK_CIPHER,
            mode,
            _ENC_DEC,
            supports_decrypt_modifier=True,
            parameter_set_id="56",
            oid=des_oid,
            classical_security_level=56,
            nist_quantum_security_level=0,
        ),
        2: CpacfSpec(
            f"TDEA-128{suffix}",
            CryptoPrimitive.BLOCK_CIPHER,
            mode,
            _ENC_DEC,
            supports_decrypt_modifier=True,
            parameter_set_id="112",
            classical_security_level=112,
            nist_quantum_security_level=0,
        ),
        3: CpacfSpec(
            f"TDEA-192{suffix}",
            CryptoPrimitive.BLOCK_CIPHER,
            mode,
            _ENC_DEC,
            supports_decrypt_modifier=True,
            parameter_set_id="168",
            oid=tdes_oid,
            classical_security_level=112,
            nist_quantum_security_level=0,
        ),
        18: CpacfSpec(
            f"AES-128{suffix}",
            CryptoPrimitive.BLOCK_CIPHER,
            mode,
            _ENC_DEC,
            supports_decrypt_modifier=True,
            parameter_set_id="128",
            oid=aes128_oid,
            classical_security_level=128,
            nist_quantum_security_level=1,
        ),
        19: CpacfSpec(
            f"AES-192{suffix}",
            CryptoPrimitive.BLOCK_CIPHER,
            mode,
            _ENC_DEC,
            supports_decrypt_modifier=True,
            parameter_set_id="192",
            oid=aes192_oid,
            classical_security_level=192,
            nist_quantum_security_level=3,
        ),
        20: CpacfSpec(
            f"AES-256{suffix}",
            CryptoPrimitive.BLOCK_CIPHER,
            mode,
            _ENC_DEC,
            supports_decrypt_modifier=True,
            parameter_set_id="256",
            oid=aes256_oid,
            classical_security_level=256,
            nist_quantum_security_level=5,
        ),
        9: CpacfSpec(
            f"DEA{suffix}",
            CryptoPrimitive.BLOCK_CIPHER,
            mode,
            _ENC_DEC,
            supports_decrypt_modifier=True,
            parameter_set_id="56",
            oid=des_oid,
            classical_security_level=56,
            nist_quantum_security_level=0,
            extra_properties=_PROTECTED_PROP,
        ),
        10: CpacfSpec(
            f"TDEA-128{suffix}",
            CryptoPrimitive.BLOCK_CIPHER,
            mode,
            _ENC_DEC,
            supports_decrypt_modifier=True,
            parameter_set_id="112",
            classical_security_level=112,
            nist_quantum_security_level=0,
            extra_properties=_PROTECTED_PROP,
        ),
        11: CpacfSpec(
            f"TDEA-192{suffix}",
            CryptoPrimitive.BLOCK_CIPHER,
            mode,
            _ENC_DEC,
            supports_decrypt_modifier=True,
            parameter_set_id="168",
            oid=tdes_oid,
            classical_security_level=112,
            nist_quantum_security_level=0,
            extra_properties=_PROTECTED_PROP,
        ),
        26: CpacfSpec(
            f"AES-128{suffix}",
            CryptoPrimitive.BLOCK_CIPHER,
            mode,
            _ENC_DEC,
            supports_decrypt_modifier=True,
            parameter_set_id="128",
            oid=aes128_oid,
            classical_security_level=128,
            nist_quantum_security_level=1,
            extra_properties=_PROTECTED_PROP,
        ),
        27: CpacfSpec(
            f"AES-192{suffix}",
            CryptoPrimitive.BLOCK_CIPHER,
            mode,
            _ENC_DEC,
            supports_decrypt_modifier=True,
            parameter_set_id="192",
            oid=aes192_oid,
            classical_security_level=192,
            nist_quantum_security_level=3,
            extra_properties=_PROTECTED_PROP,
        ),
        28: CpacfSpec(
            f"AES-256{suffix}",
            CryptoPrimitive.BLOCK_CIPHER,
            mode,
            _ENC_DEC,
            supports_decrypt_modifier=True,
            parameter_set_id="256",
            oid=aes256_oid,
            classical_security_level=256,
            nist_quantum_security_level=5,
            extra_properties=_PROTECTED_PROP,
        ),
    }
    return entries


_SHA_CODES: Final[dict[int, CpacfSpec]] = {
    1: CpacfSpec(
        "SHA-1",
        CryptoPrimitive.HASH,
        None,
        _DIGEST,
        parameter_set_id="160",
        oid="1.3.14.3.2.26",
        classical_security_level=80,
        nist_quantum_security_level=0,
    ),
    2: CpacfSpec(
        "SHA-256",
        CryptoPrimitive.HASH,
        None,
        _DIGEST,
        parameter_set_id="256",
        oid="2.16.840.1.101.3.4.2.1",
        classical_security_level=128,
        nist_quantum_security_level=2,
    ),
    3: CpacfSpec(
        "SHA-512",
        CryptoPrimitive.HASH,
        None,
        _DIGEST,
        parameter_set_id="512",
        oid="2.16.840.1.101.3.4.2.3",
        classical_security_level=256,
        nist_quantum_security_level=5,
    ),
    32: CpacfSpec(
        "SHA3-224",
        CryptoPrimitive.HASH,
        None,
        _DIGEST,
        parameter_set_id="224",
        oid="2.16.840.1.101.3.4.2.7",
        classical_security_level=112,
        nist_quantum_security_level=1,
    ),
    33: CpacfSpec(
        "SHA3-256",
        CryptoPrimitive.HASH,
        None,
        _DIGEST,
        parameter_set_id="256",
        oid="2.16.840.1.101.3.4.2.8",
        classical_security_level=128,
        nist_quantum_security_level=2,
    ),
    34: CpacfSpec(
        "SHA3-384",
        CryptoPrimitive.HASH,
        None,
        _DIGEST,
        parameter_set_id="384",
        oid="2.16.840.1.101.3.4.2.9",
        classical_security_level=192,
        nist_quantum_security_level=4,
    ),
    35: CpacfSpec(
        "SHA3-512",
        CryptoPrimitive.HASH,
        None,
        _DIGEST,
        parameter_set_id="512",
        oid="2.16.840.1.101.3.4.2.10",
        classical_security_level=256,
        nist_quantum_security_level=5,
    ),
    36: CpacfSpec(
        "SHAKE-128",
        CryptoPrimitive.XOF,
        None,
        _DIGEST,
        parameter_set_id="128",
        oid="2.16.840.1.101.3.4.2.11",
        classical_security_level=128,
        nist_quantum_security_level=1,
    ),
    37: CpacfSpec(
        "SHAKE-256",
        CryptoPrimitive.XOF,
        None,
        _DIGEST,
        parameter_set_id="256",
        oid="2.16.840.1.101.3.4.2.12",
        classical_security_level=256,
        nist_quantum_security_level=5,
    ),
}

# CPACF R0 function code -> CpacfSpec (z/Architecture PoO, MSA through MSA11)
CPACF_FUNCTION_CODES: Final[Mapping[str, Mapping[int, CpacfSpec]]] = MappingProxyType(
    {
        "KM": MappingProxyType(
            _block_cipher_table(
                CipherMode.ECB,
                suffix="",
                oids={
                    "des": "1.3.14.3.2.6",
                    "aes128": "2.16.840.1.101.3.4.1.1",
                    "aes192": "2.16.840.1.101.3.4.1.21",
                    "aes256": "2.16.840.1.101.3.4.1.41",
                },
            )
            | {
                50: CpacfSpec(
                    "AES-128-XTS",
                    CryptoPrimitive.BLOCK_CIPHER,
                    CipherMode.OTHER,
                    _ENC_DEC,
                    supports_decrypt_modifier=True,
                    parameter_set_id="128",
                    classical_security_level=128,
                    nist_quantum_security_level=1,
                    extra_properties=_XTS_PROP,
                ),
                52: CpacfSpec(
                    "AES-256-XTS",
                    CryptoPrimitive.BLOCK_CIPHER,
                    CipherMode.OTHER,
                    _ENC_DEC,
                    supports_decrypt_modifier=True,
                    parameter_set_id="256",
                    classical_security_level=256,
                    nist_quantum_security_level=5,
                    extra_properties=_XTS_PROP,
                ),
                58: CpacfSpec(
                    "AES-128-XTS",
                    CryptoPrimitive.BLOCK_CIPHER,
                    CipherMode.OTHER,
                    _ENC_DEC,
                    supports_decrypt_modifier=True,
                    parameter_set_id="128",
                    classical_security_level=128,
                    nist_quantum_security_level=1,
                    extra_properties=_XTS_PROTECTED_PROPS,
                ),
                60: CpacfSpec(
                    "AES-256-XTS",
                    CryptoPrimitive.BLOCK_CIPHER,
                    CipherMode.OTHER,
                    _ENC_DEC,
                    supports_decrypt_modifier=True,
                    parameter_set_id="256",
                    classical_security_level=256,
                    nist_quantum_security_level=5,
                    extra_properties=_XTS_PROTECTED_PROPS,
                ),
                82: CpacfSpec(
                    "AES-128-XTS",
                    CryptoPrimitive.BLOCK_CIPHER,
                    CipherMode.OTHER,
                    _ENC_DEC,
                    supports_decrypt_modifier=True,
                    parameter_set_id="128",
                    classical_security_level=128,
                    nist_quantum_security_level=1,
                    extra_properties=_XTS_PROP,
                ),
                84: CpacfSpec(
                    "AES-256-XTS",
                    CryptoPrimitive.BLOCK_CIPHER,
                    CipherMode.OTHER,
                    _ENC_DEC,
                    supports_decrypt_modifier=True,
                    parameter_set_id="256",
                    classical_security_level=256,
                    nist_quantum_security_level=5,
                    extra_properties=_XTS_PROP,
                ),
                90: CpacfSpec(
                    "AES-128-XTS",
                    CryptoPrimitive.BLOCK_CIPHER,
                    CipherMode.OTHER,
                    _ENC_DEC,
                    supports_decrypt_modifier=True,
                    parameter_set_id="128",
                    classical_security_level=128,
                    nist_quantum_security_level=1,
                    extra_properties=_XTS_PROTECTED_PROPS,
                ),
                92: CpacfSpec(
                    "AES-256-XTS",
                    CryptoPrimitive.BLOCK_CIPHER,
                    CipherMode.OTHER,
                    _ENC_DEC,
                    supports_decrypt_modifier=True,
                    parameter_set_id="256",
                    classical_security_level=256,
                    nist_quantum_security_level=5,
                    extra_properties=_XTS_PROTECTED_PROPS,
                ),
            }
        ),
        "KMC": MappingProxyType(
            _block_cipher_table(
                CipherMode.CBC,
                suffix="-CBC",
                oids={
                    "des": "1.3.14.3.2.7",
                    "tdes": "1.2.840.113549.3.7",
                    "aes128": "2.16.840.1.101.3.4.1.2",
                    "aes192": "2.16.840.1.101.3.4.1.22",
                    "aes256": "2.16.840.1.101.3.4.1.42",
                },
            )
            | {
                67: CpacfSpec(
                    "CPACF-PRNG-TDES",
                    CryptoPrimitive.DRBG,
                    None,
                    ("generate",),
                    classical_security_level=112,
                    nist_quantum_security_level=0,
                ),
            }
        ),
        "KMCTR": MappingProxyType(_block_cipher_table(CipherMode.CTR, suffix="-CTR")),
        "KMF": MappingProxyType(
            _block_cipher_table(
                CipherMode.CFB,
                suffix="-CFB",
                oids={
                    "des": "1.3.14.3.2.9",
                    "aes128": "2.16.840.1.101.3.4.1.4",
                    "aes192": "2.16.840.1.101.3.4.1.24",
                    "aes256": "2.16.840.1.101.3.4.1.44",
                },
            )
        ),
        "KMO": MappingProxyType(
            _block_cipher_table(
                CipherMode.OFB,
                suffix="-OFB",
                oids={
                    "des": "1.3.14.3.2.8",
                    "aes128": "2.16.840.1.101.3.4.1.3",
                    "aes192": "2.16.840.1.101.3.4.1.23",
                    "aes256": "2.16.840.1.101.3.4.1.43",
                },
            )
        ),
        "KMA": MappingProxyType(
            {
                18: CpacfSpec(
                    "AES-128-GCM",
                    CryptoPrimitive.AE,
                    CipherMode.GCM,
                    ("encrypt", "decrypt", "tag"),
                    supports_decrypt_modifier=True,
                    parameter_set_id="128",
                    oid="2.16.840.1.101.3.4.1.6",
                    classical_security_level=128,
                    nist_quantum_security_level=1,
                ),
                19: CpacfSpec(
                    "AES-192-GCM",
                    CryptoPrimitive.AE,
                    CipherMode.GCM,
                    ("encrypt", "decrypt", "tag"),
                    supports_decrypt_modifier=True,
                    parameter_set_id="192",
                    oid="2.16.840.1.101.3.4.1.26",
                    classical_security_level=192,
                    nist_quantum_security_level=3,
                ),
                20: CpacfSpec(
                    "AES-256-GCM",
                    CryptoPrimitive.AE,
                    CipherMode.GCM,
                    ("encrypt", "decrypt", "tag"),
                    supports_decrypt_modifier=True,
                    parameter_set_id="256",
                    oid="2.16.840.1.101.3.4.1.46",
                    classical_security_level=256,
                    nist_quantum_security_level=5,
                ),
                26: CpacfSpec(
                    "AES-128-GCM",
                    CryptoPrimitive.AE,
                    CipherMode.GCM,
                    ("encrypt", "decrypt", "tag"),
                    supports_decrypt_modifier=True,
                    parameter_set_id="128",
                    oid="2.16.840.1.101.3.4.1.6",
                    classical_security_level=128,
                    nist_quantum_security_level=1,
                    extra_properties=_PROTECTED_PROP,
                ),
                27: CpacfSpec(
                    "AES-192-GCM",
                    CryptoPrimitive.AE,
                    CipherMode.GCM,
                    ("encrypt", "decrypt", "tag"),
                    supports_decrypt_modifier=True,
                    parameter_set_id="192",
                    oid="2.16.840.1.101.3.4.1.26",
                    classical_security_level=192,
                    nist_quantum_security_level=3,
                    extra_properties=_PROTECTED_PROP,
                ),
                28: CpacfSpec(
                    "AES-256-GCM",
                    CryptoPrimitive.AE,
                    CipherMode.GCM,
                    ("encrypt", "decrypt", "tag"),
                    supports_decrypt_modifier=True,
                    parameter_set_id="256",
                    oid="2.16.840.1.101.3.4.1.46",
                    classical_security_level=256,
                    nist_quantum_security_level=5,
                    extra_properties=_PROTECTED_PROP,
                ),
            }
        ),
        "KIMD": MappingProxyType(
            _SHA_CODES
            | {
                65: CpacfSpec(
                    "GHASH",
                    CryptoPrimitive.MAC,
                    None,
                    ("tag",),
                    parameter_set_id="128",
                    classical_security_level=128,
                    nist_quantum_security_level=1,
                )
            }
        ),
        "KLMD": MappingProxyType(_SHA_CODES),
        "KMAC": MappingProxyType(
            {
                1: CpacfSpec(
                    "CBC-MAC-DEA",
                    CryptoPrimitive.MAC,
                    CipherMode.CBC,
                    ("tag",),
                    parameter_set_id="56",
                    classical_security_level=56,
                    nist_quantum_security_level=0,
                ),
                2: CpacfSpec(
                    "CBC-MAC-TDEA-128",
                    CryptoPrimitive.MAC,
                    CipherMode.CBC,
                    ("tag",),
                    parameter_set_id="112",
                    classical_security_level=112,
                    nist_quantum_security_level=0,
                ),
                3: CpacfSpec(
                    "CBC-MAC-TDEA-192",
                    CryptoPrimitive.MAC,
                    CipherMode.CBC,
                    ("tag",),
                    parameter_set_id="168",
                    classical_security_level=112,
                    nist_quantum_security_level=0,
                ),
                18: CpacfSpec(
                    "CMAC-AES-128",
                    CryptoPrimitive.MAC,
                    None,
                    ("tag", "verify"),
                    parameter_set_id="128",
                    classical_security_level=128,
                    nist_quantum_security_level=1,
                ),
                19: CpacfSpec(
                    "CMAC-AES-192",
                    CryptoPrimitive.MAC,
                    None,
                    ("tag", "verify"),
                    parameter_set_id="192",
                    classical_security_level=192,
                    nist_quantum_security_level=3,
                ),
                20: CpacfSpec(
                    "CMAC-AES-256",
                    CryptoPrimitive.MAC,
                    None,
                    ("tag", "verify"),
                    parameter_set_id="256",
                    classical_security_level=256,
                    nist_quantum_security_level=5,
                ),
                26: CpacfSpec(
                    "CMAC-AES-128",
                    CryptoPrimitive.MAC,
                    None,
                    ("tag", "verify"),
                    parameter_set_id="128",
                    classical_security_level=128,
                    nist_quantum_security_level=1,
                    extra_properties=_PROTECTED_PROP,
                ),
                27: CpacfSpec(
                    "CMAC-AES-192",
                    CryptoPrimitive.MAC,
                    None,
                    ("tag", "verify"),
                    parameter_set_id="192",
                    classical_security_level=192,
                    nist_quantum_security_level=3,
                    extra_properties=_PROTECTED_PROP,
                ),
                28: CpacfSpec(
                    "CMAC-AES-256",
                    CryptoPrimitive.MAC,
                    None,
                    ("tag", "verify"),
                    parameter_set_id="256",
                    classical_security_level=256,
                    nist_quantum_security_level=5,
                    extra_properties=_PROTECTED_PROP,
                ),
                112: CpacfSpec(
                    "HMAC-SHA-224",
                    CryptoPrimitive.MAC,
                    None,
                    ("tag", "verify"),
                    parameter_set_id="224",
                    oid="1.2.840.113549.2.8",
                    classical_security_level=112,
                    nist_quantum_security_level=1,
                ),
                113: CpacfSpec(
                    "HMAC-SHA-256",
                    CryptoPrimitive.MAC,
                    None,
                    ("tag", "verify"),
                    parameter_set_id="256",
                    oid="1.2.840.113549.2.9",
                    classical_security_level=128,
                    nist_quantum_security_level=2,
                ),
                114: CpacfSpec(
                    "HMAC-SHA-384",
                    CryptoPrimitive.MAC,
                    None,
                    ("tag", "verify"),
                    parameter_set_id="384",
                    oid="1.2.840.113549.2.10",
                    classical_security_level=192,
                    nist_quantum_security_level=4,
                ),
                115: CpacfSpec(
                    "HMAC-SHA-512",
                    CryptoPrimitive.MAC,
                    None,
                    ("tag", "verify"),
                    parameter_set_id="512",
                    oid="1.2.840.113549.2.11",
                    classical_security_level=256,
                    nist_quantum_security_level=5,
                ),
                120: CpacfSpec(
                    "HMAC-SHA-224",
                    CryptoPrimitive.MAC,
                    None,
                    ("tag", "verify"),
                    parameter_set_id="224",
                    oid="1.2.840.113549.2.8",
                    classical_security_level=112,
                    nist_quantum_security_level=1,
                    extra_properties=_PROTECTED_PROP,
                ),
                121: CpacfSpec(
                    "HMAC-SHA-256",
                    CryptoPrimitive.MAC,
                    None,
                    ("tag", "verify"),
                    parameter_set_id="256",
                    oid="1.2.840.113549.2.9",
                    classical_security_level=128,
                    nist_quantum_security_level=2,
                    extra_properties=_PROTECTED_PROP,
                ),
                122: CpacfSpec(
                    "HMAC-SHA-384",
                    CryptoPrimitive.MAC,
                    None,
                    ("tag", "verify"),
                    parameter_set_id="384",
                    oid="1.2.840.113549.2.10",
                    classical_security_level=192,
                    nist_quantum_security_level=4,
                    extra_properties=_PROTECTED_PROP,
                ),
                123: CpacfSpec(
                    "HMAC-SHA-512",
                    CryptoPrimitive.MAC,
                    None,
                    ("tag", "verify"),
                    parameter_set_id="512",
                    oid="1.2.840.113549.2.11",
                    classical_security_level=256,
                    nist_quantum_security_level=5,
                    extra_properties=_PROTECTED_PROP,
                ),
            }
        ),
        "PRNO": MappingProxyType(
            {
                3: CpacfSpec(
                    "SHA-512-DRNG",
                    CryptoPrimitive.DRBG,
                    None,
                    ("generate",),
                    parameter_set_id="512",
                    classical_security_level=256,
                    nist_quantum_security_level=5,
                ),
                131: CpacfSpec(
                    "SHA-512-DRNG",
                    CryptoPrimitive.DRBG,
                    None,
                    ("generate",),
                    parameter_set_id="512",
                    classical_security_level=256,
                    nist_quantum_security_level=5,
                    extra_properties=(("cbom:hlasm:prno-operation", "seed"),),
                ),
                112: CpacfSpec(
                    "CPACF-TRNG-Query-Ratio",
                    CryptoPrimitive.DRBG,
                    None,
                    ("other",),
                ),
                114: CpacfSpec(
                    "CPACF-TRNG",
                    CryptoPrimitive.DRBG,
                    None,
                    ("generate",),
                    classical_security_level=256,
                    nist_quantum_security_level=5,
                ),
            }
        ),
        "KDSA": MappingProxyType(
            {
                1: CpacfSpec(
                    "ECDSA-P256",
                    CryptoPrimitive.SIGNATURE,
                    None,
                    ("verify",),
                    parameter_set_id="256",
                    curve="secp256r1",
                    oid="1.2.840.10045.4.3.2",
                    classical_security_level=128,
                    nist_quantum_security_level=0,
                ),
                2: CpacfSpec(
                    "ECDSA-P384",
                    CryptoPrimitive.SIGNATURE,
                    None,
                    ("verify",),
                    parameter_set_id="384",
                    curve="secp384r1",
                    oid="1.2.840.10045.4.3.3",
                    classical_security_level=192,
                    nist_quantum_security_level=0,
                ),
                3: CpacfSpec(
                    "ECDSA-P521",
                    CryptoPrimitive.SIGNATURE,
                    None,
                    ("verify",),
                    parameter_set_id="521",
                    curve="secp521r1",
                    oid="1.2.840.10045.4.3.4",
                    classical_security_level=256,
                    nist_quantum_security_level=0,
                ),
                9: CpacfSpec(
                    "ECDSA-P256",
                    CryptoPrimitive.SIGNATURE,
                    None,
                    ("sign",),
                    parameter_set_id="256",
                    curve="secp256r1",
                    oid="1.2.840.10045.4.3.2",
                    classical_security_level=128,
                    nist_quantum_security_level=0,
                ),
                10: CpacfSpec(
                    "ECDSA-P384",
                    CryptoPrimitive.SIGNATURE,
                    None,
                    ("sign",),
                    parameter_set_id="384",
                    curve="secp384r1",
                    oid="1.2.840.10045.4.3.3",
                    classical_security_level=192,
                    nist_quantum_security_level=0,
                ),
                11: CpacfSpec(
                    "ECDSA-P521",
                    CryptoPrimitive.SIGNATURE,
                    None,
                    ("sign",),
                    parameter_set_id="521",
                    curve="secp521r1",
                    oid="1.2.840.10045.4.3.4",
                    classical_security_level=256,
                    nist_quantum_security_level=0,
                ),
                17: CpacfSpec(
                    "ECDSA-P256",
                    CryptoPrimitive.SIGNATURE,
                    None,
                    ("sign",),
                    parameter_set_id="256",
                    curve="secp256r1",
                    oid="1.2.840.10045.4.3.2",
                    classical_security_level=128,
                    nist_quantum_security_level=0,
                    extra_properties=_PROTECTED_PROP,
                ),
                18: CpacfSpec(
                    "ECDSA-P384",
                    CryptoPrimitive.SIGNATURE,
                    None,
                    ("sign",),
                    parameter_set_id="384",
                    curve="secp384r1",
                    oid="1.2.840.10045.4.3.3",
                    classical_security_level=192,
                    nist_quantum_security_level=0,
                    extra_properties=_PROTECTED_PROP,
                ),
                19: CpacfSpec(
                    "ECDSA-P521",
                    CryptoPrimitive.SIGNATURE,
                    None,
                    ("sign",),
                    parameter_set_id="521",
                    curve="secp521r1",
                    oid="1.2.840.10045.4.3.4",
                    classical_security_level=256,
                    nist_quantum_security_level=0,
                    extra_properties=_PROTECTED_PROP,
                ),
                32: CpacfSpec(
                    "Ed25519",
                    CryptoPrimitive.SIGNATURE,
                    None,
                    ("verify",),
                    parameter_set_id="255",
                    curve="edwards25519",
                    oid="1.3.101.112",
                    classical_security_level=128,
                    nist_quantum_security_level=0,
                ),
                36: CpacfSpec(
                    "Ed448",
                    CryptoPrimitive.SIGNATURE,
                    None,
                    ("verify",),
                    parameter_set_id="448",
                    curve="edwards448",
                    oid="1.3.101.113",
                    classical_security_level=224,
                    nist_quantum_security_level=0,
                ),
                40: CpacfSpec(
                    "Ed25519",
                    CryptoPrimitive.SIGNATURE,
                    None,
                    ("sign",),
                    parameter_set_id="255",
                    curve="edwards25519",
                    oid="1.3.101.112",
                    classical_security_level=128,
                    nist_quantum_security_level=0,
                ),
                44: CpacfSpec(
                    "Ed448",
                    CryptoPrimitive.SIGNATURE,
                    None,
                    ("sign",),
                    parameter_set_id="448",
                    curve="edwards448",
                    oid="1.3.101.113",
                    classical_security_level=224,
                    nist_quantum_security_level=0,
                ),
                48: CpacfSpec(
                    "Ed25519",
                    CryptoPrimitive.SIGNATURE,
                    None,
                    ("sign",),
                    parameter_set_id="255",
                    curve="edwards25519",
                    oid="1.3.101.112",
                    classical_security_level=128,
                    nist_quantum_security_level=0,
                    extra_properties=_PROTECTED_PROP,
                ),
                52: CpacfSpec(
                    "Ed448",
                    CryptoPrimitive.SIGNATURE,
                    None,
                    ("sign",),
                    parameter_set_id="448",
                    curve="edwards448",
                    oid="1.3.101.113",
                    classical_security_level=224,
                    nist_quantum_security_level=0,
                    extra_properties=_PROTECTED_PROP,
                ),
            }
        ),
        "PCC": MappingProxyType(
            {
                50: CpacfSpec(
                    "AES-128-XTS-Param",
                    CryptoPrimitive.BLOCK_CIPHER,
                    CipherMode.OTHER,
                    ("other",),
                    parameter_set_id="128",
                    classical_security_level=128,
                    nist_quantum_security_level=1,
                    extra_properties=_XTS_PROP,
                ),
                52: CpacfSpec(
                    "AES-256-XTS-Param",
                    CryptoPrimitive.BLOCK_CIPHER,
                    CipherMode.OTHER,
                    ("other",),
                    parameter_set_id="256",
                    classical_security_level=256,
                    nist_quantum_security_level=5,
                    extra_properties=_XTS_PROP,
                ),
                58: CpacfSpec(
                    "AES-128-XTS-Param",
                    CryptoPrimitive.BLOCK_CIPHER,
                    CipherMode.OTHER,
                    ("other",),
                    parameter_set_id="128",
                    classical_security_level=128,
                    nist_quantum_security_level=1,
                    extra_properties=_XTS_PROTECTED_PROPS,
                ),
                60: CpacfSpec(
                    "AES-256-XTS-Param",
                    CryptoPrimitive.BLOCK_CIPHER,
                    CipherMode.OTHER,
                    ("other",),
                    parameter_set_id="256",
                    classical_security_level=256,
                    nist_quantum_security_level=5,
                    extra_properties=_XTS_PROTECTED_PROPS,
                ),
                64: CpacfSpec(
                    "ECDH-P256",
                    CryptoPrimitive.KEY_AGREE,
                    None,
                    ("keyderive",),
                    parameter_set_id="256",
                    curve="secp256r1",
                    classical_security_level=128,
                    nist_quantum_security_level=0,
                ),
                65: CpacfSpec(
                    "ECDH-P384",
                    CryptoPrimitive.KEY_AGREE,
                    None,
                    ("keyderive",),
                    parameter_set_id="384",
                    curve="secp384r1",
                    classical_security_level=192,
                    nist_quantum_security_level=0,
                ),
                66: CpacfSpec(
                    "ECDH-P521",
                    CryptoPrimitive.KEY_AGREE,
                    None,
                    ("keyderive",),
                    parameter_set_id="521",
                    curve="secp521r1",
                    classical_security_level=256,
                    nist_quantum_security_level=0,
                ),
                72: CpacfSpec(
                    "Ed25519-ScalarMult",
                    CryptoPrimitive.KEY_AGREE,
                    None,
                    ("keyderive",),
                    parameter_set_id="255",
                    curve="edwards25519",
                    classical_security_level=128,
                    nist_quantum_security_level=0,
                ),
                73: CpacfSpec(
                    "Ed448-ScalarMult",
                    CryptoPrimitive.KEY_AGREE,
                    None,
                    ("keyderive",),
                    parameter_set_id="448",
                    curve="edwards448",
                    classical_security_level=224,
                    nist_quantum_security_level=0,
                ),
                80: CpacfSpec(
                    "X25519",
                    CryptoPrimitive.KEY_AGREE,
                    None,
                    ("keyderive",),
                    parameter_set_id="255",
                    curve="curve25519",
                    oid="1.3.101.110",
                    classical_security_level=128,
                    nist_quantum_security_level=0,
                ),
                81: CpacfSpec(
                    "X448",
                    CryptoPrimitive.KEY_AGREE,
                    None,
                    ("keyderive",),
                    parameter_set_id="448",
                    curve="curve448",
                    oid="1.3.101.111",
                    classical_security_level=224,
                    nist_quantum_security_level=0,
                ),
            }
        ),
        "PCKMO": MappingProxyType(
            {
                1: CpacfSpec(
                    "PCKMO-DEA-KeyWrap",
                    CryptoPrimitive.OTHER,
                    None,
                    ("keygen",),
                    parameter_set_id="56",
                    classical_security_level=56,
                    nist_quantum_security_level=0,
                    extra_properties=_PROTECTED_PROP,
                ),
                2: CpacfSpec(
                    "PCKMO-TDEA-128-KeyWrap",
                    CryptoPrimitive.OTHER,
                    None,
                    ("keygen",),
                    parameter_set_id="112",
                    classical_security_level=112,
                    nist_quantum_security_level=0,
                    extra_properties=_PROTECTED_PROP,
                ),
                3: CpacfSpec(
                    "PCKMO-TDEA-192-KeyWrap",
                    CryptoPrimitive.OTHER,
                    None,
                    ("keygen",),
                    parameter_set_id="168",
                    classical_security_level=112,
                    nist_quantum_security_level=0,
                    extra_properties=_PROTECTED_PROP,
                ),
                18: CpacfSpec(
                    "PCKMO-AES-128-KeyWrap",
                    CryptoPrimitive.OTHER,
                    None,
                    ("keygen",),
                    parameter_set_id="128",
                    classical_security_level=128,
                    nist_quantum_security_level=1,
                    extra_properties=_PROTECTED_PROP,
                ),
                19: CpacfSpec(
                    "PCKMO-AES-192-KeyWrap",
                    CryptoPrimitive.OTHER,
                    None,
                    ("keygen",),
                    parameter_set_id="192",
                    classical_security_level=192,
                    nist_quantum_security_level=3,
                    extra_properties=_PROTECTED_PROP,
                ),
                20: CpacfSpec(
                    "PCKMO-AES-256-KeyWrap",
                    CryptoPrimitive.OTHER,
                    None,
                    ("keygen",),
                    parameter_set_id="256",
                    classical_security_level=256,
                    nist_quantum_security_level=5,
                    extra_properties=_PROTECTED_PROP,
                ),
                21: CpacfSpec(
                    "PCKMO-AES-128-XTS-KeyWrap",
                    CryptoPrimitive.OTHER,
                    None,
                    ("keygen",),
                    parameter_set_id="128",
                    classical_security_level=128,
                    nist_quantum_security_level=1,
                    extra_properties=_XTS_PROTECTED_PROPS,
                ),
                22: CpacfSpec(
                    "PCKMO-AES-256-XTS-KeyWrap",
                    CryptoPrimitive.OTHER,
                    None,
                    ("keygen",),
                    parameter_set_id="256",
                    classical_security_level=256,
                    nist_quantum_security_level=5,
                    extra_properties=_XTS_PROTECTED_PROPS,
                ),
                32: CpacfSpec(
                    "PCKMO-ECC-P256-KeyWrap",
                    CryptoPrimitive.OTHER,
                    None,
                    ("keygen",),
                    parameter_set_id="256",
                    curve="secp256r1",
                    classical_security_level=128,
                    nist_quantum_security_level=0,
                    extra_properties=_PROTECTED_PROP,
                ),
                33: CpacfSpec(
                    "PCKMO-ECC-P384-KeyWrap",
                    CryptoPrimitive.OTHER,
                    None,
                    ("keygen",),
                    parameter_set_id="384",
                    curve="secp384r1",
                    classical_security_level=192,
                    nist_quantum_security_level=0,
                    extra_properties=_PROTECTED_PROP,
                ),
                34: CpacfSpec(
                    "PCKMO-ECC-P521-KeyWrap",
                    CryptoPrimitive.OTHER,
                    None,
                    ("keygen",),
                    parameter_set_id="521",
                    curve="secp521r1",
                    classical_security_level=256,
                    nist_quantum_security_level=0,
                    extra_properties=_PROTECTED_PROP,
                ),
                40: CpacfSpec(
                    "PCKMO-Ed25519-KeyWrap",
                    CryptoPrimitive.OTHER,
                    None,
                    ("keygen",),
                    parameter_set_id="255",
                    curve="edwards25519",
                    classical_security_level=128,
                    nist_quantum_security_level=0,
                    extra_properties=_PROTECTED_PROP,
                ),
                41: CpacfSpec(
                    "PCKMO-Ed448-KeyWrap",
                    CryptoPrimitive.OTHER,
                    None,
                    ("keygen",),
                    parameter_set_id="448",
                    curve="edwards448",
                    classical_security_level=224,
                    nist_quantum_security_level=0,
                    extra_properties=_PROTECTED_PROP,
                ),
                118: CpacfSpec(
                    "PCKMO-HMAC-512-KeyWrap",
                    CryptoPrimitive.OTHER,
                    None,
                    ("keygen",),
                    parameter_set_id="512",
                    classical_security_level=256,
                    nist_quantum_security_level=5,
                    extra_properties=_PROTECTED_PROP,
                ),
                122: CpacfSpec(
                    "PCKMO-HMAC-1024-KeyWrap",
                    CryptoPrimitive.OTHER,
                    None,
                    ("keygen",),
                    parameter_set_id="1024",
                    classical_security_level=256,
                    nist_quantum_security_level=5,
                    extra_properties=_PROTECTED_PROP,
                ),
            }
        ),
    }
)

CPACF_DEFAULTS: Final[Mapping[str, CpacfSpec]] = MappingProxyType(
    {
        "KM": CpacfSpec(
            "CPACF-KM-BlockCipher",
            CryptoPrimitive.BLOCK_CIPHER,
            CipherMode.ECB,
            _ENC_DEC,
        ),
        "KMC": CpacfSpec(
            "CPACF-KMC-BlockCipher",
            CryptoPrimitive.BLOCK_CIPHER,
            CipherMode.CBC,
            _ENC_DEC,
        ),
        "KMCTR": CpacfSpec(
            "CPACF-KMCTR-BlockCipher",
            CryptoPrimitive.BLOCK_CIPHER,
            CipherMode.CTR,
            _ENC_DEC,
        ),
        "KMF": CpacfSpec(
            "CPACF-KMF-BlockCipher",
            CryptoPrimitive.BLOCK_CIPHER,
            CipherMode.CFB,
            _ENC_DEC,
        ),
        "KMO": CpacfSpec(
            "CPACF-KMO-BlockCipher",
            CryptoPrimitive.BLOCK_CIPHER,
            CipherMode.OFB,
            _ENC_DEC,
        ),
        "KMA": CpacfSpec(
            "CPACF-KMA-AEAD", CryptoPrimitive.AE, CipherMode.GCM, _ENC_DEC
        ),
        "KIMD": CpacfSpec("CPACF-KIMD-Hash", CryptoPrimitive.HASH, None, _DIGEST),
        "KLMD": CpacfSpec("CPACF-KLMD-Hash", CryptoPrimitive.HASH, None, _DIGEST),
        "KMAC": CpacfSpec("CPACF-KMAC-MAC", CryptoPrimitive.MAC, None, ("tag",)),
        "PRNO": CpacfSpec("CPACF-PRNO-DRBG", CryptoPrimitive.DRBG, None, ("generate",)),
        "KDSA": CpacfSpec(
            "CPACF-KDSA-Signature",
            CryptoPrimitive.SIGNATURE,
            None,
            ("sign", "verify"),
        ),
        "PCC": CpacfSpec("CPACF-PCC-Crypto", CryptoPrimitive.OTHER, None, ("other",)),
        "PCKMO": CpacfSpec(
            "CPACF-PCKMO-KeyMgmt", CryptoPrimitive.OTHER, None, ("keygen",)
        ),
    }
)


def _build_icsf_catalog() -> Mapping[str, IcsfServiceSpec]:
    """Build 31-bit and 64-bit ICSF CCA and PKCS#11 callable service mappings."""
    catalog: dict[str, IcsfServiceSpec] = {}

    cca_symmetric: list[tuple[str, str, CryptoPrimitive, tuple[str, ...]]] = [
        ("SYE", "ICSF-Symmetric-Encrypt", CryptoPrimitive.BLOCK_CIPHER, ("encrypt",)),
        ("SYD", "ICSF-Symmetric-Decrypt", CryptoPrimitive.BLOCK_CIPHER, ("decrypt",)),
        (
            "SAE",
            "ICSF-Symmetric-Alg-Encipher",
            CryptoPrimitive.BLOCK_CIPHER,
            ("encrypt",),
        ),
        (
            "SAD",
            "ICSF-Symmetric-Alg-Decipher",
            CryptoPrimitive.BLOCK_CIPHER,
            ("decrypt",),
        ),
        ("ENC", "ICSF-Encipher", CryptoPrimitive.BLOCK_CIPHER, ("encrypt",)),
        ("DEC", "ICSF-Decipher", CryptoPrimitive.BLOCK_CIPHER, ("decrypt",)),
        ("OWH", "ICSF-One-Way-Hash", CryptoPrimitive.HASH, ("digest",)),
        ("HMAC", "ICSF-HMAC", CryptoPrimitive.MAC, ("tag", "verify")),
        ("HMG", "ICSF-HMAC-Generate", CryptoPrimitive.MAC, ("tag",)),
        ("HMV", "ICSF-HMAC-Verify", CryptoPrimitive.MAC, ("verify",)),
        ("MGN", "ICSF-MAC-Generate", CryptoPrimitive.MAC, ("tag",)),
        ("MVR", "ICSF-MAC-Verify", CryptoPrimitive.MAC, ("verify",)),
        ("KGN", "ICSF-Key-Generate", CryptoPrimitive.OTHER, ("keygen",)),
        ("KGN2", "ICSF-Key-Generate2", CryptoPrimitive.OTHER, ("keygen",)),
        ("DKG", "ICSF-Diversified-Key-Gen", CryptoPrimitive.KDF, ("keyderive",)),
        ("KTB", "ICSF-Key-Token-Build", CryptoPrimitive.OTHER, ("keygen",)),
        ("KTB2", "ICSF-Key-Token-Build2", CryptoPrimitive.OTHER, ("keygen",)),
        ("KRC", "ICSF-CKDS-Key-Record-Create", CryptoPrimitive.OTHER, ("other",)),
        ("KRR", "ICSF-CKDS-Key-Record-Read", CryptoPrimitive.OTHER, ("other",)),
        ("KRR2", "ICSF-CKDS-Key-Record-Read2", CryptoPrimitive.OTHER, ("other",)),
        ("KRW", "ICSF-CKDS-Key-Record-Write", CryptoPrimitive.OTHER, ("other",)),
        ("KRD", "ICSF-CKDS-Key-Record-Delete", CryptoPrimitive.OTHER, ("other",)),
        ("RNG", "ICSF-Random-Number-Gen", CryptoPrimitive.DRBG, ("generate",)),
        ("RNGL", "ICSF-Random-Number-Gen-Long", CryptoPrimitive.DRBG, ("generate",)),
        (
            "CTT",
            "ICSF-Cipher-Text-Translate",
            CryptoPrimitive.BLOCK_CIPHER,
            ("encrypt", "decrypt"),
        ),
        (
            "CTT2",
            "ICSF-Cipher-Text-Translate2",
            CryptoPrimitive.BLOCK_CIPHER,
            ("encrypt", "decrypt"),
        ),
        (
            "CTT3",
            "ICSF-Cipher-Text-Translate3",
            CryptoPrimitive.BLOCK_CIPHER,
            ("encrypt", "decrypt"),
        ),
        ("KGN2", "ICSF-Key-Generate2", CryptoPrimitive.OTHER, ("keygen",)),
        ("DKM", "ICSF-Diversified-Key-Gen", CryptoPrimitive.KDF, ("keyderive",)),
        ("KTB2", "ICSF-Key-Token-Build2", CryptoPrimitive.OTHER, ("keygen",)),
        ("KRC2", "ICSF-CKDS-Key-Record-Create2", CryptoPrimitive.OTHER, ("other",)),
        ("KRR2", "ICSF-CKDS-Key-Record-Read2", CryptoPrimitive.OTHER, ("other",)),
        ("KYT", "ICSF-Key-Test", CryptoPrimitive.OTHER, ("other",)),
        ("KYT2", "ICSF-Key-Test2", CryptoPrimitive.OTHER, ("other",)),
    ]
    for suffix, name, primitive, funcs in cca_symmetric:
        catalog[f"CSNB{suffix}"] = IcsfServiceSpec(
            name, primitive, funcs, api_family="cca", addressing_mode="31-bit"
        )
        catalog[f"CSNE{suffix}"] = IcsfServiceSpec(
            name, primitive, funcs, api_family="cca", addressing_mode="64-bit"
        )

    cca_pka: list[tuple[str, str, CryptoPrimitive, tuple[str, ...]]] = [
        ("PKE", "ICSF-PKA-Encrypt", CryptoPrimitive.PKE, ("encrypt",)),
        ("PKD", "ICSF-PKA-Decrypt", CryptoPrimitive.PKE, ("decrypt",)),
        ("PKG", "ICSF-PKA-Key-Generate", CryptoPrimitive.PKE, ("keygen",)),
        ("PKB", "ICSF-PKA-Key-Token-Build", CryptoPrimitive.PKE, ("keygen",)),
        ("PKI", "ICSF-PKA-Key-Import", CryptoPrimitive.PKE, ("other",)),
        ("PKX", "ICSF-PKA-Public-Key-Extract", CryptoPrimitive.PKE, ("other",)),
        ("PKT", "ICSF-PKA-Key-Translate", CryptoPrimitive.PKE, ("other",)),
        ("DSG", "ICSF-Digital-Sig-Gen", CryptoPrimitive.SIGNATURE, ("sign",)),
        ("DSV", "ICSF-Digital-Sig-Verify", CryptoPrimitive.SIGNATURE, ("verify",)),
        ("EDH", "ICSF-ECC-Diffie-Hellman", CryptoPrimitive.KEY_AGREE, ("keyderive",)),
        ("SYG", "ICSF-Symmetric-Key-Gen", CryptoPrimitive.OTHER, ("keygen",)),
        ("SYI", "ICSF-Symmetric-Key-Import", CryptoPrimitive.OTHER, ("other",)),
        ("SYI2", "ICSF-Symmetric-Key-Import2", CryptoPrimitive.OTHER, ("other",)),
        ("SYX", "ICSF-Symmetric-Key-Export", CryptoPrimitive.OTHER, ("other",)),
        ("KRC", "ICSF-PKDS-Key-Record-Create", CryptoPrimitive.OTHER, ("other",)),
        ("KRR", "ICSF-PKDS-Key-Record-Read", CryptoPrimitive.OTHER, ("other",)),
        ("KRR2", "ICSF-PKDS-Key-Record-Read2", CryptoPrimitive.OTHER, ("other",)),
        ("KRW", "ICSF-PKDS-Key-Record-Write", CryptoPrimitive.OTHER, ("other",)),
        ("KRD", "ICSF-PKDS-Key-Record-Delete", CryptoPrimitive.OTHER, ("other",)),
        ("KTC", "ICSF-PKA-Key-Token-Change", CryptoPrimitive.OTHER, ("other",)),
    ]
    for suffix, name, primitive, funcs in cca_pka:
        q_level = 0 if suffix == "EDH" else None
        catalog[f"CSND{suffix}"] = IcsfServiceSpec(
            name,
            primitive,
            funcs,
            api_family="cca-pka",
            addressing_mode="31-bit",
            nist_quantum_security_level=q_level,
        )
        catalog[f"CSNF{suffix}"] = IcsfServiceSpec(
            name,
            primitive,
            funcs,
            api_family="cca-pka",
            addressing_mode="64-bit",
            nist_quantum_security_level=q_level,
        )

    pkcs11_services: list[tuple[str, str, CryptoPrimitive, tuple[str, ...]]] = [
        (
            "CSFPSKE",
            "ICSF-PKCS11-Secret-Key-Encrypt",
            CryptoPrimitive.BLOCK_CIPHER,
            ("encrypt",),
        ),
        (
            "CSFPSKD",
            "ICSF-PKCS11-Secret-Key-Decrypt",
            CryptoPrimitive.BLOCK_CIPHER,
            ("decrypt",),
        ),
        ("CSFPOWH", "ICSF-PKCS11-One-Way-Hash", CryptoPrimitive.HASH, ("digest",)),
        ("CSFPHMG", "ICSF-PKCS11-HMAC-Generate", CryptoPrimitive.MAC, ("tag",)),
        ("CSFPHMV", "ICSF-PKCS11-HMAC-Verify", CryptoPrimitive.MAC, ("verify",)),
        (
            "CSFPPKS",
            "ICSF-PKCS11-Private-Key-Sign",
            CryptoPrimitive.SIGNATURE,
            ("sign",),
        ),
        (
            "CSFPPKV",
            "ICSF-PKCS11-Public-Key-Verify",
            CryptoPrimitive.SIGNATURE,
            ("verify",),
        ),
        ("CSFPGKP", "ICSF-PKCS11-Generate-Key-Pair", CryptoPrimitive.PKE, ("keygen",)),
        (
            "CSFPGSK",
            "ICSF-PKCS11-Generate-Secret-Key",
            CryptoPrimitive.OTHER,
            ("keygen",),
        ),
        ("CSFPDVK", "ICSF-PKCS11-Derive-Key", CryptoPrimitive.KDF, ("keyderive",)),
        (
            "CSFPDMK",
            "ICSF-PKCS11-Derive-Multiple-Keys",
            CryptoPrimitive.KDF,
            ("keyderive",),
        ),
        ("CSFPPRF", "ICSF-PKCS11-PRF", CryptoPrimitive.KDF, ("keyderive",)),
        ("CSFPWPK", "ICSF-PKCS11-Wrap-Key", CryptoPrimitive.OTHER, ("encrypt",)),
        ("CSFPUWK", "ICSF-PKCS11-Unwrap-Key", CryptoPrimitive.OTHER, ("decrypt",)),
        (
            "CSFPTRC",
            "ICSF-PKCS11-Token-Record-Create",
            CryptoPrimitive.OTHER,
            ("other",),
        ),
        (
            "CSFPTRD",
            "ICSF-PKCS11-Token-Record-Delete",
            CryptoPrimitive.OTHER,
            ("other",),
        ),
        ("CSFPTRL", "ICSF-PKCS11-Token-Record-List", CryptoPrimitive.OTHER, ("other",)),
    ]
    for code, name, primitive, funcs in pkcs11_services:
        catalog[code] = IcsfServiceSpec(
            name, primitive, funcs, api_family="pkcs11", addressing_mode="31-bit"
        )
        catalog[f"{code}6"] = IcsfServiceSpec(
            name, primitive, funcs, api_family="pkcs11", addressing_mode="64-bit"
        )

    return MappingProxyType(catalog)


ICSF_SERVICES: Final[Mapping[str, IcsfServiceSpec]] = _build_icsf_catalog()

# ICSF RULEARY keyword -> algorithm enrichment metadata (including NIST PQC)
ICSF_RULE_KEYWORDS: Final[Mapping[str, CpacfSpec]] = MappingProxyType(
    {
        "AES": CpacfSpec(
            "AES",
            CryptoPrimitive.BLOCK_CIPHER,
            None,
            (),
            classical_security_level=128,
            nist_quantum_security_level=1,
        ),
        "DES": CpacfSpec(
            "DES",
            CryptoPrimitive.BLOCK_CIPHER,
            None,
            (),
            parameter_set_id="56",
            oid="1.3.14.3.2.6",
            classical_security_level=56,
            nist_quantum_security_level=0,
        ),
        "TDES": CpacfSpec(
            "3DES",
            CryptoPrimitive.BLOCK_CIPHER,
            None,
            (),
            parameter_set_id="168",
            oid="1.2.840.113549.3.7",
            classical_security_level=112,
            nist_quantum_security_level=0,
        ),
        "SHA-1": CpacfSpec(
            "SHA-1",
            CryptoPrimitive.HASH,
            None,
            ("digest",),
            parameter_set_id="160",
            oid="1.3.14.3.2.26",
            classical_security_level=80,
            nist_quantum_security_level=0,
        ),
        "SHA-224": CpacfSpec(
            "SHA-224",
            CryptoPrimitive.HASH,
            None,
            ("digest",),
            parameter_set_id="224",
            oid="2.16.840.1.101.3.4.2.4",
            classical_security_level=112,
            nist_quantum_security_level=1,
        ),
        "SHA-256": CpacfSpec(
            "SHA-256",
            CryptoPrimitive.HASH,
            None,
            ("digest",),
            parameter_set_id="256",
            oid="2.16.840.1.101.3.4.2.1",
            classical_security_level=128,
            nist_quantum_security_level=2,
        ),
        "SHA-384": CpacfSpec(
            "SHA-384",
            CryptoPrimitive.HASH,
            None,
            ("digest",),
            parameter_set_id="384",
            oid="2.16.840.1.101.3.4.2.2",
            classical_security_level=192,
            nist_quantum_security_level=4,
        ),
        "SHA-512": CpacfSpec(
            "SHA-512",
            CryptoPrimitive.HASH,
            None,
            ("digest",),
            parameter_set_id="512",
            oid="2.16.840.1.101.3.4.2.3",
            classical_security_level=256,
            nist_quantum_security_level=5,
        ),
        "SHA3-256": CpacfSpec(
            "SHA3-256",
            CryptoPrimitive.HASH,
            None,
            ("digest",),
            parameter_set_id="256",
            oid="2.16.840.1.101.3.4.2.8",
            classical_security_level=128,
            nist_quantum_security_level=2,
        ),
        "SHA3-512": CpacfSpec(
            "SHA3-512",
            CryptoPrimitive.HASH,
            None,
            ("digest",),
            parameter_set_id="512",
            oid="2.16.840.1.101.3.4.2.10",
            classical_security_level=256,
            nist_quantum_security_level=5,
        ),
        "MD5": CpacfSpec(
            "MD5",
            CryptoPrimitive.HASH,
            None,
            ("digest",),
            parameter_set_id="128",
            oid="1.2.840.113549.2.5",
            classical_security_level=64,
            nist_quantum_security_level=0,
        ),
        "RSA": CpacfSpec(
            "RSA",
            CryptoPrimitive.PKE,
            None,
            (),
            oid="1.2.840.113549.1.1.1",
            classical_security_level=112,
            nist_quantum_security_level=0,
        ),
        "RSA-1024": CpacfSpec(
            "RSA-1024",
            CryptoPrimitive.PKE,
            None,
            (),
            parameter_set_id="1024",
            oid="1.2.840.113549.1.1.1",
            classical_security_level=80,
            nist_quantum_security_level=0,
        ),
        "RSA-2048": CpacfSpec(
            "RSA-2048",
            CryptoPrimitive.PKE,
            None,
            (),
            parameter_set_id="2048",
            oid="1.2.840.113549.1.1.1",
            classical_security_level=112,
            nist_quantum_security_level=0,
        ),
        "RSA-4096": CpacfSpec(
            "RSA-4096",
            CryptoPrimitive.PKE,
            None,
            (),
            parameter_set_id="4096",
            oid="1.2.840.113549.1.1.1",
            classical_security_level=128,
            nist_quantum_security_level=0,
        ),
        "ECDSA": CpacfSpec(
            "ECDSA",
            CryptoPrimitive.SIGNATURE,
            None,
            (),
            classical_security_level=128,
            nist_quantum_security_level=0,
        ),
        "NIST-P256": CpacfSpec(
            "ECDSA-P256",
            CryptoPrimitive.SIGNATURE,
            None,
            (),
            parameter_set_id="256",
            curve="secp256r1",
            oid="1.2.840.10045.3.1.7",
            classical_security_level=128,
            nist_quantum_security_level=0,
        ),
        "NIST-P384": CpacfSpec(
            "ECDSA-P384",
            CryptoPrimitive.SIGNATURE,
            None,
            (),
            parameter_set_id="384",
            curve="secp384r1",
            oid="1.3.132.0.34",
            classical_security_level=192,
            nist_quantum_security_level=0,
        ),
        "NIST-P521": CpacfSpec(
            "ECDSA-P521",
            CryptoPrimitive.SIGNATURE,
            None,
            (),
            parameter_set_id="521",
            curve="secp521r1",
            oid="1.3.132.0.35",
            classical_security_level=256,
            nist_quantum_security_level=0,
        ),
        "BP-P256": CpacfSpec(
            "ECDSA-BrainpoolP256r1",
            CryptoPrimitive.SIGNATURE,
            None,
            (),
            parameter_set_id="256",
            curve="brainpoolP256r1",
            oid="1.3.36.3.3.2.8.1.1.7",
            classical_security_level=128,
            nist_quantum_security_level=0,
        ),
        "BP-P384": CpacfSpec(
            "ECDSA-BrainpoolP384r1",
            CryptoPrimitive.SIGNATURE,
            None,
            (),
            parameter_set_id="384",
            curve="brainpoolP384r1",
            oid="1.3.36.3.3.2.8.1.1.11",
            classical_security_level=192,
            nist_quantum_security_level=0,
        ),
        "BP-P512": CpacfSpec(
            "ECDSA-BrainpoolP512r1",
            CryptoPrimitive.SIGNATURE,
            None,
            (),
            parameter_set_id="512",
            curve="brainpoolP512r1",
            oid="1.3.36.3.3.2.8.1.1.13",
            classical_security_level=256,
            nist_quantum_security_level=0,
        ),
        "ED25519": CpacfSpec(
            "Ed25519",
            CryptoPrimitive.SIGNATURE,
            None,
            (),
            parameter_set_id="255",
            curve="edwards25519",
            oid="1.3.101.112",
            classical_security_level=128,
            nist_quantum_security_level=0,
        ),
        "ED448": CpacfSpec(
            "Ed448",
            CryptoPrimitive.SIGNATURE,
            None,
            (),
            parameter_set_id="448",
            curve="edwards448",
            oid="1.3.101.113",
            classical_security_level=224,
            nist_quantum_security_level=0,
        ),
        "X25519": CpacfSpec(
            "X25519",
            CryptoPrimitive.KEY_AGREE,
            None,
            ("keyderive",),
            parameter_set_id="255",
            curve="curve25519",
            oid="1.3.101.110",
            classical_security_level=128,
            nist_quantum_security_level=0,
        ),
        "X448": CpacfSpec(
            "X448",
            CryptoPrimitive.KEY_AGREE,
            None,
            ("keyderive",),
            parameter_set_id="448",
            curve="curve448",
            oid="1.3.101.111",
            classical_security_level=224,
            nist_quantum_security_level=0,
        ),
        "ML-DSA": CpacfSpec(
            "ML-DSA",
            CryptoPrimitive.SIGNATURE,
            None,
            ("sign", "verify"),
            classical_security_level=192,
            nist_quantum_security_level=3,
        ),
        "ML-DSA-44": CpacfSpec(
            "ML-DSA-44",
            CryptoPrimitive.SIGNATURE,
            None,
            (),
            parameter_set_id="44",
            oid="2.16.840.1.101.3.4.3.17",
            classical_security_level=128,
            nist_quantum_security_level=2,
        ),
        "ML-DSA-65": CpacfSpec(
            "ML-DSA-65",
            CryptoPrimitive.SIGNATURE,
            None,
            (),
            parameter_set_id="65",
            oid="2.16.840.1.101.3.4.3.18",
            classical_security_level=192,
            nist_quantum_security_level=3,
        ),
        "ML-DSA-87": CpacfSpec(
            "ML-DSA-87",
            CryptoPrimitive.SIGNATURE,
            None,
            (),
            parameter_set_id="87",
            oid="2.16.840.1.101.3.4.3.19",
            classical_security_level=256,
            nist_quantum_security_level=5,
        ),
        "ML-KEM": CpacfSpec(
            "ML-KEM",
            CryptoPrimitive.KEM,
            None,
            ("encapsulate", "decapsulate"),
            classical_security_level=192,
            nist_quantum_security_level=3,
        ),
        "ML-KEM-512": CpacfSpec(
            "ML-KEM-512",
            CryptoPrimitive.KEM,
            None,
            (),
            parameter_set_id="512",
            oid="2.16.840.1.101.3.4.4.1",
            classical_security_level=128,
            nist_quantum_security_level=1,
        ),
        "ML-KEM-768": CpacfSpec(
            "ML-KEM-768",
            CryptoPrimitive.KEM,
            None,
            (),
            parameter_set_id="768",
            oid="2.16.840.1.101.3.4.4.2",
            classical_security_level=192,
            nist_quantum_security_level=3,
        ),
        "ML-KEM-1024": CpacfSpec(
            "ML-KEM-1024",
            CryptoPrimitive.KEM,
            None,
            (),
            parameter_set_id="1024",
            oid="2.16.840.1.101.3.4.4.3",
            classical_security_level=256,
            nist_quantum_security_level=5,
        ),
        "QSA-PAIR": CpacfSpec(
            "ICSF-Quantum-Safe-KeyPair",
            CryptoPrimitive.SIGNATURE,
            None,
            ("keygen",),
            nist_quantum_security_level=3,
        ),
    }
)

ICSF_RULE_MODES: Final[Mapping[str, CipherMode]] = MappingProxyType(
    {
        "CBC": CipherMode.CBC,
        "ECB": CipherMode.ECB,
        "GCM": CipherMode.GCM,
        "CFB": CipherMode.CFB,
        "OFB": CipherMode.OFB,
        "CTR": CipherMode.CTR,
        "CCM": CipherMode.CCM,
    }
)

# ICSF RULEARY padding keywords -> CycloneDX 1.6 algorithmProperties.padding enum
ICSF_RULE_PADDINGS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "PKCS-PAD": "pkcs7",
        "PKCS-1.2": "pkcs1v15",
        "PKCS-PSS": "other",
        "OAEP": "oaep",
        "PKCSOAEP": "oaep",
        "ZERO-PAD": "other",
        "ISO-9796": "other",
        "NONE": "raw",
    }
)

# ICSF symmetric key-length rule keywords -> (parameter_set_id, classical_bits, nist_q)
ICSF_RULE_KEY_SIZES: Final[Mapping[str, tuple[str, int, int]]] = MappingProxyType(
    {
        "KEYLN16": ("128", 128, 1),
        "KEYLN24": ("192", 192, 1),
        "KEYLN32": ("256", 256, 5),
    }
)

# ICSF PKCS#11 mechanism constants (CKM_*)
PKCS11_MECHANISMS: Final[Mapping[str, CpacfSpec]] = MappingProxyType(
    {
        "CKM_AES_GCM": CpacfSpec(
            "AES-GCM",
            CryptoPrimitive.AE,
            CipherMode.GCM,
            ("encrypt", "decrypt"),
            classical_security_level=128,
            nist_quantum_security_level=1,
        ),
        "CKM_AES_CBC": CpacfSpec(
            "AES-CBC",
            CryptoPrimitive.BLOCK_CIPHER,
            CipherMode.CBC,
            ("encrypt", "decrypt"),
            classical_security_level=128,
            nist_quantum_security_level=1,
        ),
        "CKM_AES_CBC_PAD": CpacfSpec(
            "AES-CBC",
            CryptoPrimitive.BLOCK_CIPHER,
            CipherMode.CBC,
            ("encrypt", "decrypt"),
            classical_security_level=128,
            nist_quantum_security_level=1,
        ),
        "CKM_AES_ECB": CpacfSpec(
            "AES-ECB",
            CryptoPrimitive.BLOCK_CIPHER,
            CipherMode.ECB,
            ("encrypt", "decrypt"),
            classical_security_level=128,
            nist_quantum_security_level=1,
        ),
        "CKM_DES3_CBC": CpacfSpec(
            "3DES-CBC",
            CryptoPrimitive.BLOCK_CIPHER,
            CipherMode.CBC,
            ("encrypt", "decrypt"),
            parameter_set_id="168",
            oid="1.2.840.113549.3.7",
            classical_security_level=112,
            nist_quantum_security_level=0,
        ),
        "CKM_SHA_1": CpacfSpec(
            "SHA-1",
            CryptoPrimitive.HASH,
            None,
            ("digest",),
            parameter_set_id="160",
            oid="1.3.14.3.2.26",
            classical_security_level=80,
            nist_quantum_security_level=0,
        ),
        "CKM_SHA256": CpacfSpec(
            "SHA-256",
            CryptoPrimitive.HASH,
            None,
            ("digest",),
            parameter_set_id="256",
            oid="2.16.840.1.101.3.4.2.1",
            classical_security_level=128,
            nist_quantum_security_level=2,
        ),
        "CKM_SHA384": CpacfSpec(
            "SHA-384",
            CryptoPrimitive.HASH,
            None,
            ("digest",),
            parameter_set_id="384",
            oid="2.16.840.1.101.3.4.2.2",
            classical_security_level=192,
            nist_quantum_security_level=4,
        ),
        "CKM_SHA512": CpacfSpec(
            "SHA-512",
            CryptoPrimitive.HASH,
            None,
            ("digest",),
            parameter_set_id="512",
            oid="2.16.840.1.101.3.4.2.3",
            classical_security_level=256,
            nist_quantum_security_level=5,
        ),
        "CKM_SHA256_HMAC": CpacfSpec(
            "HMAC-SHA-256",
            CryptoPrimitive.MAC,
            None,
            ("tag",),
            parameter_set_id="256",
            oid="1.2.840.113549.2.9",
            classical_security_level=128,
            nist_quantum_security_level=2,
        ),
        "CKM_RSA_PKCS": CpacfSpec(
            "RSA",
            CryptoPrimitive.PKE,
            None,
            ("encrypt", "decrypt"),
            oid="1.2.840.113549.1.1.1",
            classical_security_level=112,
            nist_quantum_security_level=0,
        ),
        "CKM_RSA_PKCS_OAEP": CpacfSpec(
            "RSA-OAEP",
            CryptoPrimitive.PKE,
            None,
            ("encrypt", "decrypt"),
            oid="1.2.840.113549.1.1.7",
            classical_security_level=112,
            nist_quantum_security_level=0,
        ),
        "CKM_RSA_PKCS_PSS": CpacfSpec(
            "RSA-PSS",
            CryptoPrimitive.SIGNATURE,
            None,
            ("sign", "verify"),
            oid="1.2.840.113549.1.1.10",
            classical_security_level=112,
            nist_quantum_security_level=0,
        ),
        "CKM_ECDSA": CpacfSpec(
            "ECDSA",
            CryptoPrimitive.SIGNATURE,
            None,
            ("sign", "verify"),
            classical_security_level=128,
            nist_quantum_security_level=0,
        ),
        "CKM_ECDH1_DERIVE": CpacfSpec(
            "ECDH",
            CryptoPrimitive.KEY_AGREE,
            None,
            ("keyderive",),
            classical_security_level=128,
            nist_quantum_security_level=0,
        ),
        "CKM_ML_DSA": CpacfSpec(
            "ML-DSA",
            CryptoPrimitive.SIGNATURE,
            None,
            ("sign", "verify"),
            classical_security_level=192,
            nist_quantum_security_level=3,
        ),
        "CKM_ML_KEM": CpacfSpec(
            "ML-KEM",
            CryptoPrimitive.KEM,
            None,
            ("encapsulate", "decapsulate"),
            classical_security_level=192,
            nist_quantum_security_level=3,
        ),
    }
)

RACF_SERVICES: Final[Mapping[str, RacfServiceSpec]] = MappingProxyType(
    {
        "IRRSDL00": RacfServiceSpec(
            "RACF-R_datalib (IRRSDL00)", MaterialType.OTHER, "key-ring"
        ),
        "IRRSDL64": RacfServiceSpec(
            "RACF-R_datalib (IRRSDL64)", MaterialType.OTHER, "key-ring"
        ),
        "IRRSID00": RacfServiceSpec(
            "RACF-R_datalib-Ext (IRRSID00)", MaterialType.OTHER, "key-ring"
        ),
        "IRRSIA00": RacfServiceSpec(
            "RACF-R_Initacee (IRRSIA00)", MaterialType.CREDENTIAL, "init-acee"
        ),
        "IRRSEQ00": RacfServiceSpec(
            "RACF-R_admin (IRRSEQ00)", MaterialType.CREDENTIAL, "racf-admin"
        ),
        "IRRSPX00": RacfServiceSpec(
            "RACF-R_PKIServ (IRRSPX00)", MaterialType.OTHER, "pki-service"
        ),
        "IRRSPX64": RacfServiceSpec(
            "RACF-R_PKIServ (IRRSPX64)", MaterialType.OTHER, "pki-service"
        ),
        "IRRSPK00": RacfServiceSpec(
            "RACF-R_PKIServ-PKCS7 (IRRSPK00)", MaterialType.OTHER, "pki-service"
        ),
        "IRRSPK64": RacfServiceSpec(
            "RACF-R_PKIServ-PKCS7 (IRRSPK64)", MaterialType.OTHER, "pki-service"
        ),
        "IRRSGS00": RacfServiceSpec(
            "RACF-R_gensec (IRRSGS00)", MaterialType.CREDENTIAL, "gensec"
        ),
        "IRRSGS64": RacfServiceSpec(
            "RACF-R_gensec (IRRSGS64)", MaterialType.CREDENTIAL, "gensec"
        ),
    }
)

# z/OS AT-TLS TCP/IP ioctl and control constants
ATTLS_SYMBOLS: Final[frozenset[str]] = frozenset(
    {
        "SIOCTTLSCTL",
        "TTLS_INIT_CONNECTION",
        "TTLS_QUERY_ONLY",
        "TTLS_STOP_CONNECTION",
        "TTLS_RESET_CIPHER",
        "TTLS_RESET_SESSION",
    }
)

# IBM System SSL 2-char (GSK_V3_CIPHER_SPECS) and 4-char (GSK_V3_CIPHER_SPECS_EXPANDED)
GSK_CIPHER_SUITES_2CHAR: Final[Mapping[str, CipherSuiteSpec]] = MappingProxyType(
    {
        "00": CipherSuiteSpec("TLS_NULL_WITH_NULL_NULL", ("0x00", "0x00"), weak=True),
        "01": CipherSuiteSpec("TLS_RSA_WITH_NULL_MD5", ("0x00", "0x01"), weak=True),
        "02": CipherSuiteSpec("TLS_RSA_WITH_NULL_SHA", ("0x00", "0x02"), weak=True),
        "04": CipherSuiteSpec("TLS_RSA_WITH_RC4_128_MD5", ("0x00", "0x04"), weak=True),
        "05": CipherSuiteSpec("TLS_RSA_WITH_RC4_128_SHA", ("0x00", "0x05"), weak=True),
        "09": CipherSuiteSpec("TLS_RSA_WITH_DES_CBC_SHA", ("0x00", "0x09"), weak=True),
        "0A": CipherSuiteSpec(
            "TLS_RSA_WITH_3DES_EDE_CBC_SHA", ("0x00", "0x0A"), weak=True
        ),
        "2F": CipherSuiteSpec(
            "TLS_RSA_WITH_AES_128_CBC_SHA", ("0x00", "0x2F"), weak=True
        ),
        "35": CipherSuiteSpec(
            "TLS_RSA_WITH_AES_256_CBC_SHA", ("0x00", "0x35"), weak=True
        ),
        "3C": CipherSuiteSpec("TLS_RSA_WITH_AES_128_CBC_SHA256", ("0x00", "0x3C")),
        "3D": CipherSuiteSpec("TLS_RSA_WITH_AES_256_CBC_SHA256", ("0x00", "0x3D")),
        "9C": CipherSuiteSpec("TLS_RSA_WITH_AES_128_GCM_SHA256", ("0x00", "0x9C")),
        "9D": CipherSuiteSpec("TLS_RSA_WITH_AES_256_GCM_SHA384", ("0x00", "0x9D")),
    }
)

GSK_CIPHER_SUITES_4CHAR: Final[Mapping[str, CipherSuiteSpec]] = MappingProxyType(
    {
        **{f"00{code}": spec for code, spec in GSK_CIPHER_SUITES_2CHAR.items()},
        "1301": CipherSuiteSpec("TLS_AES_128_GCM_SHA256", ("0x13", "0x01")),
        "1302": CipherSuiteSpec("TLS_AES_256_GCM_SHA384", ("0x13", "0x02")),
        "1303": CipherSuiteSpec("TLS_CHACHA20_POLY1305_SHA256", ("0x13", "0x03")),
        "C013": CipherSuiteSpec(
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", ("0xC0", "0x13"), weak=True
        ),
        "C014": CipherSuiteSpec(
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", ("0xC0", "0x14"), weak=True
        ),
        "C027": CipherSuiteSpec(
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", ("0xC0", "0x27")
        ),
        "C028": CipherSuiteSpec(
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", ("0xC0", "0x28")
        ),
        "C02B": CipherSuiteSpec(
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", ("0xC0", "0x2B")
        ),
        "C02C": CipherSuiteSpec(
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", ("0xC0", "0x2C")
        ),
        "C02F": CipherSuiteSpec(
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", ("0xC0", "0x2F")
        ),
        "C030": CipherSuiteSpec(
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", ("0xC0", "0x30")
        ),
    }
)


def parse_gsk_cipher_specs(
    spec_str: str, *, expanded: bool = False
) -> tuple[CipherSuiteSpec, ...]:
    """Parse IBM System SSL 2-char or 4-char concatenated hex cipher spec strings."""
    cleaned = spec_str.strip().upper()
    if not cleaned or not re.fullmatch(r"[0-9A-F]+", cleaned):
        return ()
    step = 4 if expanded else 2
    if len(cleaned) % step != 0:
        return ()
    table = GSK_CIPHER_SUITES_4CHAR if expanded else GSK_CIPHER_SUITES_2CHAR
    suites: list[CipherSuiteSpec] = []
    for idx in range(0, len(cleaned), step):
        code = cleaned[idx : idx + step]
        spec = table.get(code)
        if spec is not None and spec not in suites:
            suites.append(spec)
    return tuple(suites)


GSK_TLS_VERSION_TOKENS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "GSK_PROTOCOL_SSLV2": "SSLv2",
        "GSK_PROTOCOL_SSLV3": "SSLv3",
        "GSK_PROTOCOL_TLSV1": "1.0",
        "GSK_PROTOCOL_TLSV1_0": "1.0",
        "GSK_PROTOCOL_TLSV1_1": "1.1",
        "GSK_PROTOCOL_TLSV1_2": "1.2",
        "GSK_PROTOCOL_TLSV1_3": "1.3",
    }
)


def classify_gsk_symbol(sym: str) -> GskProtocolSpec:
    """Classify a System SSL (GSK*) API or constant into a structured spec."""
    if sym in GSK_TLS_VERSION_TOKENS:
        ver = GSK_TLS_VERSION_TOKENS[sym]
        return GskProtocolSpec(
            name=f"System-SSL TLS {ver} ({sym})",
            asset_type=AssetType.PROTOCOL,
            category="tls-version",
            protocol_version=ver,
        )
    if any(k in sym for k in ("CERTIFICATE", "CERT_", "KEYRING", "DATABASE")):
        return GskProtocolSpec(
            name=f"System-SSL PKI ({sym})",
            asset_type=AssetType.CERTIFICATE,
            category="certificate-management",
        )
    if "SIGN_DATA" in sym:
        return GskProtocolSpec(
            name=f"System-SSL Signature ({sym})",
            asset_type=AssetType.ALGORITHM,
            category="cms-signature",
            primitive=CryptoPrimitive.SIGNATURE,
            functions=("sign",),
        )
    if "VERIFY_DATA_SIGNATURE" in sym:
        return GskProtocolSpec(
            name=f"System-SSL Signature ({sym})",
            asset_type=AssetType.ALGORITHM,
            category="cms-signature",
            primitive=CryptoPrimitive.SIGNATURE,
            functions=("verify",),
        )
    return GskProtocolSpec(
        name=f"System-SSL ({sym})",
        asset_type=AssetType.PROTOCOL,
        category="tls-session",
    )


KEY_MATERIAL_LABEL_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:^|[_\W])(?:IV|KEY|AES|DES|TDES|NONCE|SALT|SECRET|SEED|HMAC|CERT)"
    r"|(?:AES|DES|TDES|HMAC|SECRET|NONCE|SALT|SEED)KEY"
    r"|(?:KEY|IV|NONCE|SALT|SEED)(?:$|[_\d])",
    re.IGNORECASE,
)
NON_MATERIAL_LABEL_SUFFIX_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:_?MSG|_?ERR|_?TXT|_?TEXT|_?LBL|_?LABEL|_?NAME|_?LEN|_?CNT|_?COUNT"
    r"|_?PTR|_?ADDR|_?HDR|_?HEADER|_?RC|_?RSN|_?FLAG|_?IND)$",
    re.IGNORECASE,
)
GSK_SYMBOL_RE: Final[re.Pattern[str]] = re.compile(r"\bGSK[A-Z0-9_]+\b")
DC_VALUE_OPERAND_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:\((?P<dup_expr>\d+)\)|(?P<dup>\d*))(?P<kind>[XC])(?:L(?P<len>\d+))?'(?P<val>[^']*)'$"
)
