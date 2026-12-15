"""AT-TLS and System SSL (GSK) symbols, cipher-spec tables, and label patterns."""

from __future__ import annotations

import re
from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from ..models import (
    AssetType,
    CipherSuiteSpec,
    CryptoPrimitive,
)
from .specs import GskProtocolSpec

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
