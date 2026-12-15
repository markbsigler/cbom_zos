"""Static cryptographic knowledge base for IBM z/OS CPACF, ICSF, RACF, and SSL.

The catalogs live in focused submodules; this package re-exports the public
names so ``cbom_core.knowledge_base`` remains the stable import location.
"""

from __future__ import annotations

from .cpacf import (
    CPACF_DEFAULTS,
    CPACF_FUNCTION_CODES,
)
from .gsk import (
    ATTLS_SYMBOLS,
    DC_VALUE_OPERAND_RE,
    GSK_CIPHER_SUITES_2CHAR,
    GSK_CIPHER_SUITES_4CHAR,
    GSK_SYMBOL_RE,
    GSK_TLS_VERSION_TOKENS,
    KEY_MATERIAL_LABEL_RE,
    NON_MATERIAL_LABEL_SUFFIX_RE,
    classify_gsk_symbol,
    parse_gsk_cipher_specs,
)
from .icsf import (
    ICSF_RULE_KEY_SIZES,
    ICSF_RULE_KEYWORDS,
    ICSF_RULE_MODES,
    ICSF_RULE_PADDINGS,
    ICSF_SERVICES,
    PKCS11_MECHANISMS,
)
from .racf import (
    RACF_SERVICES,
)
from .specs import (
    CpacfSpec,
    GskProtocolSpec,
    IcsfServiceSpec,
    RacfServiceSpec,
)

__all__ = [
    "ATTLS_SYMBOLS",
    "CPACF_DEFAULTS",
    "CPACF_FUNCTION_CODES",
    "DC_VALUE_OPERAND_RE",
    "GSK_CIPHER_SUITES_2CHAR",
    "GSK_CIPHER_SUITES_4CHAR",
    "GSK_SYMBOL_RE",
    "GSK_TLS_VERSION_TOKENS",
    "ICSF_RULE_KEYWORDS",
    "ICSF_RULE_KEY_SIZES",
    "ICSF_RULE_MODES",
    "ICSF_RULE_PADDINGS",
    "ICSF_SERVICES",
    "KEY_MATERIAL_LABEL_RE",
    "NON_MATERIAL_LABEL_SUFFIX_RE",
    "PKCS11_MECHANISMS",
    "RACF_SERVICES",
    "CpacfSpec",
    "GskProtocolSpec",
    "IcsfServiceSpec",
    "RacfServiceSpec",
    "classify_gsk_symbol",
    "parse_gsk_cipher_specs",
]
