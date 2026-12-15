"""RACF key-ring and certificate service catalog."""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from ..models import (
    MaterialType,
)
from .specs import RacfServiceSpec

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
