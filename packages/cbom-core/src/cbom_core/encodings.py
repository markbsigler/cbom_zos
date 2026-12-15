"""Source text encoding helpers for z/OS (EBCDIC) datasets."""

from __future__ import annotations

import codecs
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from _typeshed import ReadableBuffer

AUTO_ENCODING: Final = "auto"
_EBCDIC_FALLBACK: Final = "cp037"
_ASCII_FAMILY: Final = frozenset({"utf8", "ascii", "latin1", "iso88591"})
_SNIFF_BYTES: Final = 4096
_EBCDIC_SPACE: Final = 0x40
_ASCII_PRINTABLE: Final = range(0x20, 0x7F)
_MIN_EBCDIC_SPACE_RATIO: Final = 0.1
_MAX_ASCII_TEXT_RATIO: Final = 0.5
_MAX_SUSPECT_RATIO: Final = 0.02
_EBCDIC_HINT: Final = "use --encoding cp037, cp1047 or auto"


def _cp1047_table() -> str:
    """Derive IBM-1047 from IBM-037; the code pages differ in 8 positions."""
    table = list(bytes(range(256)).decode("cp037"))
    for left, right in ((0x15, 0x25), (0x5F, 0xB0)):
        table[left], table[right] = table[right], table[left]
    table[0xAD], table[0xBA], table[0xBB], table[0xBD] = (
        table[0xBA],
        table[0xAD],
        table[0xBD],
        table[0xBB],
    )
    return "".join(table)


_DECODING_TABLE: Final = _cp1047_table()
_ENCODING_TABLE: Final = codecs.charmap_build(_DECODING_TABLE)


class _Cp1047Codec(codecs.Codec):
    def encode(self, input: str, errors: str = "strict") -> tuple[bytes, int]:
        return codecs.charmap_encode(input, errors, _ENCODING_TABLE)

    def decode(self, input: ReadableBuffer, errors: str = "strict") -> tuple[str, int]:
        return codecs.charmap_decode(input, errors, _DECODING_TABLE)


class _Cp1047IncrementalDecoder(codecs.IncrementalDecoder):
    def decode(self, input: ReadableBuffer, final: bool = False) -> str:  # noqa: ARG002
        return codecs.charmap_decode(input, self.errors, _DECODING_TABLE)[0]


class _Cp1047IncrementalEncoder(codecs.IncrementalEncoder):
    def encode(self, input: str, final: bool = False) -> bytes:  # noqa: ARG002
        return codecs.charmap_encode(input, self.errors, _ENCODING_TABLE)[0]


_CP1047_INFO: Final = codecs.CodecInfo(
    name="cp1047",
    encode=_Cp1047Codec().encode,
    decode=_Cp1047Codec().decode,
    incrementalencoder=_Cp1047IncrementalEncoder,
    incrementaldecoder=_Cp1047IncrementalDecoder,
)


def _search(name: str) -> codecs.CodecInfo | None:
    normalized = name.lower().replace("-", "").replace("_", "")
    return _CP1047_INFO if normalized in {"cp1047", "ibm1047"} else None


codecs.register(_search)


def validate_encoding(name: str) -> str:
    """Return *name* if Python can decode it (or it is ``auto``), else raise."""
    if name == AUTO_ENCODING:
        return name
    try:
        codecs.lookup(name)
    except LookupError as exc:
        msg = f"Unknown source encoding: {name!r}"
        raise ValueError(msg) from exc
    return name


def looks_like_ebcdic(raw: bytes) -> bool:
    """Heuristically detect EBCDIC text: many 0x40 spaces and few ASCII letters."""
    chunk = raw[:_SNIFF_BYTES]
    if not chunk or b"\x0a" in chunk:
        return False
    spaces = chunk.count(_EBCDIC_SPACE)
    letters = sum(
        1
        for b in chunk
        if _ASCII_PRINTABLE.start <= b < _ASCII_PRINTABLE.stop and b != _EBCDIC_SPACE
    )
    return (
        spaces / len(chunk) >= _MIN_EBCDIC_SPACE_RATIO
        and letters / len(chunk) < _MAX_ASCII_TEXT_RATIO
    )


def decode_source(raw: bytes, encoding: str) -> tuple[str, str]:
    """Decode *raw* and return ``(text, encoding_used)``, failing closed on mismatch.

    ``auto`` tries UTF-8 first and falls back to IBM-037 for EBCDIC-looking data;
    other undecodable bytes are tolerated only when they are rare.
    """
    ebcdic = looks_like_ebcdic(raw)
    if encoding == AUTO_ENCODING:
        try:
            return raw.decode("utf-8"), "utf-8"
        except UnicodeDecodeError:
            if ebcdic:
                return raw.decode(_EBCDIC_FALLBACK, errors="replace"), _EBCDIC_FALLBACK
            encoding = "utf-8"
    text = raw.decode(encoding, errors="replace")
    sample = text[:_SNIFF_BYTES]
    mismatched = bool(sample) and (
        sample.count("\ufffd") / len(sample) > _MAX_SUSPECT_RATIO
    )
    if mismatched or (ebcdic and encoding.lower().replace("-", "") in _ASCII_FAMILY):
        msg = f"content does not decode cleanly as {encoding}; {_EBCDIC_HINT}"
        raise ValueError(msg)
    return text, encoding
