"""Safe HLASM constant, expression, and DC operand helpers."""

import re
from collections.abc import Mapping, Sequence
from typing import Final

from .knowledge_base import DC_VALUE_OPERAND_RE

_TOKEN_RE: Final[re.Pattern[str]] = re.compile(
    r"\s*(?:"
    r"(?P<hex>[Xx]'[0-9A-Fa-f]+')"
    r"|(?P<bin>[Bb]'[01]+')"
    r"|(?P<char>[Cc]'(?:''|[^'])+')"
    r"|(?P<num>\d+)"
    r"|(?P<sym>[A-Za-z@#$_.][A-Za-z0-9@#$_.]*)"
    r"|(?P<op>[+\-*|&()])"
    r"|(?P<bad>.)"
    r")"
)
_MAX_SELF_DEF_CHAR_BYTES: Final = 4


def _parse_char_const(value: str) -> int | None:
    raw_chars = value[2:-1].replace("''", "'")
    if not (1 <= len(raw_chars) <= _MAX_SELF_DEF_CHAR_BYTES):
        return None
    try:
        return int.from_bytes(raw_chars.encode("cp037"), "big")
    except UnicodeEncodeError:
        return None


_VCON_RE: Final[re.Pattern[str]] = re.compile(
    r"^=?V\(([A-Z@#$_.][A-Z0-9@#$_.]*)\)$", re.IGNORECASE
)
_LITERAL_INT_RE: Final[re.Pattern[str]] = re.compile(
    r"^=?(?:[FH]'(-?\d+)'|A(?:L\d+)?\(([^)]+)\)|X(?:L\d+)?'([0-9A-Fa-f]+)')$",
    re.IGNORECASE,
)
_CHAR_LITERAL_RE: Final[re.Pattern[str]] = re.compile(
    r"=?(?:\d*)C(?:L\d+)?'([^']*)'", re.IGNORECASE
)
_RULE_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"[A-Z0-9][A-Z0-9_-]*")


class _ExprParser:
    def __init__(
        self, tokens: list[tuple[str, str]], symbols: Mapping[str, int]
    ) -> None:
        self._tokens = tokens
        self._symbols = symbols
        self._pos = 0

    def parse(self) -> int | None:
        val = self._parse_bitor()
        if val is None or self._pos != len(self._tokens):
            return None
        return val

    def _peek(self) -> tuple[str, str] | None:
        if self._pos < len(self._tokens):
            return self._tokens[self._pos]
        return None

    def _parse_bitor(self) -> int | None:
        left = self._parse_bitand()
        if left is None:
            return None
        while (tok := self._peek()) is not None and tok == ("op", "|"):
            self._pos += 1
            right = self._parse_bitand()
            if right is None:
                return None
            left |= right
        return left

    def _parse_bitand(self) -> int | None:
        left = self._parse_add()
        if left is None:
            return None
        while (tok := self._peek()) is not None and tok == ("op", "&"):
            self._pos += 1
            right = self._parse_add()
            if right is None:
                return None
            left &= right
        return left

    def _parse_add(self) -> int | None:
        left = self._parse_mul()
        if left is None:
            return None
        while (tok := self._peek()) is not None and tok[0] == "op" and tok[1] in "+-":
            self._pos += 1
            right = self._parse_mul()
            if right is None:
                return None
            left = left + right if tok[1] == "+" else left - right
        return left

    def _parse_mul(self) -> int | None:
        left = self._parse_unary()
        if left is None:
            return None
        while (tok := self._peek()) is not None and tok == ("op", "*"):
            self._pos += 1
            right = self._parse_unary()
            if right is None:
                return None
            left *= right
        return left

    def _parse_unary(self) -> int | None:
        tok = self._peek()
        if tok is None:
            return None
        if tok == ("op", "-"):
            self._pos += 1
            inner = self._parse_unary()
            return None if inner is None else -inner
        if tok == ("op", "+"):
            self._pos += 1
            return self._parse_unary()
        return self._parse_atom()

    def _parse_atom(self) -> int | None:
        tok = self._peek()
        if tok is None:
            return None
        kind, value = tok
        if kind == "op" and value == "(":
            self._pos += 1
            inner = self._parse_bitor()
            if inner is None or self._peek() != ("op", ")"):
                return None
            self._pos += 1
            return inner
        self._pos += 1
        result: int | None = None
        if kind == "num":
            result = int(value)
        elif kind == "hex":
            result = int(value[2:-1], 16)
        elif kind == "bin":
            result = int(value[2:-1], 2)
        elif kind == "char":
            result = _parse_char_const(value)
        elif kind == "sym":
            result = self._symbols.get(value.upper())
        return result


def eval_hlasm_expr(text: str, symbols: Mapping[str, int]) -> int | None:
    """Safely evaluate an HLASM integer expression without eval()."""
    stripped = text.strip()
    if not stripped:
        return None
    tokens: list[tuple[str, str]] = []
    for match in _TOKEN_RE.finditer(stripped):
        kind = match.lastgroup
        if kind is None or kind == "bad":
            return None
        tokens.append((kind, match.group(kind)))
    if not tokens:
        return None
    return _ExprParser(tokens, symbols).parse()


def extract_vcon_target(operand: str) -> str | None:
    """Extract target symbol name from V(TARGET) or =V(TARGET)."""
    match = _VCON_RE.match(operand.strip())
    return match.group(1).upper() if match else None


def extract_literal_int(operand: str, symbols: Mapping[str, int]) -> int | None:
    """Extract an integer from HLASM DC/literal forms like =F'18', =A(SYM), XL4'12'."""
    match = _LITERAL_INT_RE.match(operand.strip())
    if match is None:
        return None
    dec_val, addr_expr, hex_val = match.groups()
    if dec_val is not None:
        return int(dec_val)
    if addr_expr is not None:
        return eval_hlasm_expr(addr_expr, symbols)
    if hex_val is not None:
        return int(hex_val, 16)
    return None


def extract_dc_rule_tokens(operands: Sequence[str]) -> tuple[str, ...]:
    """Extract normalized uppercase tokens from character DC/literal operands."""
    tokens: list[str] = []
    for operand in operands:
        for match in _CHAR_LITERAL_RE.finditer(operand):
            raw_text = match.group(1).upper()
            for tok in _RULE_TOKEN_RE.findall(raw_text):
                if tok not in tokens:
                    tokens.append(tok)
    return tuple(tokens)


def compute_dc_bit_length(operands: Sequence[str]) -> int | None:
    """Calculate total bit length of X/C DC operands, or None if indeterminate."""
    total_bits = 0
    matched = False
    for operand in operands:
        match = DC_VALUE_OPERAND_RE.match(operand.strip())
        if match is None:
            continue
        matched = True
        dup_str = match.group("dup_expr") or match.group("dup")
        dup = int(dup_str) if dup_str else 1
        kind = match.group("kind").upper()
        explicit_len = match.group("len")
        val = match.group("val")
        if explicit_len is not None:
            byte_len = int(explicit_len)
        elif kind == "X":
            byte_len = (len(val) + 1) // 2
        else:
            byte_len = len(val)
        total_bits += dup * byte_len * 8
    return total_bits if matched and total_bits > 0 else None


__all__ = [
    "compute_dc_bit_length",
    "eval_hlasm_expr",
    "extract_dc_rule_tokens",
    "extract_literal_int",
    "extract_vcon_target",
]
