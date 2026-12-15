"""Literal- and comment-aware text masking shared by the regex-based scanners.

Both helpers preserve line structure so offsets and line numbers computed on the
result remain valid for the original text. Literals are recognised per line: an
unterminated quote ends at the end of its line, and a doubled quote (``''``) is
treated as two adjacent literals, which is enough for masking purposes.
"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Final

_LITERAL: Final[str] = r"""'[^'\n]*(?:'|(?=\n)|\Z)|"[^"\n]*(?:"|(?=\n)|\Z)"""
_LITERAL_RE: Final[re.Pattern[str]] = re.compile(_LITERAL)


def _blank_literal(match: re.Match[str]) -> str:
    literal = match.group(0)
    quote = literal[0]
    closed = len(literal) > 1 and literal[-1] == quote
    interior = len(literal) - 1 - closed
    return quote + " " * interior + (quote if closed else "")


def mask_literals(text: str) -> str:
    """Blank the contents of quoted literals, keeping length and newlines intact."""
    return _LITERAL_RE.sub(_blank_literal, text)


@lru_cache(maxsize=8)
def _comment_re(*, block: bool, line_marker: str | None) -> re.Pattern[str]:
    alternatives = [_LITERAL]
    if block:
        alternatives.append(r"/\*.*?\*/")
    if line_marker:
        alternatives.append(re.escape(line_marker) + r"[^\n]*")
    return re.compile("|".join(alternatives), re.DOTALL)


def strip_comments(
    text: str, *, block: bool = False, line_marker: str | None = None
) -> str:
    """Remove ``/* */`` and/or line comments that are not inside a literal.

    Newlines inside removed comments are kept so line numbers do not shift.
    """
    pattern = _comment_re(block=block, line_marker=line_marker)

    def _replace(match: re.Match[str]) -> str:
        token = match.group(0)
        if token[0] in {"'", '"'}:
            return token
        return "\n" * token.count("\n")

    return pattern.sub(_replace, text)


__all__ = ["mask_literals", "strip_comments"]
