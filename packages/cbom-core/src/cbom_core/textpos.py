"""Fast offset-to-line lookups shared by the regex-based scanners."""

from __future__ import annotations

import re
from bisect import bisect_left
from functools import lru_cache

_NEWLINE = re.compile(r"\n")


@lru_cache(maxsize=8)
def _newline_offsets(text: str) -> tuple[int, ...]:
    return tuple(m.start() for m in _NEWLINE.finditer(text))


def newlines_before(text: str, offset: int) -> int:
    """Return ``text.count("\\n", 0, offset)`` in O(log n) after one O(n) index."""
    return bisect_left(_newline_offsets(text), offset)


__all__ = ["newlines_before"]
