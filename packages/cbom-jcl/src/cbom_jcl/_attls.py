"""Resolve which AT-TLS ``TTLSRule`` entries own each line of a Pagent policy.

Findings live in action/parameter blocks (for example ``TTLSEnvironmentAction``)
that rules reference by name through ``...Ref`` statements. A block is owned by
every rule that reaches it, directly or through other blocks.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Final

_HEADER_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s*(TTLS[A-Za-z0-9]+)\s+([^\s#{}]+)\s*(\{.*)?$", re.IGNORECASE
)
_REF_RE: Final[re.Pattern[str]] = re.compile(
    r"\bTTLS[A-Za-z0-9]*Ref\s+([^\s#{}]+)", re.IGNORECASE
)


@dataclass(slots=True)
class _Block:
    kind: str
    name: str
    first: int
    last: int = -1
    refs: list[str] = field(default_factory=list)


def _split_blocks(lines: Sequence[str]) -> list[_Block]:
    blocks: list[_Block] = []
    depth = 0
    pending: _Block | None = None
    current: _Block | None = None
    for index, raw in enumerate(lines):
        line = raw.split("#", 1)[0]
        if current is None:
            header = _HEADER_RE.match(line)
            if header is not None:
                pending = _Block(header.group(1).upper(), header.group(2), index)
                line = header.group(3) or ""
            if pending is None or "{" not in line:
                pending = None if line.strip() and header is None else pending
                continue
            current, pending, depth = pending, None, 0
        depth += line.count("{") - line.count("}")
        current.refs.extend(_REF_RE.findall(line))
        if depth <= 0:
            current.last = index
            blocks.append(current)
            current = None
    return blocks


def line_owners(lines: Sequence[str]) -> list[tuple[str, ...]]:
    """Return, per line, the names of the ``TTLSRule`` entries that own it."""
    blocks = _split_blocks(lines)
    by_name: dict[str, list[int]] = {}
    for position, block in enumerate(blocks):
        by_name.setdefault(block.name, []).append(position)

    owners: dict[int, list[str]] = {}
    for position, block in enumerate(blocks):
        if block.kind != "TTLSRULE":
            continue
        seen: set[int] = set()
        stack = [position]
        while stack:
            node = stack.pop()
            if node in seen:
                continue
            seen.add(node)
            owners.setdefault(node, []).append(block.name)
            for ref in blocks[node].refs:
                stack.extend(by_name.get(ref, []))

    result: list[tuple[str, ...]] = [() for _ in lines]
    for position, block in enumerate(blocks):
        names = tuple(dict.fromkeys(owners.get(position, ())))
        for index in range(block.first, min(block.last, len(lines) - 1) + 1):
            result[index] = names
    return result
