"""IBM HLASM source pre-lexer normalizer (fixed-80, free-format, SYSPRINT listing)."""

import re
from enum import StrEnum
from typing import Final

from .models import LogicalLine

CARD_WIDTH: Final = 80
CODE_END_COL: Final = 71
CONTINUATION_COL_IDX: Final = 71
CONTINUATION_START_COL: Final = 15

_LISTING_HEADER_RE: Final[re.Pattern[str]] = re.compile(
    r"LOC\s+OBJECT\s+CODE\b.*?(?P<stmt>\bSTMT\b)\s+(?P<src>SOURCE\s+STATEMENT)",
    re.IGNORECASE,
)
_LISTING_SKIP_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s*[01\-+]?\s*(?:HIGH\s+LEVEL\s+ASSEMBLER|ACTIVE\s+USINGS:|"
    r"ASMA\d{3}[IWES]\b|\*\* ASMA\d{3}[IWES]\b)",
    re.IGNORECASE,
)
_LISTING_END_SECTION_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:EXTERNAL\s+SYMBOL\s+DICTIONARY|RELOCATION\s+DICTIONARY|"
    r"ORDINARY\s+SYMBOL\s+AND\s+LITERAL\s+CROSS\s+REFERENCE|"
    r"MACRO\s+AND\s+COPY\s+CODE\s+SOURCE\s+SUMMARY|"
    r"DSECT\s+CROSS\s+REFERENCE|USING\s+MAP|"
    r"DIAGNOSTIC\s+CROSS\s+REFERENCE|"
    r"ASSEMBLER\s+DIAGNOSTICS\s+AND\s+STATISTICS|"
    r"UNREFERENCED\s+SYMBOLS\s+DEFINED)\b",
    re.IGNORECASE,
)
_LISTING_BODY_STMT_RE: Final[re.Pattern[str]] = re.compile(
    r"^[ 01\-+]?(?:[0-9A-Fa-f]{6}| {6})[0-9A-Fa-f ]*\s+\d+[+=\- ]"
)
_LISTING_BLANK_PREFIX_RE: Final[re.Pattern[str]] = re.compile(
    r"^[ 01\-+]?(?:[0-9A-Fa-f]{6}| {6})[0-9A-Fa-f ]*$"
)


class SourceFormat(StrEnum):
    """HLASM source layout mode."""

    AUTO = "auto"
    FIXED = "fixed"
    FREE = "free"
    LISTING = "listing"


def _has_unclosed_quote(text: str) -> bool:
    """Return True if *text* ends inside an unclosed HLASM single-quoted literal."""
    in_quote = False
    idx = 0
    length = len(text)
    while idx < length:
        if text[idx] == "'":
            if in_quote and idx + 1 < length and text[idx + 1] == "'":
                idx += 2
                continue
            in_quote = not in_quote
        idx += 1
    return in_quote


def detect_source_format(raw_source: str) -> SourceFormat:
    """Heuristically choose LISTING (SYSPRINT), FIXED (80-byte card), or FREE format."""
    for raw_line in raw_source.splitlines():
        if _LISTING_HEADER_RE.search(raw_line):
            return SourceFormat.LISTING
    for raw_line in raw_source.splitlines():
        if raw_line.startswith("*") or raw_line.lstrip().startswith(".*"):
            continue
        if len(raw_line.rstrip()) > CARD_WIDTH:
            return SourceFormat.FREE
    return SourceFormat.FIXED


def _normalize_free(raw_lines: list[str]) -> list[LogicalLine]:
    logical_lines: list[LogicalLine] = []
    for idx, raw_line in enumerate(raw_lines, start=1):
        stripped_lead = raw_line.lstrip()
        if raw_line.startswith("*") or stripped_lead.startswith(".*"):
            continue
        logical_lines.append(
            LogicalLine(text=raw_line.rstrip(), start_line=idx, end_line=idx)
        )
    return logical_lines


def _extract_listing_card(
    raw_line: str,
    header_src_col: int | None,
    learned_card_col: int | None,
) -> tuple[str | None, int | None]:
    """Extract the 80-col source card image from an HLASM SYSPRINT body line."""
    prefix_limit = header_src_col + 1 if header_src_col is not None else len(raw_line)
    stmt_match = _LISTING_BODY_STMT_RE.match(raw_line[:prefix_limit])
    if stmt_match is not None:
        card_start = stmt_match.end()
        return raw_line[card_start : card_start + CARD_WIDTH], card_start

    col = learned_card_col if learned_card_col is not None else header_src_col
    if (
        col is not None
        and len(raw_line) > col
        and _LISTING_BLANK_PREFIX_RE.match(raw_line[:col])
    ):
        return raw_line[col : col + CARD_WIDTH], learned_card_col
    return None, learned_card_col


def _normalize_listing(raw_lines: list[str]) -> list[LogicalLine]:
    """Extract and normalize HLASM source cards from an IBM ASMA90 SYSPRINT listing."""
    cards: list[tuple[int, str]] = []
    header_src_col: int | None = None
    learned_card_col: int | None = None
    in_source_section = True

    for idx, raw_line in enumerate(raw_lines, start=1):
        header_match = _LISTING_HEADER_RE.search(raw_line)
        if header_match is not None:
            header_src_col = header_match.start("src")
            in_source_section = True
            continue
        if _LISTING_END_SECTION_RE.search(raw_line):
            in_source_section = False
            continue
        if not in_source_section or _LISTING_SKIP_RE.match(raw_line):
            continue
        card, learned_card_col = _extract_listing_card(
            raw_line, header_src_col, learned_card_col
        )
        if card is not None and card.strip():
            cards.append((idx, card))

    return _fold_fixed_cards(cards)


def _fold_fixed_cards(cards: list[tuple[int, str]]) -> list[LogicalLine]:
    """Fold fixed-80 card images (with 1-based line indices) into logical lines."""
    logical_lines: list[LogicalLine] = []
    chunks: list[str] = []
    start_line = 1
    last_line = 1
    in_continuation = False

    for idx, raw_line in cards:
        last_line = idx
        padded = raw_line.ljust(CARD_WIDTH)

        if not in_continuation:
            stripped_lead = raw_line.lstrip()
            if raw_line.startswith("*") or stripped_lead.startswith(".*"):
                continue

        code_area = padded[:CODE_END_COL]
        has_cont = padded[CONTINUATION_COL_IDX] != " "

        if not in_continuation:
            start_line = idx
            segment = (
                code_area
                if (has_cont and _has_unclosed_quote(code_area))
                else code_area.rstrip()
            )
            chunks = [segment]
        else:
            cont_slice = code_area[CONTINUATION_START_COL:]
            joined_so_far = "".join(chunks) + cont_slice
            segment = (
                cont_slice
                if (has_cont and _has_unclosed_quote(joined_so_far))
                else cont_slice.rstrip()
            )
            chunks.append(segment)

        if has_cont:
            in_continuation = True
        else:
            in_continuation = False
            logical_lines.append(
                LogicalLine(text="".join(chunks), start_line=start_line, end_line=idx)
            )
            chunks = []

    if in_continuation:
        logical_lines.append(
            LogicalLine(
                text="".join(chunks),
                start_line=start_line,
                end_line=last_line,
            )
        )

    return logical_lines


def _normalize_fixed(raw_lines: list[str]) -> list[LogicalLine]:
    return _fold_fixed_cards(list(enumerate(raw_lines, start=1)))


def normalize_hlasm(
    raw_source: str,
    *,
    source_format: SourceFormat = SourceFormat.AUTO,
) -> tuple[str, dict[int, LogicalLine]]:
    """Normalize HLASM source in fixed-80, free, SYSPRINT listing, or auto mode.

    - In fixed mode: strips cols 73-80 sequence numbers and folds col 72 continuations
      (preserving trailing spaces inside continued quoted literals)
    - In listing mode: strips IBM HLASM SYSPRINT location/object-code/STMT columns,
      skips cross-reference tables and page headers, and folds continuations
    - Filters full-line comments ('*' in col 1, '.*' macro comments)
    - Maps logical normalized line numbers back to original source line ranges
    """
    effective_format = (
        detect_source_format(raw_source)
        if source_format is SourceFormat.AUTO
        else source_format
    )
    raw_lines = raw_source.splitlines()
    if effective_format is SourceFormat.FREE:
        logical_lines = _normalize_free(raw_lines)
    elif effective_format is SourceFormat.LISTING:
        logical_lines = _normalize_listing(raw_lines)
    else:
        logical_lines = _normalize_fixed(raw_lines)

    line_map = dict(enumerate(logical_lines, start=1))
    normalized_text = "\n".join(ll.text for ll in logical_lines) + "\n"
    return normalized_text, line_map


__all__ = [
    "CARD_WIDTH",
    "CODE_END_COL",
    "CONTINUATION_COL_IDX",
    "CONTINUATION_START_COL",
    "LogicalLine",
    "SourceFormat",
    "detect_source_format",
    "normalize_hlasm",
]
