"""Intra-CSECT basic-block CFG register and parameter-list dataflow analysis."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Final, Protocol

from ._expr import eval_hlasm_expr, extract_literal_int, extract_vcon_target

_REG_NUM_RE_MAX: Final = 15
_MIN_BINARY_OPERANDS: Final = 2
_BIT16_MASK: Final = 0xFFFF
_BIT32_MASK: Final = 0xFFFFFFFF
_SHIFT_16: Final = 16
_SHIFT_32: Final = 32
_MAX_CFG_ITERATIONS: Final = 64

_UNCOND_BRANCH_OPS: Final[frozenset[str]] = frozenset({"B", "BR", "J", "JLU"})
_COND_BRANCH_OPS: Final[frozenset[str]] = frozenset(
    {
        "BC",
        "BCR",
        "BRC",
        "BRCL",
        "JO",
        "JNO",
        "JZ",
        "JNZ",
        "JE",
        "JNE",
        "JH",
        "JL",
        "JP",
        "JM",
        "JNH",
        "JNL",
        "BO",
        "BNO",
        "BZ",
        "BNZ",
        "BE",
        "BNE",
        "BH",
        "BL",
        "BP",
        "BM",
        "BNH",
        "BNL",
        "BCT",
        "BCTG",
        "BCTR",
        "BRCT",
        "BRCTG",
        "BXH",
        "BXLE",
    }
)
_ALL_BRANCH_OPS: Final[frozenset[str]] = _UNCOND_BRANCH_OPS | _COND_BRANCH_OPS

_LA_OPS: Final[frozenset[str]] = frozenset({"LA", "LAY"})
_REG_IMM_LOAD_OPS: Final[frozenset[str]] = frozenset(
    {"LHI", "LGHI", "LA", "LAY", "LFI", "LGFI", "IIHF", "IILF", "LLILF", "LLILL"}
)
_REG_ZERO_OPS: Final[frozenset[str]] = frozenset({"XR", "XGR", "SR", "SGR", "SLR"})
_REG_COPY_OPS: Final[frozenset[str]] = frozenset(
    {"LR", "LGR", "LLGFR", "LGF", "LFR", "LTR", "LTGR"}
)
_REG_OR_IMM_OPS: Final[frozenset[str]] = frozenset({"OILL", "OILH", "OILF", "OIHF"})
_REG_AND_IMM_OPS: Final[frozenset[str]] = frozenset({"NILL", "NILH", "NILF", "NIHF"})
_REG_ADD_IMM_OPS: Final[frozenset[str]] = frozenset({"AHI", "AGHI", "AFI"})
_REG_MEM_LOAD_OPS: Final[frozenset[str]] = frozenset(
    {"L", "LG", "LH", "LGH", "LLGF", "LY", "LGF", "LARL"}
)
_REG_STORE_OPS: Final[frozenset[str]] = frozenset({"ST", "STG", "STY"})
_VOLATILE_CALL_OPS: Final[frozenset[str]] = frozenset(
    {
        "CALL",
        "BASR",
        "BALR",
        "BAS",
        "BAL",
        "JAS",
        "JASL",
        "BRAS",
        "BRASL",
        "BASSM",
        "LINK",
        "LINKX",
        "ATTACH",
        "ATTACHX",
        "XCTL",
        "XCTLX",
        "SVC",
    }
)
_VOLATILE_REGS: Final[tuple[str, ...]] = ("R0", "R1", "R14", "R15")
_NO_CLOBBER_OPS: Final[frozenset[str]] = frozenset(
    {
        "KM",
        "KMC",
        "KMAC",
        "KMCTR",
        "KMF",
        "KMO",
        "KMA",
        "KIMD",
        "KLMD",
        "KDSA",
        "PRNO",
        "PPNO",
        "PCKMO",
        "PCC",
        "ST",
        "STG",
        "STY",
        "STC",
        "STH",
        "STM",
        "STMG",
        "C",
        "CG",
        "CR",
        "CGR",
        "CHI",
        "CGHI",
        "CL",
        "CLR",
        "CLI",
        "CLC",
        "TM",
        "TML",
        "TMLL",
    }
)


class StmtLike(Protocol):
    @property
    def label(self) -> str: ...
    @property
    def op(self) -> str: ...
    @property
    def operands(self) -> tuple[str, ...]: ...


@dataclass(slots=True)
class RegState:
    """Abstract dataflow state for general-purpose registers and PLIST slots."""

    ints: dict[str, int] = field(default_factory=dict)
    syms: dict[str, str] = field(default_factory=dict)
    plist_syms: dict[str, frozenset[str]] = field(default_factory=dict)

    def copy(self) -> "RegState":
        return RegState(
            ints=dict(self.ints),
            syms=dict(self.syms),
            plist_syms=dict(self.plist_syms),
        )

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, RegState):
            return NotImplemented
        return (
            self.ints == other.ints
            and self.syms == other.syms
            and self.plist_syms == other.plist_syms
        )

    def __hash__(self) -> int:
        return hash(
            (
                frozenset(self.ints.items()),
                frozenset(self.syms.items()),
                frozenset(self.plist_syms.items()),
            )
        )


@dataclass(frozen=True, slots=True)
class StaticSymbols:
    """Read-only Pass-1 symbol tables consulted by the CFG transfer function."""

    equ_symbols: Mapping[str, int]
    dc_ints: Mapping[str, int]
    vcon_map: Mapping[str, str]
    known_data_syms: frozenset[str]


def normalize_reg(token: str) -> str | None:
    """Normalize register tokens like 'R0', '0', 'r15', '15' -> 'R0'..'R15'."""
    tok = token.strip().upper()
    if tok.startswith("R") and tok[1:].isdigit():
        num = int(tok[1:])
        return f"R{num}" if 0 <= num <= _REG_NUM_RE_MAX else None
    if tok.isdigit():
        num = int(tok)
        return f"R{num}" if 0 <= num <= _REG_NUM_RE_MAX else None
    return None


def eval_la_operand(operand: str, equ_symbols: Mapping[str, int]) -> int | None:
    """Evaluate LA/LAY operand only when it is a pure constant (no base/index reg)."""
    text = operand.strip()
    direct = eval_hlasm_expr(text, equ_symbols)
    if direct is not None:
        return direct
    if "(" in text and text.endswith(")"):
        disp_str, rest = text.split("(", maxsplit=1)
        inner_parts = [p.strip() for p in rest[:-1].split(",") if p.strip()]
        if inner_parts and all(normalize_reg(part) == "R0" for part in inner_parts):
            return eval_hlasm_expr(disp_str, equ_symbols)
    return None


def _extract_base_symbol(operand: str) -> str:
    """Extract leading symbol name before '(' or '+'/'-' offset."""
    head = operand.split("(", maxsplit=1)[0].strip()
    for sep in ("+", "-"):
        if sep in head:
            head = head.split(sep, maxsplit=1)[0].strip()
    return head


def _is_unconditional_branch(op: str, operands: Sequence[str]) -> bool:
    if op in _UNCOND_BRANCH_OPS:
        return True
    if op in {"BC", "BCR", "BRC", "BRCL"} and operands:
        return operands[0].strip().upper() in {"15", "X'F'", "X'0F'"}
    return False


def _branch_target_label(op: str, operands: Sequence[str]) -> str | None:
    if not operands or op in {"BR", "BCR", "BCTR"}:
        return None
    if op in {"BC", "BRC", "BRCL", "BCT", "BCTG", "BRCT", "BRCTG"}:
        idx = 1
    elif op in {"BXH", "BXLE"}:
        idx = 2
    else:
        idx = 0
    if idx >= len(operands):
        return None
    cand = operands[idx].strip().upper()
    if "(" in cand or not cand or not (cand[0].isalpha() or cand[0] in "@#$"):
        return None
    return cand


def meet_states(states: Sequence[RegState]) -> RegState:
    """Intersect register and PLIST states across predecessor CFG edges."""
    if not states:
        return RegState()
    if len(states) == 1:
        return states[0].copy()

    first = states[0]
    ints = {
        reg: val
        for reg, val in first.ints.items()
        if all(s.ints.get(reg) == val for s in states[1:])
    }
    syms = {
        reg: sym
        for reg, sym in first.syms.items()
        if all(s.syms.get(reg) == sym for s in states[1:])
    }
    plist_syms: dict[str, frozenset[str]] = {}
    for plist, p_syms in first.plist_syms.items():
        common = set(p_syms)
        for other in states[1:]:
            common &= other.plist_syms.get(plist, frozenset())
        if common:
            plist_syms[plist] = frozenset(common)
    return RegState(ints=ints, syms=syms, plist_syms=plist_syms)


def _set_int(state: RegState, reg: str, value: int | None) -> None:
    state.syms.pop(reg, None)
    if value is None:
        state.ints.pop(reg, None)
    else:
        state.ints[reg] = value


def _set_sym(state: RegState, reg: str, sym: str) -> None:
    state.ints.pop(reg, None)
    state.syms[reg] = sym


def _apply_or_imm(state: RegState, op: str, dst: str, imm: int | None) -> None:
    cur = state.ints.get(dst)
    if cur is None or imm is None:
        _set_int(state, dst, None)
        return
    if op == "OILH":
        shifted = (imm & _BIT16_MASK) << _SHIFT_16
    elif op == "OIHF":
        shifted = (imm & _BIT32_MASK) << _SHIFT_32
    else:
        shifted = imm
    _set_int(state, dst, cur | shifted)


def _apply_and_imm(state: RegState, op: str, dst: str, imm: int | None) -> None:
    cur = state.ints.get(dst)
    if cur is None or imm is None:
        _set_int(state, dst, None)
        return
    if op == "NILL":
        mask = (~_BIT16_MASK) | (imm & _BIT16_MASK)
    elif op == "NILH":
        mask = (~(_BIT16_MASK << _SHIFT_16)) | ((imm & _BIT16_MASK) << _SHIFT_16)
    elif op == "NILF":
        mask = (~_BIT32_MASK) | (imm & _BIT32_MASK)
    else:
        mask = (~(_BIT32_MASK << _SHIFT_32)) | ((imm & _BIT32_MASK) << _SHIFT_32)
    _set_int(state, dst, cur & mask)


def _apply_mem_load(
    state: RegState, dst: str, src_op: str, static: StaticSymbols
) -> None:
    vcon_target = extract_vcon_target(src_op)
    if vcon_target is not None:
        _set_sym(state, dst, vcon_target)
        return
    base_sym = _extract_base_symbol(src_op)
    if base_sym in static.vcon_map:
        _set_sym(state, dst, static.vcon_map[base_sym])
        return
    lit_int = extract_literal_int(src_op, static.equ_symbols)
    if lit_int is not None:
        _set_int(state, dst, lit_int)
        return
    if base_sym in static.dc_ints:
        _set_int(state, dst, static.dc_ints[base_sym])
        return
    if base_sym in static.known_data_syms:
        _set_sym(state, dst, base_sym)
        return
    _set_int(state, dst, None)


def _apply_la_op(state: RegState, dst: str, src_op: str, static: StaticSymbols) -> None:
    val = eval_la_operand(src_op, static.equ_symbols)
    if val is not None:
        _set_int(state, dst, val)
        return
    base_sym = _extract_base_symbol(src_op)
    if base_sym and (base_sym[0].isalpha() or base_sym[0] in "@#$"):
        if base_sym in static.vcon_map:
            _set_sym(state, dst, static.vcon_map[base_sym])
        else:
            _set_sym(state, dst, base_sym)
    else:
        _set_int(state, dst, None)


def _clear_volatile(state: RegState) -> None:
    for reg in _VOLATILE_REGS:
        state.ints.pop(reg, None)
        state.syms.pop(reg, None)


def _apply_copy_op(state: RegState, dst: str, src_operand: str) -> None:
    src = normalize_reg(src_operand)
    if src is not None and src in state.syms:
        _set_sym(state, dst, state.syms[src])
    else:
        _set_int(state, dst, state.ints.get(src) if src else None)


def _apply_add_imm(
    state: RegState, dst: str, src_operand: str, static: StaticSymbols
) -> None:
    imm = eval_hlasm_expr(src_operand, static.equ_symbols)
    cur = state.ints.get(dst)
    val = (cur + imm) if (cur is not None and imm is not None) else None
    _set_int(state, dst, val)


def _apply_imm_alu_op(
    state: RegState, op: str, dst: str, src_op: str, static: StaticSymbols
) -> bool:
    if op in _LA_OPS:
        _apply_la_op(state, dst, src_op, static)
    elif op in _REG_IMM_LOAD_OPS:
        _set_int(state, dst, eval_hlasm_expr(src_op, static.equ_symbols))
    elif op in _REG_OR_IMM_OPS:
        _apply_or_imm(state, op, dst, eval_hlasm_expr(src_op, static.equ_symbols))
    elif op in _REG_AND_IMM_OPS:
        _apply_and_imm(state, op, dst, eval_hlasm_expr(src_op, static.equ_symbols))
    elif op in _REG_ADD_IMM_OPS:
        _apply_add_imm(state, dst, src_op, static)
    else:
        return False
    return True


def _apply_alu_op(
    state: RegState,
    op: str,
    dst: str,
    operands: tuple[str, ...],
    static: StaticSymbols,
) -> None:
    if len(operands) < _MIN_BINARY_OPERANDS:
        if op not in _NO_CLOBBER_OPS:
            _set_int(state, dst, None)
        return

    src_op = operands[1]
    if _apply_imm_alu_op(state, op, dst, src_op, static):
        return
    if op in _REG_ZERO_OPS:
        _set_int(state, dst, 0 if normalize_reg(src_op) == dst else None)
    elif op in _REG_COPY_OPS:
        _apply_copy_op(state, dst, src_op)
    elif op in _REG_MEM_LOAD_OPS:
        _apply_mem_load(state, dst, src_op, static)
    elif op not in _NO_CLOBBER_OPS:
        _set_int(state, dst, None)


def _apply_store_op(state: RegState, operands: tuple[str, ...]) -> None:
    if len(operands) < _MIN_BINARY_OPERANDS:
        return
    src_reg = normalize_reg(operands[0])
    if src_reg is None or src_reg not in state.syms:
        return
    plist_sym = _extract_base_symbol(operands[1])
    if plist_sym and (plist_sym[0].isalpha() or plist_sym[0] in "@#$"):
        existing = state.plist_syms.get(plist_sym, frozenset())
        state.plist_syms[plist_sym] = existing | {state.syms[src_reg]}


def _apply_load_macro(state: RegState, operands: tuple[str, ...]) -> None:
    _clear_volatile(state)
    for operand in operands:
        upper = operand.upper()
        if upper.startswith("EP="):
            ep = upper[3:].strip()
            if ep:
                _set_sym(state, "R0", ep)


def transfer_statement(
    state: RegState, stmt: StmtLike, static: StaticSymbols
) -> RegState:
    """Return the abstract register/PLIST state immediately AFTER *stmt* executes."""
    nxt = state.copy()
    op = stmt.op
    operands = stmt.operands

    if op in {"DC", "DS", "EQU"}:
        return nxt
    if op == "LOAD":
        _apply_load_macro(nxt, operands)
        return nxt
    if op in _VOLATILE_CALL_OPS:
        _clear_volatile(nxt)
        return nxt
    if op in _REG_STORE_OPS:
        _apply_store_op(nxt, operands)
        return nxt
    if op in _ALL_BRANCH_OPS:
        if (
            op in {"BCT", "BCTG", "BCTR", "BRCT", "BRCTG"}
            and operands
            and (reg := normalize_reg(operands[0])) is not None
        ):
            _set_int(nxt, reg, None)
        return nxt
    if operands and (dst := normalize_reg(operands[0])) is not None:
        _apply_alu_op(nxt, op, dst, operands, static)
    return nxt


def _build_basic_blocks(
    stmts: Sequence[StmtLike],
) -> tuple[list[tuple[int, int]], dict[int, list[int]]]:
    """Partition *stmts* into basic block index ranges [start, end) and predecessors."""
    n = len(stmts)
    if n == 0:
        return [], {}

    leaders: set[int] = {0}
    label_to_stmt: dict[str, int] = {}
    for idx, stmt in enumerate(stmts):
        if stmt.label:
            leaders.add(idx)
            label_to_stmt.setdefault(stmt.label, idx)
        if stmt.op in _ALL_BRANCH_OPS and idx + 1 < n:
            leaders.add(idx + 1)

    sorted_leaders = sorted(leaders)
    blocks: list[tuple[int, int]] = [
        (
            sorted_leaders[i],
            sorted_leaders[i + 1] if i + 1 < len(sorted_leaders) else n,
        )
        for i in range(len(sorted_leaders))
    ]
    stmt_to_block = {start: b_idx for b_idx, (start, _) in enumerate(blocks)}

    preds: dict[int, list[int]] = {i: [] for i in range(len(blocks))}
    for b_idx, (_, end) in enumerate(blocks):
        last = stmts[end - 1]
        is_uncond = _is_unconditional_branch(last.op, last.operands)
        if not is_uncond and b_idx + 1 < len(blocks):
            preds[b_idx + 1].append(b_idx)
        if last.op in _ALL_BRANCH_OPS:
            target = _branch_target_label(last.op, last.operands)
            if target is not None and target in label_to_stmt:
                tgt_block = stmt_to_block[label_to_stmt[target]]
                if b_idx not in preds[tgt_block]:
                    preds[tgt_block].append(b_idx)

    return blocks, preds


def _block_entry_state(
    b_idx: int,
    preds: Mapping[int, list[int]],
    block_out: Sequence[RegState | None],
    *,
    is_labeled: bool,
) -> RegState | None:
    pred_outs = [s for p in preds[b_idx] if (s := block_out[p]) is not None]
    if b_idx == 0:
        return meet_states([RegState(), *pred_outs]) if pred_outs else RegState()
    if pred_outs:
        return meet_states(pred_outs)
    if any(p != b_idx for p in preds[b_idx]):
        return None
    return RegState() if is_labeled else None


def _transfer_block(
    in_state: RegState,
    stmts: Sequence[StmtLike],
    start: int,
    end: int,
    static: StaticSymbols,
) -> RegState:
    cur = in_state
    for idx in range(start, end):
        cur = transfer_statement(cur, stmts[idx], static)
    return cur


def compute_csect_entry_states(
    stmts: Sequence[StmtLike], static: StaticSymbols
) -> list[RegState]:
    """Compute fixed-point register/PLIST state immediately BEFORE each statement."""
    n = len(stmts)
    if n == 0:
        return []

    blocks, preds = _build_basic_blocks(stmts)
    num_blocks = len(blocks)
    block_in: list[RegState | None] = [None] * num_blocks
    block_out: list[RegState | None] = [None] * num_blocks
    block_in[0] = RegState()

    for _ in range(_MAX_CFG_ITERATIONS):
        changed = False
        for b_idx, (start, end) in enumerate(blocks):
            in_state = _block_entry_state(
                b_idx, preds, block_out, is_labeled=bool(stmts[start].label)
            )
            if in_state is None:
                continue
            if block_in[b_idx] != in_state or block_out[b_idx] is None:
                block_in[b_idx] = in_state
                out_state = _transfer_block(in_state, stmts, start, end, static)
                if block_out[b_idx] != out_state:
                    block_out[b_idx] = out_state
                    changed = True
        if not changed:
            break

    stmt_states: list[RegState] = [RegState() for _ in range(n)]
    for b_idx, (start, end) in enumerate(blocks):
        cur = block_in[b_idx] or RegState()
        for idx in range(start, end):
            stmt_states[idx] = cur
            cur = transfer_statement(cur, stmts[idx], static)
    return stmt_states


__all__ = [
    "RegState",
    "StaticSymbols",
    "compute_csect_entry_states",
    "eval_la_operand",
    "meet_states",
    "normalize_reg",
    "transfer_statement",
]
