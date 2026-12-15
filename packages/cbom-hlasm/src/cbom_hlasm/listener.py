"""ANTLR4 parse-tree listener extracting cryptographic findings from HLASM."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Final

from ._cfg import (
    RegState,
    StaticSymbols,
    compute_csect_entry_states,
    normalize_reg,
)
from ._expr import (
    compute_dc_bit_length,
    eval_hlasm_expr,
    extract_dc_rule_tokens,
    extract_literal_int,
    extract_vcon_target,
)
from .generated.HLASMCryptoListener import HLASMCryptoListener
from .generated.HLASMCryptoParser import HLASMCryptoParser

if TYPE_CHECKING:
    from .config import CustomMacroRule
from .knowledge_base import (
    ATTLS_SYMBOLS,
    CPACF_DEFAULTS,
    CPACF_FUNCTION_CODES,
    DC_VALUE_OPERAND_RE,
    GSK_SYMBOL_RE,
    ICSF_RULE_KEY_SIZES,
    ICSF_RULE_KEYWORDS,
    ICSF_RULE_MODES,
    ICSF_RULE_PADDINGS,
    ICSF_SERVICES,
    KEY_MATERIAL_LABEL_RE,
    NON_MATERIAL_LABEL_SUFFIX_RE,
    PKCS11_MECHANISMS,
    RACF_SERVICES,
    CpacfSpec,
    classify_gsk_symbol,
    parse_gsk_cipher_specs,
)
from .models import (
    AssetType,
    CipherMode,
    CipherSuiteSpec,
    CryptoFinding,
    CryptoPrimitive,
    ExecutionEnvironment,
    LogicalLine,
    MaterialType,
)

_REG_MEM_LOAD_OPS: Final = frozenset({"L", "LG", "LH", "LGH", "LLGF", "LY", "LARL"})
_INDIRECT_CALL_OPS: Final = frozenset({"BASR", "BALR", "BASSM"})
_DIRECT_EP_OPS: Final = frozenset(
    {"LINK", "LINKX", "ATTACH", "ATTACHX", "XCTL", "XCTLX"}
)
_SECTION_DIRECTIVES: Final = frozenset({"CSECT", "RSECT", "START"})
_SYSTEM_SSL_OPS: Final = (
    frozenset({"CALL", "DC", "BRASL"}) | _INDIRECT_CALL_OPS | _DIRECT_EP_OPS
)
_MIN_BINARY_OPERANDS: Final = 2
_CPACF_FUNC_CODE_MASK: Final = 0x7F
_CPACF_DECRYPT_MODIFIER_BIT: Final = 0x80
_CPACF_BYTE_MASK: Final = 0xFF
_HEX_KEY_MIN_BITS: Final = 64
_MAX_EQU_PASSES: Final = 4
_IDENTIFIER_RE: Final[re.Pattern[str]] = re.compile(r"\b[A-Z@#$_.][A-Z0-9@#$_.]*\b")
_EP_KW_RE: Final[re.Pattern[str]] = re.compile(r"^EP=([A-Z@#$_.][A-Z0-9@#$_.]*)$")
_MF_E_RE: Final[re.Pattern[str]] = re.compile(r"^MF=\(E,\(?([A-Z@#$_.0-9]+)\)?\)$")
_DC_ADDR_LIST_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:\d*)(?:A|AD|AL4|AL8)\(([^()]+)\)$"
)
_DC_CHAR_OPERAND_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:\d*)C(?:L(?P<len>\d+))?'(?P<val>[^']*)'$"
)
_ICSF_KEY_LABEL_LEN: Final = 64
_ICSF_KEY_LABEL_RE: Final[re.Pattern[str]] = re.compile(
    r"^[A-Z@#$][A-Z0-9@#$.\-_]{1,63}$"
)
_PKCS11_MECH_PADDING: Final[Mapping[str, str]] = {
    "CKM_AES_CBC_PAD": "pkcs7",
    "CKM_RSA_PKCS_OAEP": "oaep",
    "CKM_RSA_PKCS": "pkcs1v15",
}


def _resolve_pkcs11_mechanism(
    operand_tokens: Sequence[str],
) -> tuple[CpacfSpec | None, CipherMode | None, str | None]:
    for tok in operand_tokens:
        if tok in PKCS11_MECHANISMS:
            spec = PKCS11_MECHANISMS[tok]
            return spec, spec.mode, _PKCS11_MECH_PADDING.get(tok)
    return None, None, None


@dataclass(frozen=True, slots=True)
class _ParsedStmt:
    label: str
    op: str
    operands: tuple[str, ...]
    orig_lines: tuple[int, ...]
    snippet: str


@dataclass(frozen=True, slots=True)
class _IcsfRuleResolution:
    rule_tokens: tuple[str, ...]
    alg_spec: CpacfSpec | None
    mode: CipherMode | None
    padding: str | None
    key_size: tuple[str, int, int] | None


@dataclass(slots=True)
class SymbolContext:
    """Reusable symbol tables populated from COPY members or prior passes."""

    equ_symbols: dict[str, int] = field(default_factory=dict)
    dc_rule_tokens: dict[str, tuple[str, ...]] = field(default_factory=dict)
    dc_ints: dict[str, int] = field(default_factory=dict)
    vcon_map: dict[str, str] = field(default_factory=dict)
    dc_strings: dict[str, str] = field(default_factory=dict)
    dc_key_labels: dict[str, str] = field(default_factory=dict)
    addr_list_syms: dict[str, tuple[str, ...]] = field(default_factory=dict)


def _resolve_cpacf_functions(spec: CpacfSpec, *, is_decrypt: bool) -> tuple[str, ...]:
    if not spec.supports_decrypt_modifier:
        return spec.functions
    if spec.primitive is CryptoPrimitive.AE:
        return ("decrypt", "verify") if is_decrypt else ("encrypt", "tag")
    return ("decrypt",) if is_decrypt else ("encrypt",)


def _classify_material_type(label: str) -> MaterialType:
    if "NONCE" in label:
        return MaterialType.NONCE
    if re.search(r"(?:^|_)IV(?:$|_|\d)", label):
        return MaterialType.INITIALIZATION_VECTOR
    if "SALT" in label:
        return MaterialType.SALT
    if "SEED" in label:
        return MaterialType.SEED
    return MaterialType.SECRET_KEY


class HLASMCBOMListener(HLASMCryptoListener):
    """Two-pass parse-tree listener extracting cryptographic findings from HLASM."""

    def __init__(
        self,
        file_path: str,
        line_map: Mapping[int, LogicalLine],
        *,
        initial_symbols: SymbolContext | None = None,
        custom_macros: Mapping[str, CustomMacroRule] | None = None,
    ) -> None:
        self.file_path = file_path
        self.line_map = line_map
        self.findings: list[CryptoFinding] = []
        self._custom_macros: dict[str, CustomMacroRule] = (
            {k.upper(): v for k, v in custom_macros.items()} if custom_macros else {}
        )
        self.equ_symbols: dict[str, int] = (
            dict(initial_symbols.equ_symbols) if initial_symbols else {}
        )
        self.dc_rule_tokens: dict[str, tuple[str, ...]] = (
            dict(initial_symbols.dc_rule_tokens) if initial_symbols else {}
        )
        self.dc_ints: dict[str, int] = (
            dict(initial_symbols.dc_ints) if initial_symbols else {}
        )
        self.vcon_map: dict[str, str] = (
            dict(initial_symbols.vcon_map) if initial_symbols else {}
        )
        self.dc_strings: dict[str, str] = (
            dict(initial_symbols.dc_strings) if initial_symbols else {}
        )
        self.dc_key_labels: dict[str, str] = (
            dict(initial_symbols.dc_key_labels) if initial_symbols else {}
        )
        self.addr_list_syms: dict[str, tuple[str, ...]] = (
            dict(initial_symbols.addr_list_syms) if initial_symbols else {}
        )
        self._statements: list[_ParsedStmt] = []
        self._vcon_defs: dict[str, tuple[str, _ParsedStmt, str | None]] = {}
        self._deferred_loads: list[tuple[str, _ParsedStmt, str | None]] = []
        self._called_services: set[str] = set()
        self._current_csect: str | None = None
        self._reg_state: RegState = RegState()

    def export_symbols(self) -> SymbolContext:
        """Return symbol tables collected during parsing (for COPY propagation)."""
        return SymbolContext(
            equ_symbols=dict(self.equ_symbols),
            dc_rule_tokens=dict(self.dc_rule_tokens),
            dc_ints=dict(self.dc_ints),
            vcon_map=dict(self.vcon_map),
            dc_strings=dict(self.dc_strings),
            dc_key_labels=dict(self.dc_key_labels),
            addr_list_syms=dict(self.addr_list_syms),
        )

    def _resolve_source_location(
        self, ctx: HLASMCryptoParser.StatementContext
    ) -> tuple[tuple[int, ...], str]:
        norm_line: int = ctx.start.line
        orig_info = self.line_map.get(norm_line)
        if orig_info is not None:
            orig_lines = tuple(range(orig_info.start_line, orig_info.end_line + 1))
            snippet = orig_info.text.strip()
        else:
            orig_lines = (norm_line,)
            snippet = str(ctx.getText()).strip()
        return orig_lines, snippet

    def enterStatement(self, ctx: HLASMCryptoParser.StatementContext) -> None:
        if not ctx.operation():
            return
        orig_lines, snippet = self._resolve_source_location(ctx)
        label = str(ctx.label().getText()).upper() if ctx.label() else ""
        op = str(ctx.operation().getText()).upper()
        operands = (
            tuple(str(o.getText()).upper() for o in ctx.operandList().operand())
            if ctx.operandList()
            else ()
        )
        self._statements.append(_ParsedStmt(label, op, operands, orig_lines, snippet))

    def exitProgram(self, _ctx: HLASMCryptoParser.ProgramContext) -> None:
        self._collect_symbol_tables()
        self._analyze_statements()
        self._emit_uncalled_vcons()

    def _resolve_equ_symbols(self) -> None:
        pending = [
            (stmt.label, stmt.operands[0])
            for stmt in self._statements
            if stmt.op == "EQU" and stmt.label and stmt.operands
        ]
        for _ in range(_MAX_EQU_PASSES):
            if not pending:
                break
            remaining: list[tuple[str, str]] = []
            progressed = False
            for label, expr in pending:
                val = eval_hlasm_expr(expr, self.equ_symbols)
                if val is not None:
                    self.equ_symbols[label] = val
                    progressed = True
                else:
                    remaining.append((label, expr))
            pending = remaining
            if not progressed:
                break

    def _record_dc_char_operand(self, label: str, operand: str) -> None:
        char_match = _DC_CHAR_OPERAND_RE.match(operand)
        if char_match is None:
            return
        raw_val = char_match.group("val").strip()
        if not raw_val:
            return
        self.dc_strings[label] = raw_val
        declared_len = int(char_match.group("len")) if char_match.group("len") else None
        if (
            declared_len == _ICSF_KEY_LABEL_LEN
            and _ICSF_KEY_LABEL_RE.fullmatch(raw_val)
            and raw_val not in ICSF_RULE_KEYWORDS
            and raw_val not in ICSF_RULE_MODES
        ):
            self.dc_key_labels[label] = raw_val

    def _extract_addr_list_tokens(self, operands: Sequence[str]) -> list[str]:
        addr_syms: list[str] = []
        for operand in operands:
            addr_match = _DC_ADDR_LIST_RE.match(operand)
            if addr_match is not None:
                for tok in _IDENTIFIER_RE.findall(addr_match.group(1)):
                    if tok not in addr_syms:
                        addr_syms.append(tok)
        return addr_syms

    def _record_dc_symbols(self, stmt: _ParsedStmt, csect: str | None) -> None:
        rule_tokens = extract_dc_rule_tokens(stmt.operands)
        if rule_tokens:
            self.dc_rule_tokens[stmt.label] = rule_tokens

        int_val = extract_literal_int(stmt.operands[0], self.equ_symbols)
        if int_val is not None:
            self.dc_ints[stmt.label] = int_val

        for operand in stmt.operands:
            self._record_dc_char_operand(stmt.label, operand)
            target = extract_vcon_target(operand)
            if target is not None:
                self.vcon_map[stmt.label] = target
                self._vcon_defs[stmt.label] = (target, stmt, csect)

        addr_syms = self._extract_addr_list_tokens(stmt.operands)
        if addr_syms:
            self.addr_list_syms[stmt.label] = tuple(addr_syms)

    def _collect_symbol_tables(self) -> None:
        self._resolve_equ_symbols()
        csect: str | None = None
        last_addr_label: str | None = None
        for stmt in self._statements:
            if stmt.op in _SECTION_DIRECTIVES and stmt.label:
                csect = stmt.label
                last_addr_label = None
            elif stmt.op == "CALL" and stmt.label and "MF=L" in stmt.operands:
                joined = ",".join(o for o in stmt.operands if o != "MF=L")
                syms = tuple(dict.fromkeys(_IDENTIFIER_RE.findall(joined)))
                if syms:
                    self.addr_list_syms[stmt.label] = syms
                last_addr_label = None
            elif stmt.op == "DC" and stmt.operands:
                last_addr_label = self._collect_dc_stmt(stmt, csect, last_addr_label)
            else:
                last_addr_label = None

    def _collect_dc_stmt(
        self, stmt: _ParsedStmt, csect: str | None, last_addr_label: str | None
    ) -> str | None:
        if stmt.label:
            self._record_dc_symbols(stmt, csect)
            return stmt.label if stmt.label in self.addr_list_syms else None
        if last_addr_label is not None:
            extra = self._extract_addr_list_tokens(stmt.operands)
            if extra:
                merged = dict.fromkeys((*self.addr_list_syms[last_addr_label], *extra))
                self.addr_list_syms[last_addr_label] = tuple(merged)
        return last_addr_label

    def _split_csect_groups(self) -> list[tuple[str | None, list[_ParsedStmt]]]:
        groups: list[tuple[str | None, list[_ParsedStmt]]] = []
        current_csect: str | None = None
        current_stmts: list[_ParsedStmt] = []
        for stmt in self._statements:
            if stmt.op in _SECTION_DIRECTIVES:
                if current_stmts:
                    groups.append((current_csect, current_stmts))
                    current_stmts = []
                if stmt.label:
                    current_csect = stmt.label
                continue
            current_stmts.append(stmt)
        if current_stmts:
            groups.append((current_csect, current_stmts))
        return groups

    def _resolve_plist_names(self, stmt: _ParsedStmt) -> list[str]:
        plist_names: list[str] = []
        for operand in stmt.operands:
            mf_match = _MF_E_RE.match(operand)
            if mf_match is None:
                continue
            raw_target = mf_match.group(1)
            reg = normalize_reg(raw_target)
            target = (
                self._reg_state.syms[reg]
                if (reg is not None and reg in self._reg_state.syms)
                else raw_target
            )
            plist_names.append(target)
        if stmt.op in _INDIRECT_CALL_OPS and "R1" in self._reg_state.syms:
            r1_sym = self._reg_state.syms["R1"]
            if r1_sym not in plist_names:
                plist_names.append(r1_sym)
        return plist_names

    def _expand_plist_tokens(
        self, stmt: _ParsedStmt, operand_tokens: tuple[str, ...]
    ) -> tuple[str, ...]:
        plist_names = self._resolve_plist_names(stmt)
        if not plist_names:
            return operand_tokens

        seen = dict.fromkeys(operand_tokens)
        for plist in plist_names:
            for sym in self.addr_list_syms.get(plist, ()):
                seen.setdefault(sym, None)
            for sym in sorted(self._reg_state.plist_syms.get(plist, frozenset())):
                seen.setdefault(sym, None)
        return tuple(seen)

    def _analyze_statements(self) -> None:
        known_data_syms = frozenset(
            set(self.dc_rule_tokens)
            | set(self.dc_key_labels)
            | set(self.dc_strings)
            | set(self.addr_list_syms)
        )
        static = StaticSymbols(
            equ_symbols=self.equ_symbols,
            dc_ints=self.dc_ints,
            vcon_map=self.vcon_map,
            known_data_syms=known_data_syms,
        )
        for csect_name, csect_stmts in self._split_csect_groups():
            self._current_csect = csect_name
            entry_states = compute_csect_entry_states(csect_stmts, static)
            for stmt, state in zip(csect_stmts, entry_states, strict=True):
                self._reg_state = state
                self._analyze_single_statement(stmt)

    def _analyze_single_statement(self, stmt: _ParsedStmt) -> None:
        if stmt.op in {"EQU", "DS"}:
            return

        joined_operands = ",".join(stmt.operands)
        operand_tokens = tuple(dict.fromkeys(_IDENTIFIER_RE.findall(joined_operands)))

        self._check_cpacf(stmt)

        if stmt.op == "DC":
            self._check_hardcoded_material(stmt)
            self._check_system_ssl(stmt, joined_operands, operand_tokens)
            self._check_attls(stmt, operand_tokens)
            return

        if stmt.op == "LOAD":
            for operand in stmt.operands:
                ep_match = _EP_KW_RE.match(operand)
                if ep_match:
                    self._deferred_loads.append(
                        (ep_match.group(1), stmt, self._current_csect)
                    )
            return

        # Expand MF=(E,PLIST), MF=L, DC A(...), and R1 parameter lists for calls.
        expanded_tokens = self._expand_plist_tokens(stmt, operand_tokens)
        resolved_targets = self._extract_call_targets(stmt, operand_tokens)
        self._check_icsf(stmt, resolved_targets, expanded_tokens)
        self._check_racf(stmt, resolved_targets)
        self._check_system_ssl(
            stmt,
            joined_operands,
            expanded_tokens,
            extra_syms=resolved_targets,
        )
        self._check_attls(stmt, expanded_tokens)
        self._check_custom_macro(stmt)

    def _check_custom_macro(self, stmt: _ParsedStmt) -> None:
        rule = self._custom_macros.get(stmt.op)
        if rule is None:
            return
        self.findings.append(
            CryptoFinding(
                asset_type=rule.asset_type,
                name=rule.name,
                primitive=rule.primitive,
                parameter_set_id=rule.parameter_set_id,
                mode=rule.mode,
                curve=rule.curve,
                execution_environment=rule.execution_environment,
                classical_security_level=rule.classical_security_level,
                nist_quantum_security_level=rule.nist_quantum_security_level,
                oid=rule.oid,
                crypto_functions=rule.crypto_functions,
                protocol_version=rule.protocol_version,
                material_type=rule.material_type,
                csect=self._current_csect,
                properties=(("cbom:hlasm:custom-macro", rule.opcode),),
                file_path=self.file_path,
                line_numbers=stmt.orig_lines,
                symbols=(stmt.op,),
                context_snippet=stmt.snippet,
            )
        )

    def _extract_indirect_reg_target(self, stmt: _ParsedStmt) -> str | None:
        raw_reg: str | None = None
        if stmt.op in _INDIRECT_CALL_OPS and len(stmt.operands) >= _MIN_BINARY_OPERANDS:
            raw_reg = stmt.operands[1]
        elif (
            stmt.op == "CALL"
            and stmt.operands
            and stmt.operands[0].startswith("(")
            and stmt.operands[0].endswith(")")
        ):
            raw_reg = stmt.operands[0][1:-1]
        target_reg = normalize_reg(raw_reg) if raw_reg is not None else None
        return self._reg_state.syms.get(target_reg) if target_reg else None

    def _extract_call_targets(
        self, stmt: _ParsedStmt, operand_tokens: tuple[str, ...]
    ) -> tuple[str, ...]:
        targets: list[str] = []

        if (reg_sym := self._extract_indirect_reg_target(stmt)) is not None:
            targets.append(reg_sym)
            self._called_services.add(reg_sym)

        if stmt.op in _DIRECT_EP_OPS:
            for operand in stmt.operands:
                ep_match = _EP_KW_RE.match(operand)
                if ep_match:
                    sym = ep_match.group(1)
                    targets.append(sym)
                    self._called_services.add(sym)

        is_call_site = stmt.op not in _REG_MEM_LOAD_OPS
        for token in operand_tokens:
            if token not in targets:
                targets.append(token)
                if is_call_site and (token in ICSF_SERVICES or token in RACF_SERVICES):
                    self._called_services.add(token)

        return tuple(targets)

    def _check_cpacf(self, stmt: _ParsedStmt) -> None:
        op = stmt.op
        if op not in CPACF_DEFAULTS:
            return

        r0_val = self._reg_state.ints.get("R0")
        raw_byte = (r0_val & _CPACF_BYTE_MASK) if r0_val is not None else None
        code_table = CPACF_FUNCTION_CODES.get(op, {})

        if raw_byte is not None and (raw_byte & _CPACF_FUNC_CODE_MASK) == 0:
            self.findings.append(
                CryptoFinding(
                    asset_type=AssetType.ALGORITHM,
                    name=f"CPACF-{op}-Query",
                    primitive=CryptoPrimitive.OTHER,
                    execution_environment=ExecutionEnvironment.HARDWARE,
                    crypto_functions=("other",),
                    csect=self._current_csect,
                    properties=(("cbom:hlasm:cpacf-opcode", op),),
                    file_path=self.file_path,
                    line_numbers=stmt.orig_lines,
                    symbols=(op, "R0=0"),
                    context_snippet=stmt.snippet,
                )
            )
            return

        if raw_byte is not None and raw_byte in code_table:
            spec = code_table[raw_byte]
            symbols: tuple[str, ...] = (op, f"R0={raw_byte}")
            functions = _resolve_cpacf_functions(spec, is_decrypt=False)
            unresolved = False
        elif raw_byte is not None and (raw_byte & _CPACF_FUNC_CODE_MASK) in code_table:
            func_code = raw_byte & _CPACF_FUNC_CODE_MASK
            is_decrypt = bool(raw_byte & _CPACF_DECRYPT_MODIFIER_BIT)
            spec = code_table[func_code]
            symbols = (op, f"R0={raw_byte}")
            functions = _resolve_cpacf_functions(spec, is_decrypt=is_decrypt)
            unresolved = False
        else:
            spec = CPACF_DEFAULTS[op]
            symbols = (op,)
            functions = spec.functions
            unresolved = True

        props = (("cbom:hlasm:cpacf-opcode", op), *spec.extra_properties)
        self.findings.append(
            CryptoFinding(
                asset_type=AssetType.ALGORITHM,
                name=spec.variant,
                primitive=spec.primitive,
                parameter_set_id=spec.parameter_set_id,
                mode=spec.mode,
                curve=spec.curve,
                execution_environment=ExecutionEnvironment.HARDWARE,
                classical_security_level=spec.classical_security_level,
                nist_quantum_security_level=spec.nist_quantum_security_level,
                oid=spec.oid,
                crypto_functions=functions,
                csect=self._current_csect,
                unresolved=unresolved,
                properties=props,
                file_path=self.file_path,
                line_numbers=stmt.orig_lines,
                symbols=symbols,
                context_snippet=stmt.snippet,
            )
        )

    def _resolve_icsf_rules(
        self, stmt: _ParsedStmt, operand_tokens: Sequence[str]
    ) -> _IcsfRuleResolution:
        rule_tokens: list[str] = list(extract_dc_rule_tokens(stmt.operands))
        for tok in operand_tokens:
            for rule_tok in self.dc_rule_tokens.get(tok, ()):
                if rule_tok not in rule_tokens:
                    rule_tokens.append(rule_tok)

        alg_spec, mode, padding = _resolve_pkcs11_mechanism(operand_tokens)
        key_size: tuple[str, int, int] | None = None

        for rtok in rule_tokens:
            if alg_spec is None and rtok in ICSF_RULE_KEYWORDS:
                alg_spec = ICSF_RULE_KEYWORDS[rtok]
            if mode is None and rtok in ICSF_RULE_MODES:
                mode = ICSF_RULE_MODES[rtok]
            if padding is None and rtok in ICSF_RULE_PADDINGS:
                padding = ICSF_RULE_PADDINGS[rtok]
            if key_size is None and rtok in ICSF_RULE_KEY_SIZES:
                key_size = ICSF_RULE_KEY_SIZES[rtok]

        return _IcsfRuleResolution(
            rule_tokens=tuple(rule_tokens),
            alg_spec=alg_spec,
            mode=mode,
            padding=padding,
            key_size=key_size,
        )

    def _emit_icsf_key_labels(
        self,
        stmt: _ParsedStmt,
        service_token: str,
        api_family: str,
        operand_tokens: Sequence[str],
    ) -> None:
        key_store = (
            "PKDS"
            if api_family == "cca-pka"
            else ("TKDS" if api_family == "pkcs11" else "CKDS")
        )
        material_type = (
            MaterialType.PRIVATE_KEY
            if api_family == "cca-pka"
            else MaterialType.SECRET_KEY
        )
        for tok in operand_tokens:
            key_label = self.dc_key_labels.get(tok)
            if key_label is None:
                continue
            self.findings.append(
                CryptoFinding(
                    asset_type=AssetType.RELATED_CRYPTO_MATERIAL,
                    name=f"ICSF-Key-Label ({key_label})",
                    material_type=material_type,
                    material_id=key_label,
                    material_state="active",
                    secured_by_mechanism="HSM",
                    csect=self._current_csect,
                    properties=(
                        ("cbom:hlasm:icsf-service", service_token),
                        ("cbom:hlasm:key-store", key_store),
                        ("cbom:hlasm:key-label-symbol", tok),
                    ),
                    file_path=self.file_path,
                    line_numbers=stmt.orig_lines,
                    symbols=(stmt.op, service_token, tok),
                    context_snippet=stmt.snippet,
                )
            )

    def _check_icsf(
        self,
        stmt: _ParsedStmt,
        targets: Sequence[str],
        operand_tokens: Sequence[str],
    ) -> None:
        # Skip plain L R15,=V(CSNB...) loads — those resolve at the BASR/BALR call site.
        if stmt.op in _REG_MEM_LOAD_OPS:
            return
        for token in targets:
            spec = ICSF_SERVICES.get(token)
            if spec is None:
                continue
            res = self._resolve_icsf_rules(stmt, operand_tokens)
            name = spec.name
            primitive = spec.primitive
            mode = res.mode
            parameter_set_id: str | None = None
            curve: str | None = None
            oid: str | None = None
            classical_level: int | None = None
            quantum_level: int | None = spec.nist_quantum_security_level
            unresolved = False

            if res.alg_spec is not None:
                alg = res.alg_spec
                mode_suffix = (
                    f"-{mode.upper()}"
                    if mode is not None and not alg.variant.endswith(mode.upper())
                    else ""
                )
                size_suffix = (
                    f"-{res.key_size[0]}"
                    if res.key_size is not None and alg.parameter_set_id is None
                    else ""
                )
                name = f"{alg.variant}{size_suffix}{mode_suffix} ({token})"
                primitive = (
                    CryptoPrimitive.AE if mode is CipherMode.GCM else alg.primitive
                )
                parameter_set_id = (
                    res.key_size[0]
                    if res.key_size is not None and alg.parameter_set_id is None
                    else alg.parameter_set_id
                )
                curve = alg.curve
                oid = alg.oid
                classical_level = (
                    res.key_size[1]
                    if res.key_size is not None and alg.parameter_set_id is None
                    else alg.classical_security_level
                )
                quantum_level = (
                    res.key_size[2]
                    if res.key_size is not None and alg.parameter_set_id is None
                    else alg.nist_quantum_security_level
                )
            elif spec.primitive in {
                CryptoPrimitive.BLOCK_CIPHER,
                CryptoPrimitive.HASH,
                CryptoPrimitive.MAC,
                CryptoPrimitive.SIGNATURE,
                CryptoPrimitive.PKE,
                CryptoPrimitive.KEY_AGREE,
            }:
                unresolved = spec.nist_quantum_security_level is None

            props: list[tuple[str, str]] = [
                ("cbom:hlasm:icsf-service", token),
                ("cbom:hlasm:icsf-api", spec.api_family),
                ("cbom:hlasm:addressing-mode", spec.addressing_mode),
            ]
            if res.rule_tokens:
                props.append(("cbom:hlasm:rule-array", ",".join(res.rule_tokens)))

            self.findings.append(
                CryptoFinding(
                    asset_type=AssetType.ALGORITHM,
                    name=name,
                    primitive=primitive,
                    parameter_set_id=parameter_set_id,
                    mode=mode,
                    curve=curve,
                    padding=res.padding,
                    execution_environment=spec.execution_environment,
                    classical_security_level=classical_level,
                    nist_quantum_security_level=quantum_level,
                    oid=oid,
                    crypto_functions=spec.functions,
                    csect=self._current_csect,
                    unresolved=unresolved,
                    properties=tuple(props),
                    file_path=self.file_path,
                    line_numbers=stmt.orig_lines,
                    symbols=(stmt.op, token),
                    context_snippet=stmt.snippet,
                )
            )
            self._emit_icsf_key_labels(stmt, token, spec.api_family, operand_tokens)

    def _check_racf(self, stmt: _ParsedStmt, targets: Sequence[str]) -> None:
        if stmt.op in _REG_MEM_LOAD_OPS:
            return
        for token in targets:
            spec = RACF_SERVICES.get(token)
            if spec is None:
                continue
            self.findings.append(
                CryptoFinding(
                    asset_type=AssetType.RELATED_CRYPTO_MATERIAL,
                    name=spec.name,
                    material_type=spec.material_type,
                    csect=self._current_csect,
                    properties=(
                        ("cbom:hlasm:racf-service", token),
                        ("cbom:hlasm:material-kind", spec.service_kind),
                    ),
                    file_path=self.file_path,
                    line_numbers=stmt.orig_lines,
                    symbols=(stmt.op, token),
                    context_snippet=stmt.snippet,
                )
            )

    def _resolve_gsk_cipher_suites(
        self,
        stmt: _ParsedStmt,
        sym: str,
        operand_tokens: Sequence[str],
    ) -> tuple[CipherSuiteSpec, ...]:
        if "CIPHER_SPEC" not in sym:
            return ()
        expanded = "EXPANDED" in sym
        if stmt.op == "DC" and stmt.label in self.dc_strings:
            return parse_gsk_cipher_specs(
                self.dc_strings[stmt.label], expanded=expanded
            )
        for tok in operand_tokens:
            if tok in self.dc_strings:
                suites = parse_gsk_cipher_specs(self.dc_strings[tok], expanded=expanded)
                if suites:
                    return suites
        return ()

    def _emit_gsk_finding(
        self,
        stmt: _ParsedStmt,
        sym: str,
        cipher_suites: tuple[CipherSuiteSpec, ...] = (),
    ) -> None:
        gsk_spec = classify_gsk_symbol(sym)
        props: list[tuple[str, str]] = [
            ("cbom:hlasm:gsk-symbol", sym),
            ("cbom:hlasm:gsk-category", gsk_spec.category),
        ]
        if cipher_suites:
            props.append(
                (
                    "cbom:hlasm:cipher-suites",
                    ",".join(cs.name for cs in cipher_suites),
                )
            )
        self.findings.append(
            CryptoFinding(
                asset_type=gsk_spec.asset_type,
                name=gsk_spec.name,
                primitive=gsk_spec.primitive,
                crypto_functions=gsk_spec.functions,
                protocol_version=gsk_spec.protocol_version,
                cipher_suites=cipher_suites,
                csect=self._current_csect,
                properties=tuple(props),
                file_path=self.file_path,
                line_numbers=stmt.orig_lines,
                symbols=(stmt.op, sym),
                context_snippet=stmt.snippet,
            )
        )

    def _check_system_ssl(
        self,
        stmt: _ParsedStmt,
        joined_operands: str,
        operand_tokens: Sequence[str] = (),
        *,
        extra_syms: Sequence[str] = (),
    ) -> None:
        if stmt.op not in _SYSTEM_SSL_OPS:
            return
        vcon_targets = (
            {
                t
                for opnd in stmt.operands
                if (t := extract_vcon_target(opnd)) is not None
            }
            if stmt.op == "DC"
            else set()
        )
        candidates = [
            sym
            for sym in GSK_SYMBOL_RE.findall(joined_operands)
            if sym not in vcon_targets
        ]
        if stmt.op == "DC" and GSK_SYMBOL_RE.fullmatch(stmt.label):
            candidates.append(stmt.label)
        for extra in extra_syms:
            if GSK_SYMBOL_RE.fullmatch(extra):
                candidates.append(extra)
        for sym in dict.fromkeys(candidates):
            if stmt.op != "DC":
                self._called_services.add(sym)
            cipher_suites = self._resolve_gsk_cipher_suites(stmt, sym, operand_tokens)
            self._emit_gsk_finding(stmt, sym, cipher_suites=cipher_suites)

    def _check_attls(self, stmt: _ParsedStmt, operand_tokens: Sequence[str]) -> None:
        for tok in operand_tokens:
            if tok not in ATTLS_SYMBOLS:
                continue
            self.findings.append(
                CryptoFinding(
                    asset_type=AssetType.PROTOCOL,
                    name=f"zOS-AT-TLS ({tok})",
                    csect=self._current_csect,
                    properties=(
                        ("cbom:hlasm:attls-symbol", tok),
                        ("cbom:hlasm:protocol-layer", "at-tls"),
                    ),
                    file_path=self.file_path,
                    line_numbers=stmt.orig_lines,
                    symbols=(stmt.op, tok),
                    context_snippet=stmt.snippet,
                )
            )

    def _check_hardcoded_material(self, stmt: _ParsedStmt) -> None:
        label = stmt.label
        if not label or not KEY_MATERIAL_LABEL_RE.search(label):
            return
        if not any(DC_VALUE_OPERAND_RE.match(opnd) for opnd in stmt.operands):
            return
        bit_size = compute_dc_bit_length(stmt.operands)
        has_hex_key = any(
            (m := DC_VALUE_OPERAND_RE.match(opnd)) is not None
            and m.group("kind").upper() == "X"
            for opnd in stmt.operands
        )
        if NON_MATERIAL_LABEL_SUFFIX_RE.search(label) and not (
            has_hex_key and bit_size is not None and bit_size >= _HEX_KEY_MIN_BITS
        ):
            return
        self.findings.append(
            CryptoFinding(
                asset_type=AssetType.RELATED_CRYPTO_MATERIAL,
                name=label,
                material_type=_classify_material_type(label),
                material_size_bits=bit_size,
                secured_by_mechanism="None",
                csect=self._current_csect,
                properties=(("cbom:hlasm:hardcoded", "true"),),
                file_path=self.file_path,
                line_numbers=stmt.orig_lines,
                symbols=(label, stmt.op),
                context_snippet=stmt.snippet,
            )
        )

    def _emit_uncalled_vcons(self) -> None:
        deferred = [*self._vcon_defs.values(), *self._deferred_loads]
        emitted: set[str] = set()
        for target, stmt, csect in deferred:
            if target in self._called_services or target in emitted:
                continue
            emitted.add(target)
            saved_csect = self._current_csect
            self._current_csect = csect
            if target in ICSF_SERVICES:
                self._check_icsf(stmt, (target,), ())
            elif target in RACF_SERVICES:
                self._check_racf(stmt, (target,))
            elif GSK_SYMBOL_RE.fullmatch(target):
                self._emit_gsk_finding(stmt, target)
            self._current_csect = saved_csect


__all__ = ["CryptoFinding", "HLASMCBOMListener", "SymbolContext"]
