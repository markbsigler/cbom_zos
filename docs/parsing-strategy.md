# Parsing strategy: ANTLR4 vs. Python

`cbom-zos` uses ANTLR4 only where the language has real grammar structure that
the analysis depends on, and Python everywhere else.

| Scanner | Approach | Why |
| --- | --- | --- |
| HLASM | Python normalizer + ANTLR4 grammar + Python semantic passes | Statements, operands and nested expressions need a real grammar; symbol tables, EQU resolution and CFG register tracking stay in Python. |
| COBOL, PL/I, Db2, REXX, JCL, AT-TLS, CICS, IMS | Python (literal- and comment-aware masking, then regex or balanced scanning) | The facts we extract (calls, literals, keywords, keyword parameters) are shallow. A Java build dependency and generated code are not justified. |

## Shared lexical helpers

`cbom_core.textmask` provides two helpers that preserve offsets and line
numbers:

- `strip_comments` removes `/* */` and line comments that are not inside a
  quoted literal.
- `mask_literals` blanks literal contents so keywords, terminators (`END-EXEC`,
  `;`) and parentheses inside strings are never matched.

Scanners locate matches on the masked text and read values from the original
text at the same offsets.

## Db2 call detection: measured comparison

Db2 `HASH(expr, n)` / `ENCRYPT_*` / `DECRYPT_*` detection was compared across
three implementations on identical inputs (26 labeled cases covering nested
calls, quoting, comments, multi-line arguments, host variables, case, embedded
line offsets and malformed input, plus a synthetic 10,000-line file).

| Implementation | Precision | Recall | Time (10k lines) | Peak memory |
| --- | --- | --- | --- | --- |
| Previous regex | 0.87 | 0.87 | 0.04 s | 2 MB |
| Python tokenizer + balanced scan | 1.00 | 1.00 | 0.18 s | 12 MB |
| Scoped ANTLR4 grammar (calls and arguments only) | 1.00 | 1.00 | 10.8 s | 44 MB |
| **Adopted:** literal masking + balanced `HASH` scan | 1.00 | 1.00 | 0.17 s | 5 MB |

ANTLR4 matched the Python results exactly but was about 60x slower, needed a
generated parser and a Java build step, and gave no additional recovery (an
unclosed call is skipped by every implementation). The Python approach was
adopted. The prototype grammar was:

```antlr
grammar Db2Calls;
options { caseInsensitive = true; }
script : item* EOF ;
item   : call | NAME | NUMBER | STRING | QIDENT | COMMA | LP | RP | OTHER ;
call   : NAME LP args? RP ;
args   : arg (COMMA arg)* ;
arg    : (call | NAME | NUMBER | STRING | QIDENT | LP args? RP | OTHER)+ ;
```

Revisit this decision if a scanner needs grammar-level structure that masking
and balanced scanning cannot express (for example, resolving data flow through
COBOL `CALL ... USING` parameters).

## Other formats

- **AT-TLS (Pagent)**: a small block/reference resolver in Python attributes
  findings to the `TTLSRule` that reaches them; the format is brace-delimited
  configuration, not a language, so a grammar adds no value.
- **CICS `ciphers.xml`**: parsed with the stdlib expat parser (DOCTYPE
  rejected), not ANTLR; XML already has a standard parser.
- **COBOL `CALL ... USING` and PL/I declarations** remain Python scanners until
  a concrete false-positive/negative case justifies a grammar.
