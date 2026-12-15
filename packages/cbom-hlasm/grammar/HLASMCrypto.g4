grammar HLASMCrypto;

program
    : statement* EOF
    ;

statement
    : label WS+ operation (WS+ operandList remark? | WS+)? NEWLINE
    | WS+ operation (WS+ operandList remark? | WS+)? NEWLINE
    | label (WS+ (~NEWLINE)*)? NEWLINE
    | WS? NEWLINE
    ;

label
    : SYMBOL
    ;

operation
    : SYMBOL
    ;

operandList
    : operand (',' operand?)*
    | (',' operand?)+
    ;

operand
    : SYMBOL '=' operand?                              # KeywordOperand
    | LPAREN expression RPAREN SYMBOL STRING           # DupExprTypedConstantOperand
    | LPAREN operandList? RPAREN                       # NestedOperand
    | NUMBER? SYMBOL LPAREN operandList? RPAREN STRING # LengthExprTypedConstantOperand
    | NUMBER? SYMBOL LPAREN operandList? RPAREN        # SymbolIndexedOrMacroOperand
    | expression LPAREN operandList? RPAREN            # ExprIndexedOperand
    | NUMBER (HEX_OR_BIN | CHAR_CONST)                 # DuplicatedConstOperand
    | NUMBER? SYMBOL STRING                            # TypedConstantOperand
    | NUMBER SYMBOL                                    # StorageSpecOperand
    | LITERAL                                          # LiteralOperand
    | STRING                                           # StringOperand
    | expression                                       # ExprOperand
    ;

expression
    : atom (('+' | '-' | '*' | '/' | '|' | '&') atom)*
    ;

atom
    : ('+' | '-' | '&')? (ATTR_REF | SYMBOL | NUMBER | HEX_OR_BIN | CHAR_CONST | '*' | LPAREN expression RPAREN)
    ;

remark
    : WS+ (~NEWLINE)*
    ;

// Lexer Rules
LITERAL    : '=' '\'' (~['\r\n] | '\'\'')* '\''
           | '=' [A-Za-z0-9]+ '\'' (~['\r\n] | '\'\'')* '\''
           | '=' [A-Za-z0-9]+ '(' ~[)\r\n]* ')' ;
HEX_OR_BIN : [Xx] '\'' [0-9A-Fa-f]+ '\''
           | [Bb] '\'' [01]+ '\'' ;
CHAR_CONST : [Cc] '\'' (~['\r\n] | '\'\'')* '\'' ;
ATTR_REF   : [LlTtSsIiKkNnOoDd] '\'' [A-Za-z@#$_][A-Za-z0-9@#$_]* ;
STRING     : '\'' (~['\r\n] | '\'\'')* '\'' ;
SYMBOL     : [A-Za-z@#$_.][A-Za-z0-9@#$_.]* ;
NUMBER     : [0-9]+ ;
LPAREN     : '(' ;
RPAREN     : ')' ;
WS         : [ \t]+ ;
NEWLINE    : '\r'? '\n' ;
OTHER      : . ;
