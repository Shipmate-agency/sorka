"""Strict Zero-Dependency SQL AST Leaf-Terminal Unsealer (VeilCap v0.98).

Enforces Invariant I4 (Grammar / AST-Shape Preservation) for SQL queries carrying
`veil_sec_*` / `veil_dat_*` handles across SQLite, PostgreSQL, and MySQL dialects:

  1. Strict Multi-Dialect Lexer:
     - Rejects NUL bytes and non-ASCII Unicode whitespace (parser-differential hardening).
     - Parses `--`, `#` (MySQL), `/* ... */` (nested-aware), and hard-blocks MySQL
       conditional executable comments `/*!...*/` and optimizer hints `/*+...*/`.
     - Parses `'...'` literals, `"..."` / `` `...` `` / `[...]` identifiers,
       Postgres `$tag$...$tag$` dollar-quoted strings, `E'...'` escape strings,
       and `X'...'` / `0x...` hex literals.
     - Hard-blocks backslash escapes (`\'`, `\\`) inside handle-bearing queries to
       eliminate MySQL vs ANSI-SQL parser differentials.

  2. Structural Query Guards:
     - Single statement only (blocks stacked `;` queries).
     - Hard-blocks `UNION`, `INTERSECT`, `EXCEPT`, `INTO OUTFILE`, `INTO DUMPFILE`,
       `LOAD_FILE`, `ATTACH`, `PRAGMA`, `COPY`, `EXECUTE`, `PREPARE`, `CHAR`/`CHR`.
     - Hard-blocks handles in comments, identifiers, bare tokens, dollar-quotes,
       `SELECT` projection lists (prevents direct reflection!), `FROM`/`JOIN`/`INTO`/
       `ORDER BY`/`GROUP BY`/`LIMIT`/`OFFSET` clauses, or boolean tautologies.

  3. Leaf-Terminal Value Position & AST_Shape(before) == AST_Shape(after):
     - Permits handles strictly in scalar value literal positions (`=`, `!=`, `<>`,
       `<`, `<=`, `>`, `>=`, `LIKE`, `ILIKE`, `VALUES (...)`, `IN (...)`,
       `BETWEEN ... AND ...`, `SET col = ...`).
     - Re-tokenizes the unsealed SQL and asserts exact token-kind & structural
       skeleton equality (`AST_Shape(before) == AST_Shape(after)`), rejecting ANY
       structural token split, new clause, or comment injection.
     - Also provides `unseal_sql_parameterized()` to emit `(sql_with_placeholders, params)`
       for driver-level bind parameter execution.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Callable

from .store import HANDLE_RE, SealedCell

_ASCII_WS = frozenset({" ", "\t", "\r", "\n"})
_FORBIDDEN_KEYWORDS = frozenset(
    {
        "UNION",
        "INTERSECT",
        "EXCEPT",
        "OUTFILE",
        "DUMPFILE",
        "LOAD_FILE",
        "ATTACH",
        "DETACH",
        "PRAGMA",
        "COPY",
        "EXEC",
        "EXECUTE",
        "PREPARE",
        "DEALLOCATE",
        "BENCHMARK",
        "PG_SLEEP",
        "SLEEP",
        "INTO_OUTFILE",
    }
)
_FORBIDDEN_FUNCTIONS_WITH_HANDLES = frozenset(
    {
        "CHAR",
        "CHR",
        "UNHEX",
        "HEX",
        "FROM_BASE64",
        "TO_BASE64",
        "LOAD_FILE",
        "CONCAT_WS",
    }
)
_VALUE_PRECEDING_OPS = frozenset({"=", "!=", "<>", "<", "<=", ">", ">="})
_VALUE_PRECEDING_KEYWORDS = frozenset({"LIKE", "ILIKE", "GLOB", "BETWEEN", "AND"})
_CLAUSE_KEYWORDS = frozenset(
    {
        "SELECT",
        "FROM",
        "WHERE",
        "JOIN",
        "INNER",
        "LEFT",
        "RIGHT",
        "FULL",
        "OUTER",
        "CROSS",
        "ON",
        "GROUP",
        "ORDER",
        "HAVING",
        "LIMIT",
        "OFFSET",
        "INSERT",
        "INTO",
        "VALUES",
        "UPDATE",
        "SET",
        "DELETE",
        "WITH",
        "RETURNING",
    }
)


class SQLASTError(Exception):
    """Raised when a SQL query violates VeilCap's leaf-terminal AST security invariant."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class SQLToken:
    kind: str  # "WORD" | "STRING" | "IDENT" | "NUMBER" | "OP" | "PUNCT" | "COMMENT" | "DOLLAR_STR" | "HEX" | "ESCAPE_STR"
    raw: str
    value: str  # unquoted content for STRING/IDENT, uppercase for WORD
    start: int
    end: int


def _is_non_ascii_ws_or_ctrl(ch: str) -> bool:
    o = ord(ch)
    if o == 0:
        return True
    if o < 0x20 and ch not in _ASCII_WS:
        return True
    if o == 0x7F:
        return True
    if o >= 0x80 and (ch.isspace() or o in (0xFEFF, 0x200B, 0x200C, 0x200D, 0x202E, 0x202D)):
        return True
    return False


def tokenize_sql(sql: str) -> list[SQLToken]:
    """Strict multi-dialect SQL tokenizer with parser-differential rejection."""
    if not isinstance(sql, str) or not sql.strip():
        raise SQLASTError("I4_SQL_EMPTY", "SQL query must be a non-empty string")
    if "\x00" in sql:
        raise SQLASTError("I4_SQL_NUL_BYTE", "NUL byte forbidden in SQL query")

    tokens: list[SQLToken] = []
    n = len(sql)
    i = 0

    while i < n:
        ch = sql[i]

        # Reject non-ASCII whitespace / control / bidi characters outside string literals
        if _is_non_ascii_ws_or_ctrl(ch):
            raise SQLASTError(
                "I4_SQL_UNICODE_WS",
                f"non-ASCII whitespace or control char U+{ord(ch):04X} forbidden in SQL",
            )

        if ch in _ASCII_WS:
            i += 1
            continue

        # Line comment: -- ...
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            start = i
            i += 2
            while i < n and sql[i] != "\n":
                i += 1
            tokens.append(SQLToken("COMMENT", sql[start:i], sql[start:i], start, i))
            continue

        # MySQL '#' line comment (dialect differential vs Postgres '#' operator!)
        if ch == "#":
            raise SQLASTError(
                "I4_SQL_HASH_COMMENT",
                "'#' syntax forbidden due to MySQL line-comment vs PostgreSQL operator differential",
            )

        # Block comment: /* ... */ with nested depth tracking + MySQL /*! / /*+ rejection
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            if i + 2 < n and sql[i + 2] in ("!", "+"):
                raise SQLASTError(
                    "I4_SQL_CONDITIONAL_COMMENT",
                    "MySQL conditional/hint executable comments (/*! ... */ or /*+ ... */) are forbidden",
                )
            start = i
            i += 2
            depth = 1
            while i < n and depth > 0:
                if sql[i] == "/" and i + 1 < n and sql[i + 1] == "*":
                    if i + 2 < n and sql[i + 2] in ("!", "+"):
                        raise SQLASTError(
                            "I4_SQL_CONDITIONAL_COMMENT",
                            "nested MySQL conditional/hint comment forbidden",
                        )
                    depth += 1
                    i += 2
                elif sql[i] == "*" and i + 1 < n and sql[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            if depth != 0:
                raise SQLASTError("I4_SQL_UNTERMINATED_COMMENT", "unterminated /* block comment")
            tokens.append(SQLToken("COMMENT", sql[start:i], sql[start:i], start, i))
            continue

        # Postgres dollar-quoted string: $tag$...$tag$ or $$...$$
        if ch == "$":
            m_tag = re.match(r"\$([A-Za-z_][A-Za-z0-9_]*)?\$", sql[i:])
            if m_tag:
                tag = m_tag.group(0)
                start = i
                end_pos = sql.find(tag, i + len(tag))
                if end_pos == -1:
                    raise SQLASTError("I4_SQL_UNTERMINATED_DOLLAR", f"unterminated dollar-quoted string {tag!r}")
                i = end_pos + len(tag)
                inner = sql[start + len(tag) : end_pos]
                tokens.append(SQLToken("DOLLAR_STR", sql[start:i], inner, start, i))
                continue
            # Positional bind parameter $1, $2
            m_pos = re.match(r"\$[0-9]+", sql[i:])
            if m_pos:
                start = i
                i += len(m_pos.group(0))
                tokens.append(SQLToken("PUNCT", sql[start:i], sql[start:i], start, i))
                continue
            raise SQLASTError("I4_SQL_INVALID_DOLLAR", "unexpected '$' token in SQL")

        # Postgres escape string E'...' / Hex literal X'...' / Bit literal B'...'
        if ch in ("E", "e", "X", "x", "B", "b") and i + 1 < n and sql[i + 1] == "'":
            prefix = ch.upper()
            start = i
            i += 2
            buf: list[str] = []
            closed = False
            while i < n:
                c = sql[i]
                if c == "\\" and prefix == "E":
                    raise SQLASTError("I4_SQL_ESCAPE_STRING", "PostgreSQL E'...' backslash escape strings are forbidden")
                if c == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        buf.append("'")
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                buf.append(c)
                i += 1
            if not closed:
                raise SQLASTError("I4_SQL_UNTERMINATED_STRING", f"unterminated {prefix}'...' literal")
            kind = "ESCAPE_STR" if prefix == "E" else "HEX"
            tokens.append(SQLToken(kind, sql[start:i], "".join(buf), start, i))
            continue

        # Standard single-quoted string literal '...'
        if ch == "'":
            start = i
            i += 1
            buf = []
            closed = False
            while i < n:
                c = sql[i]
                if c == "\\":
                    raise SQLASTError(
                        "I4_SQL_BACKSLASH_ESCAPE",
                        "backslash inside SQL string literal forbidden (MySQL vs ANSI-SQL escape differential)",
                    )
                if c == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        buf.append("'")
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                buf.append(c)
                i += 1
            if not closed:
                raise SQLASTError("I4_SQL_UNTERMINATED_STRING", "unterminated single-quoted SQL string")
            tokens.append(SQLToken("STRING", sql[start:i], "".join(buf), start, i))
            continue

        # Quoted identifiers: "...", `...`, [...] (R4-05: forbid backslash across ALL quoted tokens!)
        if ch in ('"', "`", "["):
            close_ch = "]" if ch == "[" else ch
            start = i
            i += 1
            buf = []
            closed = False
            while i < n:
                c = sql[i]
                if c == "\\":
                    raise SQLASTError(
                        "I4_SQL_BACKSLASH_IDENT",
                        f"backslash inside quoted SQL identifier {ch}...{close_ch} forbidden (MySQL string-escape differential)",
                    )
                if c == close_ch:
                    if close_ch != "]" and i + 1 < n and sql[i + 1] == close_ch:
                        buf.append(c)
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                buf.append(c)
                i += 1
            if not closed:
                raise SQLASTError("I4_SQL_UNTERMINATED_IDENT", f"unterminated quoted identifier starting with {ch!r}")
            tokens.append(SQLToken("IDENT", sql[start:i], "".join(buf), start, i))
            continue

        # Hex numeric literal 0x...
        if ch == "0" and i + 1 < n and sql[i + 1] in ("x", "X"):
            start = i
            i += 2
            while i < n and sql[i] in "0123456789abcdefABCDEF":
                i += 1
            tokens.append(SQLToken("HEX", sql[start:i], sql[start:i], start, i))
            continue

        # Number literal
        if ch.isdigit():
            start = i
            while i < n and (sql[i].isdigit() or sql[i] == "."):
                i += 1
            tokens.append(SQLToken("NUMBER", sql[start:i], sql[start:i], start, i))
            continue

        # Unquoted keyword or identifier
        if ch.isalpha() or ch == "_":
            start = i
            while i < n and (sql[i].isalnum() or sql[i] == "_"):
                i += 1
            raw = sql[start:i]
            tokens.append(SQLToken("WORD", raw, raw.upper(), start, i))
            continue

        # Two-char operators
        if i + 1 < n and sql[i : i + 2] in ("!=", "<>", "<=", ">=", "||", "::"):
            start = i
            raw = sql[i : i + 2]
            i += 2
            tokens.append(SQLToken("OP", raw, raw, start, i))
            continue

        # Single-char operators & punctuation
        if ch in ("=", "<", ">", "+", "-", "*", "/"):
            tokens.append(SQLToken("OP", ch, ch, i, i + 1))
            i += 1
            continue

        if ch in (",", "(", ")", ";", ".", "?", ":"):
            tokens.append(SQLToken("PUNCT", ch, ch, i, i + 1))
            i += 1
            continue

        raise SQLASTError("I4_SQL_UNEXPECTED_CHAR", f"unexpected character {ch!r} in SQL at offset {i}")

    return tokens


def _ast_shape(tokens: list[SQLToken]) -> list[tuple[str, str]]:
    """Canonical structural skeleton ignoring literal payload content & comments."""
    shape: list[tuple[str, str]] = []
    for tok in tokens:
        if tok.kind == "COMMENT":
            continue
        if tok.kind == "STRING":
            shape.append(("STRING", "<LIT>"))
        elif tok.kind == "NUMBER":
            shape.append(("NUMBER", "<NUM>"))
        else:
            shape.append((tok.kind, tok.value))
    return shape


def _is_ident_like(tok: SQLToken) -> bool:
    if tok.kind == "IDENT":
        return True
    if tok.kind == "WORD" and tok.value not in _CLAUSE_KEYWORDS and tok.value not in ("AND", "OR", "NOT", "TRUE", "FALSE", "NULL"):
        return True
    return False


def _validate_handle_token_position(code_tokens: list[SQLToken], idx: int) -> None:
    """Prove `code_tokens[idx]` (a STRING literal containing a handle) is in a strict leaf scalar value slot.

    Hardened (R4-06):
      - Full per-paren lexical stack forbidding handles inside subqueries (e.g. `(SELECT ... (VALUES ...))`).
      - Strict right-hand leaf boundary check forbidding `::int` casts, `||` concat, arithmetic, and `OR` tautologies.
    """
    if idx <= 0:
        raise SQLASTError("I4_SQL_HANDLE_POSITION", "handle literal cannot start a SQL statement")

    # Track top-level clause & full per-parenthesis stack
    top_clause: str | None = None
    paren_stack: list[tuple[str, str | None]] = []  # (role, inner_clause)

    for j in range(idx):
        t = code_tokens[j]
        if t.kind == "PUNCT" and t.value == "(":
            prev = code_tokens[j - 1] if j > 0 else None
            # Only a TOP-LEVEL `INSERT ... VALUES (...)` or `col IN (...)` qualifies as a leaf value list!
            if (
                len(paren_stack) == 0
                and top_clause == "VALUES"
                and prev is not None
                and ((prev.kind == "WORD" and prev.value == "VALUES") or (prev.kind == "PUNCT" and prev.value == ","))
            ):
                paren_stack.append(("TOP_VALUES", None))
            elif (
                len(paren_stack) == 0
                and top_clause in ("WHERE", "HAVING", "ON")
                and prev is not None
                and prev.kind == "WORD"
                and prev.value == "IN"
            ):
                paren_stack.append(("TOP_IN", None))
            else:
                paren_stack.append(("SUBQUERY_OR_GROUP", None))
        elif t.kind == "PUNCT" and t.value == ")":
            if paren_stack:
                paren_stack.pop()
        elif t.kind == "WORD" and t.value in _CLAUSE_KEYWORDS:
            if not paren_stack:
                top_clause = t.value
            else:
                role, _ = paren_stack[-1]
                paren_stack[-1] = (role, t.value)

    # Forbid ANY handle inside a subquery (e.g., `(SELECT ...)` or nested `(VALUES (...))` inside SET/WHERE!)
    for role, inner_cl in paren_stack:
        if inner_cl is not None or (role == "SUBQUERY_OR_GROUP" and any(c[1] is not None for c in paren_stack)):
            raise SQLASTError(
                "I4_SQL_HANDLE_SUBQUERY",
                "sealed handle strictly forbidden inside SQL subquery or nested VALUES expression",
            )
    if len(paren_stack) > 1:
        raise SQLASTError("I4_SQL_HANDLE_SUBQUERY", "sealed handle forbidden inside nested parenthesized expression")

    in_values_tuple = len(paren_stack) == 1 and paren_stack[0][0] == "TOP_VALUES"
    in_in_list = len(paren_stack) == 1 and paren_stack[0][0] == "TOP_IN"

    # Never allow handles in SELECT projection list or non-value clauses
    if top_clause in (
        "SELECT",
        "FROM",
        "JOIN",
        "INNER",
        "LEFT",
        "RIGHT",
        "FULL",
        "OUTER",
        "CROSS",
        "GROUP",
        "ORDER",
        "LIMIT",
        "OFFSET",
        "INTO",
        "RETURNING",
    ):
        raise SQLASTError(
            "I4_SQL_HANDLE_CLAUSE",
            f"sealed handle strictly forbidden inside SQL {top_clause} clause",
        )

    # Strict right-hand leaf termination check (blocks `::int` cast reflection, `||` concat, `OR 1=1` tautology!)
    if idx + 1 < len(code_tokens):
        nxt = code_tokens[idx + 1]
        allowed_right = (
            (nxt.kind == "PUNCT" and nxt.value in (";", ",", ")"))
            or (nxt.kind == "WORD" and nxt.value in ("AND", "WHERE", "ORDER", "GROUP", "HAVING", "LIMIT", "OFFSET"))
        )
        if not allowed_right:
            raise SQLASTError(
                "I4_SQL_HANDLE_RIGHT_OP",
                f"sealed handle must be a standalone leaf literal, forbidden trailing token {nxt.raw!r}",
            )

    prev = code_tokens[idx - 1]

    # Case 1: Inside top-level INSERT ... VALUES (...) or WHERE col IN (...) scalar tuple
    if in_values_tuple or in_in_list:
        if prev.kind == "PUNCT" and prev.value in ("(", ","):
            return
        raise SQLASTError(
            "I4_SQL_HANDLE_POSITION",
            f"handle inside VALUES/IN list must be a standalone literal leaf, got predecessor {prev.raw!r}",
        )

    # Case 2: Preceded by binary comparison/assignment operator (`col = 'handle'`)
    if prev.kind == "OP" and prev.value in _VALUE_PRECEDING_OPS:
        if idx < 2 or not _is_ident_like(code_tokens[idx - 2]):
            raise SQLASTError(
                "I4_SQL_HANDLE_POSITION",
                "handle comparison must compare a column identifier against literal (blocked constant/tautology)",
            )
        if top_clause not in ("WHERE", "SET", "HAVING", "ON"):
            raise SQLASTError(
                "I4_SQL_HANDLE_CLAUSE",
                f"handle assignment/comparison not permitted in clause {top_clause!r}",
            )
        return

    # Case 3: Preceded by LIKE / ILIKE / GLOB / BETWEEN / AND (only inside BETWEEN x AND y)
    if prev.kind == "WORD" and prev.value in ("LIKE", "ILIKE", "GLOB"):
        if idx >= 2 and (_is_ident_like(code_tokens[idx - 2]) or (code_tokens[idx - 2].kind == "WORD" and code_tokens[idx - 2].value == "NOT")):
            return
    if prev.kind == "WORD" and prev.value == "BETWEEN":
        if idx >= 2 and _is_ident_like(code_tokens[idx - 2]):
            return
    if prev.kind == "WORD" and prev.value == "AND":
        if idx >= 3 and code_tokens[idx - 3].kind == "WORD" and code_tokens[idx - 3].value == "BETWEEN":
            return

    raise SQLASTError(
        "I4_SQL_HANDLE_POSITION",
        f"sealed handle literal at offset {code_tokens[idx].start} is not in an allowed scalar value position (preceded by {prev.raw!r})",
    )


def _validate_sql_structure(tokens: list[SQLToken], *, has_handles: bool) -> list[SQLToken]:
    """Enforce single-statement, anti-exfil, and zero-non-literal-handle invariants."""
    # Check comments & non-string tokens for embedded handles FIRST
    for tok in tokens:
        if tok.kind != "STRING" and HANDLE_RE.search(tok.raw):
            raise SQLASTError(
                "I4_SQL_HANDLE_NON_LITERAL",
                f"sealed handle strictly forbidden inside SQL {tok.kind} token: {tok.raw[:60]!r}",
            )
        if has_handles and tok.kind in ("DOLLAR_STR", "ESCAPE_STR", "HEX"):
            raise SQLASTError(
                "I4_SQL_DIALECT_LITERAL",
                f"{tok.kind} literal forbidden in handle-bearing SQL query (parser-differential guard)",
            )

    code_tokens = [t for t in tokens if t.kind != "COMMENT"]
    if not code_tokens:
        raise SQLASTError("I4_SQL_EMPTY", "SQL contains only comments")

    # Stacked query guard: ';' only permitted as optional final trailing token
    for idx, tok in enumerate(code_tokens):
        if tok.kind == "PUNCT" and tok.value == ";":
            if idx != len(code_tokens) - 1:
                raise SQLASTError("I4_SQL_STACKED_QUERY", "stacked multi-statement SQL queries (';') are forbidden")

    # Forbidden SQL clauses/primitives & dangerous functions
    for idx, tok in enumerate(code_tokens):
        if tok.kind == "WORD":
            if tok.value in _FORBIDDEN_KEYWORDS:
                raise SQLASTError(
                    "I4_SQL_FORBIDDEN_CLAUSE",
                    f"SQL keyword/clause {tok.value!r} is forbidden by VeilCap SQL AST guard",
                )
            if has_handles and tok.value == "OR":
                raise SQLASTError(
                    "I4_SQL_BOOLEAN_OR",
                    "boolean OR forbidden in handle-bearing SQL predicate (tautology guard)",
                )
            # Block CHAR()/CHR()/UNHEX()/LOAD_FILE() smuggling in handle-bearing queries
            if has_handles and tok.value in _FORBIDDEN_FUNCTIONS_WITH_HANDLES:
                if idx + 1 < len(code_tokens) and code_tokens[idx + 1].kind == "PUNCT" and code_tokens[idx + 1].value == "(":
                    raise SQLASTError(
                        "I4_SQL_FORBIDDEN_FUNCTION",
                        f"SQL function {tok.value}() forbidden in handle-bearing query",
                    )

    # Validate every STRING token that contains a handle
    for idx, tok in enumerate(code_tokens):
        if tok.kind == "STRING" and HANDLE_RE.search(tok.value):
            _validate_handle_token_position(code_tokens, idx)

    return code_tokens


def unseal_sql_literal(
    sql: str,
    *,
    resolve: Callable[[str, str], SealedCell],
    slot_name: str = "sql:literal",
) -> tuple[str, list[SealedCell]]:
    """Unseal handles strictly inside scalar SQL string literal leaf positions.

    Guarantees:
      - Escapes single quotes (`'` -> `''`) and rejects NUL/backslash breakouts.
      - Re-lexes output SQL and asserts `AST_Shape(before) == AST_Shape(after)`.
    """
    tokens = tokenize_sql(sql)
    has_handles = bool(HANDLE_RE.search(sql))
    _validate_sql_structure(tokens, has_handles=has_handles)

    if not has_handles:
        return sql, []

    shape_before = _ast_shape(tokens)
    used_cells: list[SealedCell] = []

    parts: list[str] = []
    cursor = 0
    for tok in tokens:
        if tok.kind == "COMMENT":
            # Canonically strip SQL comments during emission (R4-05)
            parts.append(sql[cursor : tok.start])
            parts.append(" ")
            cursor = tok.end
            continue
        if tok.kind == "STRING" and HANDLE_RE.search(tok.value):
            parts.append(sql[cursor : tok.start])

            def _replace(m: re.Match[str]) -> str:
                token_str = m.group(0)
                cell = resolve(token_str, slot_name)
                used_cells.append(cell)
                plain = cell.as_text()
                if "\x00" in plain:
                    raise SQLASTError("I4_SQL_UNSEAL_NUL", "unsealed value contains NUL byte")
                if "\\" in plain:
                    raise SQLASTError(
                        "I4_SQL_UNSEAL_BACKSLASH",
                        "unsealed value contains backslash; use unseal_sql_parameterized() to avoid MySQL escape differential",
                    )
                return plain

            unsealed_inner = HANDLE_RE.sub(_replace, tok.value)
            # Standard ANSI SQL string literal escaping: double every single quote
            escaped_literal = "'" + unsealed_inner.replace("'", "''") + "'"
            parts.append(escaped_literal)
            cursor = tok.end

    parts.append(sql[cursor:])
    out_sql = "".join(parts).strip()

    # Structural proof: re-tokenize unsealed SQL and assert exact AST_Shape equality!
    tokens_after = tokenize_sql(out_sql)
    shape_after = _ast_shape(tokens_after)
    if shape_after != shape_before:
        raise SQLASTError(
            "I4_SQL_AST_MISMATCH",
            "unsealing mutated SQL AST_Shape (grammar breakout prevented)",
        )
    return out_sql, used_cells


def unseal_sql_parameterized(
    sql: str,
    *,
    resolve: Callable[[str, str], SealedCell],
    placeholder: str = "?",
    slot_name: str = "sql:param",
) -> tuple[str, list[str], list[SealedCell]]:
    """Unseal handle-bearing SQL string literals into bind placeholders + parameter list.

    Safe even for values containing backslashes or arbitrary characters because
    unsealed values never touch SQL string parsing at all.
    """
    tokens = tokenize_sql(sql)
    has_handles = bool(HANDLE_RE.search(sql))
    _validate_sql_structure(tokens, has_handles=has_handles)

    if not has_handles:
        return sql, [], []

    used_cells: list[SealedCell] = []
    params: list[str] = []
    parts: list[str] = []
    cursor = 0

    for tok in tokens:
        if tok.kind == "COMMENT":
            parts.append(sql[cursor : tok.start])
            parts.append(" ")
            cursor = tok.end
            continue
        if tok.kind == "STRING" and HANDLE_RE.search(tok.value):
            parts.append(sql[cursor : tok.start])

            def _replace(m: re.Match[str]) -> str:
                cell = resolve(m.group(0), slot_name)
                used_cells.append(cell)
                plain = cell.as_text()
                if "\x00" in plain:
                    raise SQLASTError("I4_SQL_UNSEAL_NUL", "unsealed value contains NUL byte")
                return plain

            unsealed_val = HANDLE_RE.sub(_replace, tok.value)
            params.append(unsealed_val)
            parts.append(placeholder)
            cursor = tok.end

    parts.append(sql[cursor:])
    return "".join(parts).strip(), params, used_cells
