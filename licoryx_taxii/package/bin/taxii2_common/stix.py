# -*- coding: utf-8 -*-
"""
STIX 2.x object handling for licoryx_taxii.

This module is deliberately free of any Splunk imports so that it can be unit
tested (and reused by the custom search commands) without a Splunk runtime.

Public interface (see docs/DESIGN.md, "stix.py - public interface"):

* ``extract_observables(pattern)`` - parse a STIX 2.x patterning expression
  and return the observables it asserts equality with, grouped by kind.
* ``enrich(obj, feed_meta)``       - shallow copy of a STIX object with an
  ``x_splunk_taxii2`` block holding feed metadata and observables.
* ``event_time(obj)``              - epoch seconds used as the Splunk ``_time``.
* ``parse_timestamp(value)``       - RFC 3339 timestamp -> epoch float, or None.
* ``format_timestamp(epoch)``      - epoch -> ``YYYY-MM-DDTHH:MM:SS.mmmZ``.
* ``object_date_added(obj)``       - ``obj.get("date_added")`` (string or None).

Pattern parsing
---------------
STIX patterns are parsed with a real tokenizer and a recursive-descent parser
that follows the STIX 2.1 patterning grammar (section 9 of the specification),
rather than with a single regular expression.  This makes extraction robust
against escaped quotes, values containing ``]`` / ``AND`` / ``OR``, nested
parentheses, qualifiers and set literals - all of which occur in real feeds.

Only comparisons that *assert* a concrete value produce observables:

* ``path = value``
* ``path IN (v1, v2, ...)``
* ``path ISSUBSET 'cidr'`` when the path maps to an IP address

and only when the comparison is not negated (``NOT``).  ``!=``, ``<``, ``LIKE``,
``MATCHES``, ``ISSUPERSET``, ``EXISTS`` and so on are parsed (so the pattern is
accepted) but contribute no observables.
"""

from __future__ import absolute_import

import calendar
import datetime
import re
import time

__all__ = [
    "PatternError",
    "parse_pattern",
    "extract_observables",
    "enrich",
    "event_time",
    "parse_timestamp",
    "format_timestamp",
    "object_date_added",
    "OBSERVABLE_KEYS",
]

# Order in which observable kinds appear in the returned dicts.
OBSERVABLE_KEYS = ("ip", "domain", "url", "file_hash", "email", "file_name", "other")

# Upper bound on pattern size we are willing to parse.  Real indicator patterns
# are at most a few KB; this guards the modular input against pathological
# objects without rejecting anything realistic.
MAX_PATTERN_LENGTH = 1024 * 1024

# Upper bound on parser nesting (brackets/parentheses) so a hostile pattern
# cannot exhaust the Python stack.
MAX_NESTING_DEPTH = 100


# ---------------------------------------------------------------------------
# Errors and AST
# ---------------------------------------------------------------------------


class PatternError(ValueError):
    """Raised by :func:`parse_pattern` for a malformed STIX pattern."""

    def __init__(self, message, position=None):
        if position is not None:
            message = "%s (at offset %d)" % (message, position)
        super(PatternError, self).__init__(message)
        self.position = position


class Comparison(object):
    """A single comparison expression ``object_type:path op value``.

    Attributes:
        object_type: STIX cyber-observable type, e.g. ``ipv4-addr``.
        path: list of path components; ``str`` for properties, ``int`` or
            ``"*"`` wrapped in :class:`ListIndex` for list indices.
        operator: upper-case operator (``=``, ``IN``, ``LIKE``, ``EXISTS``...).
        negated: True when the comparison was prefixed/infixed with ``NOT``.
        values: list of :class:`Literal` (one item except for ``IN`` sets;
            empty for ``EXISTS``).
    """

    __slots__ = ("object_type", "path", "operator", "negated", "values")

    def __init__(self, object_type, path, operator, negated, values):
        self.object_type = object_type
        self.path = path
        self.operator = operator
        self.negated = negated
        self.values = values

    def __repr__(self):
        return "Comparison(%s:%s %s%s %r)" % (
            self.object_type,
            _render_path(self.path),
            "NOT " if self.negated else "",
            self.operator,
            self.values,
        )


class ListIndex(object):
    """A list index path component: ``[0]`` or ``[*]``."""

    __slots__ = ("index",)

    def __init__(self, index):
        self.index = index  # int or "*"

    def __eq__(self, other):
        return isinstance(other, ListIndex) and other.index == self.index

    def __ne__(self, other):
        return not self.__eq__(other)

    def __hash__(self):
        return hash(("ListIndex", self.index))

    def __repr__(self):
        return "[%s]" % (self.index,)


class Literal(object):
    """A literal value.

    ``kind`` is one of ``string``, ``int``, ``float``, ``bool``,
    ``timestamp``, ``hex``, ``binary``.  ``value`` is the decoded Python
    value (for ``timestamp``/``hex``/``binary`` the raw text between quotes).
    """

    __slots__ = ("kind", "value")

    def __init__(self, kind, value):
        self.kind = kind
        self.value = value

    def as_text(self):
        """Render the literal as the plain string used for observables."""
        if self.kind == "bool":
            return "true" if self.value else "false"
        if self.kind == "float":
            return repr(self.value)
        return u"%s" % (self.value,)

    def __repr__(self):
        return "Literal(%s, %r)" % (self.kind, self.value)


class Observation(object):
    """A bracketed observation expression ``[ ... ]``.

    ``comparisons`` is the flat list of every comparison inside the brackets
    (boolean structure is not needed for observable extraction and is
    validated during parsing).  ``qualifiers`` is a list of tuples such as
    ``("WITHIN", 300)``, ``("START", "t1", "t2")``, ``("REPEATS", 5)`` that
    apply to this observation (or to the enclosing group).
    """

    __slots__ = ("comparisons", "qualifiers")

    def __init__(self, comparisons):
        self.comparisons = comparisons
        self.qualifiers = []

    def __repr__(self):
        return "Observation(%r, %r)" % (self.comparisons, self.qualifiers)


class PatternAST(object):
    """Result of :func:`parse_pattern`.

    ``observations`` is the list of every observation expression in source
    order; ``qualifiers`` lists all qualifiers found anywhere in the pattern;
    ``operators`` the observation-level operators used (AND/OR/FOLLOWEDBY).
    """

    __slots__ = ("observations", "qualifiers", "operators")

    def __init__(self):
        self.observations = []
        self.qualifiers = []
        self.operators = []

    @property
    def comparisons(self):
        out = []
        for obs in self.observations:
            out.extend(obs.comparisons)
        return out


# ---------------------------------------------------------------------------
# Tokenizer
# ---------------------------------------------------------------------------

# Token types
T_LBRACKET = "LBRACKET"
T_RBRACKET = "RBRACKET"
T_LPAREN = "LPAREN"
T_RPAREN = "RPAREN"
T_COLON = "COLON"
T_DOT = "DOT"
T_COMMA = "COMMA"
T_STAR = "STAR"  # only valid as a list index: "[*]"
T_OP = "OP"  # = != < > <= >=
T_IDENT = "IDENT"  # identifiers and keywords (AND, OR, IN, ...)
T_STRING = "STRING"
T_TIMESTAMP = "TIMESTAMP"
T_HEX = "HEX"
T_BINARY = "BINARY"
T_INT = "INT"
T_FLOAT = "FLOAT"
T_EOF = "EOF"

_PUNCT = {
    "[": T_LBRACKET,
    "]": T_RBRACKET,
    "(": T_LPAREN,
    ")": T_RPAREN,
    ":": T_COLON,
    ".": T_DOT,
    ",": T_COMMA,
    "*": T_STAR,
}

# Keywords are case-insensitive in practice (the spec uses upper case, some
# feeds emit lower case); identifiers are compared upper-cased for keywords.
_KEYWORDS = frozenset(
    [
        "AND",
        "OR",
        "NOT",
        "FOLLOWEDBY",
        "IN",
        "LIKE",
        "MATCHES",
        "ISSUBSET",
        "ISSUPERSET",
        "EXISTS",
        "WITHIN",
        "SECONDS",
        "START",
        "STOP",
        "REPEATS",
        "TIMES",
        "TRUE",
        "FALSE",
    ]
)

# Identifier: letters/digits/underscore/hyphen, starting with a letter or
# underscore.  Hyphens are required for STIX object types (``ipv4-addr``,
# ``x-acme-widget``) and custom property names.
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_\-]*")
# Numbers, optionally signed.  Floats must have digits after the point.
_NUMBER_RE = re.compile(
    r"[+-]?(?:\d+\.\d+(?:[eE][+-]?\d+)?|\d+[eE][+-]?\d+|\d+)", re.ASCII
)
_ASCII_DIGITS = "0123456789"
_HEX_BODY_RE = re.compile(r"^(?:[0-9A-Fa-f]{2})*$")
_B64_BODY_RE = re.compile(r"^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$")


class Token(object):
    __slots__ = ("type", "value", "pos")

    def __init__(self, type_, value, pos):
        self.type = type_
        self.value = value
        self.pos = pos

    @property
    def keyword(self):
        """Upper-cased identifier text when this is an identifier, else None."""
        if self.type == T_IDENT:
            upper = self.value.upper()
            if upper in _KEYWORDS:
                return upper
        return None

    def __repr__(self):
        return "Token(%s, %r, %d)" % (self.type, self.value, self.pos)


def _read_quoted(text, start):
    """Read a single-quoted literal whose opening quote is at ``start``.

    Supports the two escapes defined by STIX: ``\\'`` and ``\\\\``.  Any other
    backslash sequence is kept verbatim (lenient - real feeds contain e.g.
    unescaped Windows paths and regex classes such as ``\\d``).

    Returns (decoded_string, index_after_closing_quote).
    """
    i = start + 1
    n = len(text)
    out = []
    while i < n:
        ch = text[i]
        if ch == "\\":
            if i + 1 >= n:
                raise PatternError("unterminated string literal", start)
            nxt = text[i + 1]
            if nxt in ("'", "\\"):
                out.append(nxt)
            else:
                out.append(ch)
                out.append(nxt)
            i += 2
            continue
        if ch == "'":
            return "".join(out), i + 1
        out.append(ch)
        i += 1
    raise PatternError("unterminated string literal", start)


def tokenize(text):
    """Split a STIX pattern into a list of :class:`Token` ending with EOF.

    Raises :class:`PatternError` on characters that cannot start a token or on
    unterminated literals.
    """
    tokens = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if ch in _PUNCT:
            tokens.append(Token(_PUNCT[ch], ch, i))
            i += 1
            continue
        if ch in "=!<>":
            two = text[i : i + 2]
            if two in ("!=", "<=", ">=", "=="):
                # "==" is not STIX but appears in some hand-written feeds;
                # treat it as "=".
                tokens.append(Token(T_OP, "=" if two == "==" else two, i))
                i += 2
                continue
            if ch == "!":
                raise PatternError("unexpected '!'", i)
            tokens.append(Token(T_OP, ch, i))
            i += 1
            continue
        if ch == "'":
            value, end = _read_quoted(text, i)
            tokens.append(Token(T_STRING, value, i))
            i = end
            continue
        # Typed literals: t'...', h'...', b'...' (prefix must be directly
        # followed by the quote).
        if ch in "thbTHB" and i + 1 < n and text[i + 1] == "'":
            value, end = _read_quoted(text, i + 1)
            kind = {"t": T_TIMESTAMP, "h": T_HEX, "b": T_BINARY}[ch.lower()]
            tokens.append(Token(kind, value, i))
            i = end
            continue
        if ch in _ASCII_DIGITS or (ch in "+-" and i + 1 < n and text[i + 1] in _ASCII_DIGITS):
            m = _NUMBER_RE.match(text, i)
            if m:
                raw = m.group(0)
                is_float = "." in raw or "e" in raw or "E" in raw
                tokens.append(Token(T_FLOAT if is_float else T_INT, raw, i))
                i = m.end()
                continue
        m = _IDENT_RE.match(text, i)
        if m:
            tokens.append(Token(T_IDENT, m.group(0), i))
            i = m.end()
            continue
        raise PatternError("unexpected character %r" % ch, i)
    tokens.append(Token(T_EOF, None, n))
    return tokens


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

_COMPARISON_OPS = frozenset(["=", "!=", "<", ">", "<=", ">="])
_KEYWORD_OPS = frozenset(["IN", "LIKE", "MATCHES", "ISSUBSET", "ISSUPERSET"])


class _Parser(object):
    """Recursive-descent parser for the STIX 2.x patterning grammar.

    Grammar (simplified, precedence low -> high)::

        pattern       := obs_followed EOF
        obs_followed  := obs_or ( FOLLOWEDBY obs_or )*
        obs_or        := obs_and ( OR obs_and )*
        obs_and       := obs_qual ( AND obs_qual )*
        obs_qual      := obs_primary qualifier*
        obs_primary   := '[' comp_or ']' | '(' obs_followed ')'
        qualifier     := WITHIN number SECONDS
                       | START t'..' STOP t'..'
                       | REPEATS int TIMES
        comp_or       := comp_and ( OR comp_and )*
        comp_and      := comp_test ( AND comp_test )*
        comp_test     := NOT? ( '(' comp_or ')' | EXISTS path | path NOT? op rhs )
        rhs           := literal | '(' literal ( ',' literal )* ')'
        path          := ident ':' component ( '.' component | '[' index ']' )*
        component     := ident | string
        index         := int | '*'
    """

    def __init__(self, text):
        self.tokens = tokenize(text)
        self.pos = 0
        self.depth = 0
        self.ast = PatternAST()

    # -- token helpers ----------------------------------------------------

    def peek(self, offset=0):
        idx = self.pos + offset
        if idx >= len(self.tokens):
            return self.tokens[-1]
        return self.tokens[idx]

    def advance(self):
        tok = self.tokens[self.pos]
        if tok.type != T_EOF:
            self.pos += 1
        return tok

    def expect(self, type_, what=None):
        tok = self.peek()
        if tok.type != type_:
            raise PatternError(
                "expected %s, found %s" % (what or type_, _describe(tok)), tok.pos
            )
        return self.advance()

    def expect_keyword(self, keyword):
        tok = self.peek()
        if tok.keyword != keyword:
            raise PatternError("expected %s, found %s" % (keyword, _describe(tok)), tok.pos)
        return self.advance()

    def at_keyword(self, keyword):
        return self.peek().keyword == keyword

    def enter(self):
        self.depth += 1
        if self.depth > MAX_NESTING_DEPTH:
            raise PatternError("pattern nested too deeply", self.peek().pos)

    def leave(self):
        self.depth -= 1

    # -- observation level -----------------------------------------------

    def parse(self):
        if self.peek().type == T_EOF:
            raise PatternError("empty pattern", 0)
        self.obs_followed()
        tok = self.peek()
        if tok.type != T_EOF:
            raise PatternError("unexpected %s" % _describe(tok), tok.pos)
        return self.ast

    def obs_followed(self):
        observations = self.obs_or()
        while self.at_keyword("FOLLOWEDBY"):
            self.advance()
            self.ast.operators.append("FOLLOWEDBY")
            observations.extend(self.obs_or())
        return observations

    def obs_or(self):
        observations = self.obs_and()
        while self.at_keyword("OR"):
            self.advance()
            self.ast.operators.append("OR")
            observations.extend(self.obs_and())
        return observations

    def obs_and(self):
        observations = self.obs_qual()
        while self.at_keyword("AND"):
            self.advance()
            self.ast.operators.append("AND")
            observations.extend(self.obs_qual())
        return observations

    def obs_qual(self):
        observations = self.obs_primary()
        while True:
            qualifier = self.qualifier()
            if qualifier is None:
                break
            self.ast.qualifiers.append(qualifier)
            for obs in observations:
                obs.qualifiers.append(qualifier)
        return observations

    def obs_primary(self):
        tok = self.peek()
        if tok.type == T_LBRACKET:
            self.advance()
            self.enter()
            comparisons = self.comp_or(False)
            self.leave()
            self.expect(T_RBRACKET, "']'")
            obs = Observation(comparisons)
            self.ast.observations.append(obs)
            return [obs]
        if tok.type == T_LPAREN:
            self.advance()
            self.enter()
            observations = self.obs_followed()
            self.leave()
            self.expect(T_RPAREN, "')'")
            return observations
        raise PatternError("expected '[' or '(', found %s" % _describe(tok), tok.pos)

    def qualifier(self):
        kw = self.peek().keyword
        if kw == "WITHIN":
            self.advance()
            tok = self.peek()
            if tok.type not in (T_INT, T_FLOAT):
                raise PatternError("WITHIN requires a number", tok.pos)
            self.advance()
            seconds = _number(tok)
            if seconds <= 0:
                raise PatternError("WITHIN requires a positive number", tok.pos)
            self.expect_keyword("SECONDS")
            return ("WITHIN", seconds)
        if kw == "START":
            self.advance()
            start = self.expect(T_TIMESTAMP, "timestamp literal t'...'")
            self.expect_keyword("STOP")
            stop = self.expect(T_TIMESTAMP, "timestamp literal t'...'")
            for t in (start, stop):
                if parse_timestamp(t.value) is None:
                    raise PatternError("invalid timestamp %r" % t.value, t.pos)
            return ("START", start.value, stop.value)
        if kw == "REPEATS":
            self.advance()
            tok = self.expect(T_INT, "integer")
            count = int(tok.value)
            if count <= 0:
                raise PatternError("REPEATS requires a positive integer", tok.pos)
            self.expect_keyword("TIMES")
            return ("REPEATS", count)
        return None

    # -- comparison level --------------------------------------------------

    def comp_or(self, negated):
        comparisons = self.comp_and(negated)
        while self.at_keyword("OR"):
            self.advance()
            comparisons.extend(self.comp_and(negated))
        return comparisons

    def comp_and(self, negated):
        comparisons = self.comp_test(negated)
        while self.at_keyword("AND"):
            self.advance()
            comparisons.extend(self.comp_test(negated))
        return comparisons

    def comp_test(self, negated):
        # Leading NOT (non-standard placement accepted for robustness, and
        # the standard "NOT EXISTS" form).
        while self.at_keyword("NOT"):
            self.advance()
            negated = True
        tok = self.peek()
        if tok.type == T_LPAREN:
            self.advance()
            self.enter()
            comparisons = self.comp_or(negated)
            self.leave()
            self.expect(T_RPAREN, "')'")
            return comparisons
        if tok.keyword == "EXISTS":
            self.advance()
            object_type, path = self.object_path()
            return [Comparison(object_type, path, "EXISTS", negated, [])]

        object_type, path = self.object_path()
        # Standard placement: "path NOT op value".
        if self.at_keyword("NOT"):
            self.advance()
            negated = True
        op_tok = self.peek()
        if op_tok.type == T_OP:
            self.advance()
            operator = op_tok.value
        elif op_tok.keyword in _KEYWORD_OPS:
            self.advance()
            operator = op_tok.keyword
        else:
            raise PatternError(
                "expected comparison operator, found %s" % _describe(op_tok), op_tok.pos
            )

        if operator == "IN":
            values = self.set_literal()
        else:
            values = [self.literal()]
            self._check_operand(operator, values[0], op_tok)
        return [Comparison(object_type, path, operator, negated, values)]

    def _check_operand(self, operator, literal, op_tok):
        if operator in ("LIKE", "MATCHES", "ISSUBSET", "ISSUPERSET") and literal.kind != "string":
            raise PatternError("%s requires a string operand" % operator, op_tok.pos)

    def set_literal(self):
        self.expect(T_LPAREN, "'(' after IN")
        values = [self.literal()]
        while self.peek().type == T_COMMA:
            self.advance()
            values.append(self.literal())
        self.expect(T_RPAREN, "')'")
        return values

    def literal(self):
        tok = self.peek()
        if tok.type == T_STRING:
            self.advance()
            return Literal("string", tok.value)
        if tok.type == T_INT:
            self.advance()
            return Literal("int", int(tok.value))
        if tok.type == T_FLOAT:
            self.advance()
            return Literal("float", float(tok.value))
        if tok.type == T_TIMESTAMP:
            self.advance()
            if parse_timestamp(tok.value) is None:
                raise PatternError("invalid timestamp %r" % tok.value, tok.pos)
            return Literal("timestamp", tok.value)
        if tok.type == T_HEX:
            self.advance()
            if not _HEX_BODY_RE.match(tok.value):
                raise PatternError("invalid hex literal", tok.pos)
            return Literal("hex", tok.value)
        if tok.type == T_BINARY:
            self.advance()
            if not _B64_BODY_RE.match(tok.value):
                raise PatternError("invalid binary (base64) literal", tok.pos)
            return Literal("binary", tok.value)
        if tok.keyword in ("TRUE", "FALSE"):
            self.advance()
            return Literal("bool", tok.keyword == "TRUE")
        raise PatternError("expected literal value, found %s" % _describe(tok), tok.pos)

    def object_path(self):
        type_tok = self.expect(T_IDENT, "object type")
        if type_tok.keyword is not None:
            # A bare keyword where an object path should be is a syntax error
            # (e.g. "[AND x:y = 1]").
            raise PatternError("unexpected keyword %s" % type_tok.value, type_tok.pos)
        self.expect(T_COLON, "':' after object type")
        path = [self.path_component()]
        while True:
            tok = self.peek()
            if tok.type == T_DOT:
                self.advance()
                path.append(self.path_component())
            elif tok.type == T_LBRACKET:
                self.advance()
                idx = self.peek()
                if idx.type == T_INT:
                    self.advance()
                    path.append(ListIndex(int(idx.value)))
                elif idx.type == T_STAR:
                    self.advance()
                    path.append(ListIndex("*"))
                else:
                    raise PatternError("expected list index", idx.pos)
                self.expect(T_RBRACKET, "']'")
            else:
                break
        return type_tok.value, path

    def path_component(self):
        tok = self.peek()
        if tok.type == T_IDENT:
            self.advance()
            return tok.value
        if tok.type == T_STRING:
            self.advance()
            return tok.value
        raise PatternError("expected property name, found %s" % _describe(tok), tok.pos)


def _describe(tok):
    if tok.type == T_EOF:
        return "end of pattern"
    return "%r" % (tok.value,)


def _number(tok):
    return float(tok.value) if tok.type == T_FLOAT else int(tok.value)


def parse_pattern(pattern):
    """Parse a STIX 2.x pattern string into a :class:`PatternAST`.

    Raises :class:`PatternError` (a ``ValueError``) if the pattern is not
    syntactically valid.  Use :func:`extract_observables` for the forgiving
    variant that never raises.
    """
    if not isinstance(pattern, str):
        raise PatternError("pattern must be a string")
    if len(pattern) > MAX_PATTERN_LENGTH:
        raise PatternError("pattern too long")
    return _Parser(pattern).parse()


# ---------------------------------------------------------------------------
# Observable extraction
# ---------------------------------------------------------------------------

_SIMPLE_COMPONENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_\-]*$")


def _render_component(component):
    if isinstance(component, ListIndex):
        return "[%s]" % (component.index,)
    if _SIMPLE_COMPONENT_RE.match(component):
        return component
    return "'%s'" % component.replace("\\", "\\\\").replace("'", "\\'")


def _render_path(path):
    out = []
    for i, component in enumerate(path):
        rendered = _render_component(component)
        if i and not isinstance(component, ListIndex):
            out.append(".")
        out.append(rendered)
    return "".join(out)


def _classify(object_type, path):
    """Return the observable kind for an object path (never None)."""
    otype = object_type.lower()
    names = [c.lower() if isinstance(c, str) else c for c in path]
    if otype in ("ipv4-addr", "ipv6-addr") and names == ["value"]:
        return "ip"
    if otype == "domain-name" and names == ["value"]:
        return "domain"
    if otype == "url" and names == ["value"]:
        return "url"
    if otype == "file":
        if len(names) == 2 and names[0] == "hashes" and isinstance(names[1], str):
            return "file_hash"
        if names == ["name"]:
            return "file_name"
    if otype == "email-addr" and names == ["value"]:
        return "email"
    if otype == "email-message" and names in (["from_ref", "value"], ["sender_ref", "value"]):
        return "email"
    if otype == "network-traffic" and names in (["dst_ref", "value"], ["src_ref", "value"]):
        return "ip"
    return "other"


def _observables_from_ast(ast):
    found = {}
    seen = {}
    for comp in ast.comparisons:
        if comp.negated:
            continue
        kind = _classify(comp.object_type, comp.path)
        if comp.operator in ("=", "IN"):
            pass
        elif comp.operator == "ISSUBSET" and kind == "ip":
            pass
        else:
            continue
        for literal in comp.values:
            text = literal.as_text()
            if text == "":
                continue
            if kind == "other":
                text = u"%s:%s=%s" % (comp.object_type, _render_path(comp.path), text)
            bucket_seen = seen.setdefault(kind, set())
            if text in bucket_seen:
                continue
            bucket_seen.add(text)
            found.setdefault(kind, []).append(text)
    # Return keys in a stable, documented order.
    return dict((k, found[k]) for k in OBSERVABLE_KEYS if k in found)


def extract_observables(pattern):
    """Parse a STIX 2.x pattern and return the observables it asserts.

    Returns a dict containing only non-empty keys among ``ip``, ``domain``,
    ``url``, ``file_hash``, ``email``, ``file_name`` and ``other``; each value
    is a de-duplicated list in order of first appearance.  ``other`` entries
    are formatted ``"<type>:<path>=<value>"``.

    Never raises: a malformed (or non-string) pattern yields ``{}``.  Nothing
    is logged - the caller decides how to report it.
    """
    try:
        return _observables_from_ast(parse_pattern(pattern))
    except Exception:  # noqa: BLE001 - contract: never raise
        return {}


# ---------------------------------------------------------------------------
# Timestamps
# ---------------------------------------------------------------------------

_TS_RE = re.compile(
    r"^\s*(\d{4})-(\d{2})-(\d{2})"
    r"(?:[Tt ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d+))?)?)?"
    r"\s*(Z|z|[+-]\d{2}(?::?\d{2})?)?\s*$",
    re.ASCII,  # \d must not match non-ASCII (e.g. full-width) digits
)


def parse_timestamp(value):
    """Parse an RFC 3339 / ISO 8601 timestamp into epoch seconds (float).

    Accepts ``Z``/``z`` or numeric offsets (``+02:00``, ``-0500``, ``+02``),
    fractional seconds of any length, and treats a missing offset as UTC.
    A date-only value (``2024-01-31``) is midnight UTC.  Returns ``None`` for
    anything that is not a valid timestamp (including non-strings).
    """
    if isinstance(value, bytes):
        try:
            value = value.decode("ascii")
        except Exception:  # noqa: BLE001
            return None
    if not isinstance(value, str):
        return None
    m = _TS_RE.match(value)
    if not m:
        return None
    year, month, day, hour, minute, second, frac, tz = m.groups()
    try:
        year, month, day = int(year), int(month), int(day)
        hour = int(hour or 0)
        minute = int(minute or 0)
        second = int(second or 0)
        # Validate the calendar date and clock (allow a leap second, 60).
        datetime.date(year, month, day)
        if hour > 23 or minute > 59 or second > 60:
            return None
    except (ValueError, OverflowError):
        return None
    epoch = calendar.timegm((year, month, day, hour, minute, second, 0, 0, 0))
    if frac:
        epoch += float("0." + frac)
    if tz and tz not in ("Z", "z"):
        sign = -1 if tz[0] == "-" else 1
        digits = tz[1:].replace(":", "")
        off_h = int(digits[:2])
        off_m = int(digits[2:4]) if len(digits) >= 4 else 0
        if off_h > 23 or off_m > 59:
            return None
        epoch -= sign * (off_h * 3600 + off_m * 60)
    return float(epoch)


def format_timestamp(epoch):
    """Format epoch seconds as ``YYYY-MM-DDTHH:MM:SS.mmmZ`` (UTC, millis)."""
    millis_total = int(round(float(epoch) * 1000.0))
    seconds, millis = divmod(millis_total, 1000)
    dt = datetime.datetime(1970, 1, 1) + datetime.timedelta(seconds=seconds)
    return "%s.%03dZ" % (dt.strftime("%Y-%m-%dT%H:%M:%S"), millis)


def object_date_added(obj):
    """Return the TAXII ``date_added`` some servers embed in objects, or None."""
    if not isinstance(obj, dict):
        return None
    value = obj.get("date_added")
    if value is None or value == "":
        return None
    return value if isinstance(value, str) else str(value)


def event_time(obj):
    """Epoch seconds to use as the event's ``_time``.

    Fallback order: ``modified``, ``created``, ``date_added`` (on the object
    itself, or in the ``x_splunk_taxii2`` block added by :func:`enrich`),
    then the current time.  Unparseable values are skipped.
    """
    if isinstance(obj, dict):
        candidates = [obj.get("modified"), obj.get("created"), object_date_added(obj)]
        meta = obj.get("x_splunk_taxii2")
        if isinstance(meta, dict):
            candidates.append(meta.get("date_added"))
        for value in candidates:
            parsed = parse_timestamp(value)
            if parsed is not None:
                return parsed
    return time.time()


# ---------------------------------------------------------------------------
# Enrichment
# ---------------------------------------------------------------------------

DEFAULT_WEIGHT = 60


def _as_int(value, default):
    try:
        if isinstance(value, bool):
            return int(value)
        return int(float(value))
    except (TypeError, ValueError, OverflowError):
        return default


def enrich(obj, feed_meta):
    """Return a shallow copy of ``obj`` with an ``x_splunk_taxii2`` block.

    ``feed_meta`` is the dict produced by ``config.feed_meta`` (plus the
    resolved collection/API root added by the feed runner).  Recognised keys:
    ``feed`` (or ``name``), ``collection_id``, ``collection_title``,
    ``api_root``, ``taxii_version``, ``weight``, ``threat_category`` and
    optionally ``date_added`` (used when the object itself carries none).

    The block contains those values (``weight`` as int) and, for
    ``indicator`` objects whose ``pattern_type`` is missing or ``stix``, the
    observable lists from :func:`extract_observables` (only non-empty keys).
    The block is the first key of the returned dict (and hence of the JSON
    event) so that it stays inside Splunk's JSON auto-extraction window.
    The original object is never modified.
    """
    if not isinstance(obj, dict):
        raise TypeError("STIX object must be a dict, got %s" % type(obj).__name__)
    meta = feed_meta if isinstance(feed_meta, dict) else {}

    feed_name = meta.get("feed")
    if feed_name in (None, ""):
        feed_name = meta.get("name")

    block = {
        "feed": feed_name,
        "collection_id": meta.get("collection_id"),
        "collection_title": meta.get("collection_title"),
        "api_root": meta.get("api_root"),
        "taxii_version": meta.get("taxii_version"),
        "weight": _as_int(meta.get("weight", DEFAULT_WEIGHT), DEFAULT_WEIGHT),
        "threat_category": meta.get("threat_category") or "",
        "date_added": object_date_added(obj) or meta.get("date_added"),
    }

    if obj.get("type") == "indicator":
        pattern_type = obj.get("pattern_type")
        if pattern_type is None or (
            isinstance(pattern_type, str) and pattern_type.strip().lower() == "stix"
        ):
            pattern = obj.get("pattern")
            if isinstance(pattern, str):
                block.update(extract_observables(pattern))

    # The block is the FIRST key of the event: Splunk's search-time JSON
    # extraction (KV_MODE=json) only reads the first limits.conf [spath]
    # extraction_cutoff bytes (5000 by default) of _raw, and every normalised
    # field (threat_feed, threat_ip, weight, ...) comes from this block, so it
    # must not end up behind a long description / pattern / reference list.
    out = {"x_splunk_taxii2": block}
    out.update((k, v) for k, v in obj.items() if k != "x_splunk_taxii2")
    return out
