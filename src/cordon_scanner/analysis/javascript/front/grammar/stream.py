"""The token stream the JavaScript parser reads: one token of lookahead with snapshots to back up
to, the operator and statement tables, depth bounding, the literals and names every part of the
grammar reads, and the TypeScript types it passes over without building nodes."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.analysis.javascript.front.lexer import Lexer, Token
from cordon_scanner.analysis.javascript.front.syntax import Node


class ParseError(Exception):
    """A construct the parser could not read; caught at the statement it is in."""


class TooDeep(ParseError):
    """Code nested past `TokenStream.MAX_DEPTH`: well formed as far as it was read, only too deep to read on."""


class TokenStream:
    """What every part of `front.parser.Parser`'s grammar reads through: the current token, how to
    move past it, and the shapes read the same way everywhere."""

    MAX_DEPTH: ClassVar[int] = 64
    #: How near the cap an expression must start to be given up alone (`Expressions.assignment`): within these levels
    #: of `MAX_DEPTH` an expression keeps where it began, so the code nested past the cap is skipped and the statement
    #: holding it is still read. Further out nothing is kept, so a shallow expression costs nothing more.
    GIVE_UP_WINDOW: ClassVar[int] = 16
    #: Where an expression given up for depth ends, at its own bracket level: what follows an expression.
    EXPRESSION_END: ClassVar[frozenset[str]] = frozenset({",", ":", ";", ")", "]", "}"})
    LOOKAHEAD: ClassVar[int] = 512

    #: Binary operators by precedence, low to high.
    BINARY: ClassVar[dict[str, int]] = {
        "??": 1,
        "||": 2,
        "&&": 3,
        "|": 4,
        "^": 5,
        "&": 6,
        "==": 7,
        "!=": 7,
        "===": 7,
        "!==": 7,
        "<": 8,
        ">": 8,
        "<=": 8,
        ">=": 8,
        "instanceof": 8,
        "in": 8,
        "as": 8,
        "satisfies": 8,
        "<<": 9,
        ">>": 9,
        ">>>": 9,
        "+": 10,
        "-": 10,
        "*": 11,
        "/": 11,
        "%": 11,
        "**": 12,
    }
    ASSIGN: ClassVar[frozenset[str]] = frozenset(
        [
            "=",
            "+=",
            "-=",
            "*=",
            "/=",
            "%=",
            "**=",
            "<<=",
            ">>=",
            ">>>=",
            "&=",
            "|=",
            "^=",
            "&&=",
            "||=",
            "??=",
        ]
    )
    #: After these a `/` begins a regular expression.
    REGEX_AFTER_NAME: ClassVar[frozenset[str]] = frozenset(
        [
            "return",
            "typeof",
            "case",
            "in",
            "of",
            "delete",
            "void",
            "throw",
            "new",
            "else",
            "do",
            "yield",
            "await",
            "instanceof",
            "extends",
        ]
    )
    VALUE_END: ClassVar[frozenset[str]] = frozenset({")", "]", "}"})
    STATEMENT_START: ClassVar[frozenset[str]] = frozenset(
        [
            "var",
            "let",
            "const",
            "function",
            "class",
            "if",
            "for",
            "while",
            "do",
            "return",
            "throw",
            "try",
            "switch",
            "break",
            "continue",
            "import",
            "export",
            "async",
        ]
    )

    #: Tokens that, first on a line at bracket level, begin a statement rather than continue one.
    LINE_START_KINDS: ClassVar[frozenset[str]] = frozenset(
        {"name", "string", "number", "template", "template_head"}
    )

    def __init__(self, text: str, *, typescript: bool = False, jsx: bool = True) -> None:
        self.text = text
        self.typescript = typescript
        self.jsx = jsx
        self.lexer = Lexer(text)
        self.depth = 0
        self.errors = 0
        self.prev = Token("punct", ";", 0, 0, False)
        self.tok = self.lexer.next(regex=True)

    # -- token stream ---------------------------------------------------------

    def _regex_next(self) -> bool:
        """Whether a `/` after the current token begins a regular expression."""
        t = self.tok
        if t.kind in ("number", "string", "template", "template_tail", "regex", "private"):
            return False
        if t.kind == "name":
            return t.value in TokenStream.REGEX_AFTER_NAME
        return not (t.kind == "punct" and t.value in TokenStream.VALUE_END)

    def advance(self) -> Token:
        current = self.tok
        self.prev = current
        self.tok = self.lexer.next(regex=self._regex_next())
        return current

    def at(self, value: str) -> bool:
        return self.tok.kind in ("punct", "name") and self.tok.value == value

    def eat(self, value: str) -> bool:
        if self.at(value):
            self.advance()
            return True
        return False

    def expect(self, value: str) -> Token:
        if not self.at(value):
            raise ParseError(f"expected {value!r} at {self.tok.start}")
        return self.advance()

    def snapshot(self) -> tuple[Any, ...]:
        lx = self.lexer
        return (lx.pos, list(lx.braces), lx.newline, self.tok, self.prev)

    def restore(self, state: tuple[Any, ...]) -> None:
        lx = self.lexer
        lx.pos, braces, lx.newline, self.tok, self.prev = state
        lx.braces = list(braces)

    def semicolon(self) -> None:
        """A statement's end: `;`, or where automatic semicolon insertion puts one."""
        if self.eat(";") or self.at("}") or self.tok.kind == "eof" or self.tok.newline:
            return
        raise ParseError(f"expected ';' at {self.tok.start}")

    def node(self, type: str, start: int, **fields: Any) -> Node:
        return Node(type, start, self.prev.end, **fields)

    def _deeper(self) -> None:
        self.depth += 1
        if self.depth > TokenStream.MAX_DEPTH:
            raise TooDeep("nested past the parser's depth")

    def skip_expression(self) -> None:
        """Past one expression, from its first token, without reading it: brackets and template substitutions counted,
        up to what ends it at its own level (`EXPRESSION_END`, or the template part closing the substitution it is in),
        which is left for the caller. Iterative, so code nested past the cap costs no recursion."""
        level = 0
        while self.tok.kind != "eof":
            kind = self.tok.kind
            if level <= 0 and (
                kind in ("template_middle", "template_tail")
                or (kind == "punct" and self.tok.value in TokenStream.EXPRESSION_END)
            ):
                return
            if self.at("{") or self.at("(") or self.at("[") or kind == "template_head":
                level += 1
            elif self.at("}") or self.at(")") or self.at("]") or kind == "template_tail":
                level -= 1
            elif self.jsx and self.at("<"):
                self.past_tag()
                continue
            self.advance()

    def past_tag(self) -> None:
        """From a `<`, the tokens of the tag up to its `>`, each read with `/` as punctuation; a token that cannot be
        in a tag name ends it, so a `<` that was less-than moves on by one token."""
        while True:
            self.prev = self.tok
            self.tok = self.lexer.next(regex=False)
            if self.at(">"):
                self.advance()
                return
            if not (self.tok.kind == "name" or self.tok.value in ("/", ".", ":", "-")):
                return

    def nested(self, read: Callable[..., Node], *args: Any, **kwargs: Any) -> Node:
        """`read(...)` one level deeper, for a construct that holds itself without passing a statement or an
        assignment (`!!a`, `new new A`, `a ** b ** c`, `<a><a/></a>`): past `MAX_DEPTH` it is given up like any other
        nesting, before Python's own recursion limit is reached."""
        self._deeper()
        try:
            return read(*args, **kwargs)
        finally:
            self.depth -= 1

    def _async_function(self) -> bool:
        state = self.snapshot()
        self.advance()
        yes = self.at("function") and not self.tok.newline
        self.restore(state)
        return yes

    def _next_is(self, value: str) -> bool:
        state = self.snapshot()
        self.advance()
        yes = self.at(value)
        self.restore(state)
        return yes

    def _accessor_follows(self) -> bool:
        """Whether a `get` or `set` here is an accessor's keyword: a property name follows it on
        the same line -- otherwise it is a member named `get`."""
        state = self.snapshot()
        self.advance()
        t = self.tok
        yes = not t.newline and (t.kind in ("name", "string", "number", "private") or self.at("["))
        self.restore(state)
        return yes

    @staticmethod
    def _is_async_name(node: Node) -> bool:
        return node.type == "Identifier" and node["name"] == "async"

    def _member_name(self) -> Node:
        t = self.tok
        if t.kind == "private":
            self.advance()
            return Node("PrivateIdentifier", t.start, t.end, name=t.value)
        if t.kind != "name":
            raise ParseError(f"a property name expected at {t.start}")
        self.advance()
        return Node("Identifier", t.start, t.end, name=t.value)

    def literal(self) -> Node:
        t = self.advance()
        if t.kind not in ("string", "number", "regex"):
            raise ParseError(f"a literal expected at {t.start}")
        return Node(
            "Literal", t.start, t.end, value=t.value, raw=self.text[t.start : t.end], kind=t.kind
        )

    def identifier(self) -> Node:
        t = self.tok
        if t.kind != "name":
            raise ParseError(f"a name expected at {t.start}")
        self.advance()
        return Node("Identifier", t.start, t.end, name=t.value)

    def _relex_at(self, pos: int) -> None:
        self.lexer.pos = pos
        self.lexer.newline = False
        self.tok = self.lexer.next(regex=False)

    def _next_kind_is(self, kind: str) -> bool:
        state = self.snapshot()
        self.advance()
        yes = self.tok.kind == kind and not self.tok.newline
        self.restore(state)
        return yes

    if TYPE_CHECKING:
        # The grammar is one mutually recursive component: statements, declarations, expressions,
        # JSX and TypeScript all read each other. These declare, once, what each area calls in the
        # others; the one real definition of each is in its area's class, and mypy checks it
        # against this signature. Nothing here exists at run time.

        # TypeScript's type syntax, skipped (`Dialects`):
        def _type_annotation(self) -> None: ...

        def _type_parameters(self) -> None: ...

        def _type_arguments_maybe(self) -> bool: ...

        def skip_type(self, *, arrow_ends: bool = False) -> None: ...

        def _skip_type_list(self) -> None: ...

        def _skip_balanced(
            self, open_: str, close: str, *, consumed_open: bool = False, limit: int | None = None
        ) -> None: ...

        def assignment(self, *, no_in: bool = False) -> Node: ...

        def expression(self, *, no_in: bool = False) -> Node: ...

        def left_hand_side(self) -> Node: ...

        def statement(self) -> Node: ...

        def _decorators(self) -> None: ...

        def block(self) -> Node: ...

        def primary(self) -> Node: ...

        def binding_target(self) -> Node: ...

        def class_(self, type: str, *, optional_name: bool = False) -> Node: ...

        def function(self, type: str, *, optional_name: bool = False) -> Node: ...

        def function_body(self) -> Node: ...

        def jsx_element(self) -> Node: ...

        def parameters(self) -> list[Node]: ...

        def property_key(self) -> tuple[Node, bool]: ...

        def to_pattern(self, node: Node) -> Node: ...

        def _typescript_declaration(self) -> bool: ...

        def object_literal(self) -> Node: ...
