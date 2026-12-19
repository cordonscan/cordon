"""The lexer runs no regular expression over a string body, or over anything else, beyond a run of one character class.

The design (`reviews/self-improving/08-JS-FRONT-END.md`, the lexer row) allows the C regular-expression engine only for
runs of one character class: spaces, a name's ASCII characters, the rest of a line, a string's plain characters. Such a
run is one forward scan that cannot backtrack, and the state machine takes over at every escape and every character the
class leaves out. Anything more (an alternation, a group, a repeated group, a back-reference, a lookaround) could
backtrack on an attacker's string, so it is refused here, in the patterns the lexer holds and in the calls it makes."""

from __future__ import annotations

import ast
import inspect
import re
import time

import pytest

from cordon_scanner.analysis.javascript.front import lexer as lexer_module
from cordon_scanner.analysis.javascript.front.lexer import Lexer

#: One bracketed character class (escapes allowed inside), optionally negated, repeated by at most one `*` or `+`.
ONE_CLASS_RUN = re.compile(r"\[\^?(?:\\.|[^\]\\])+\][*+]?", re.DOTALL)


class Patterns:
    @staticmethod
    def held() -> list[tuple[str, str]]:
        """Every compiled pattern the lexer class holds, by the attribute that holds it."""
        found: list[tuple[str, str]] = []
        for name, value in vars(Lexer).items():
            values = value.values() if isinstance(value, dict) else [value]
            found.extend((name, v.pattern) for v in values if isinstance(v, re.Pattern))
        return found

    @staticmethod
    def re_uses(source: str) -> list[str]:
        """Every `re.<name>` the module's code names, other than building a pattern or naming its type."""
        return sorted(
            node.attr
            for node in ast.walk(ast.parse(source))
            if isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == "re"
            and node.attr not in ("compile", "Pattern")
        )

    @staticmethod
    def is_one_class_run(pattern: str) -> bool:
        return ONE_CLASS_RUN.fullmatch(pattern) is not None


class TestEveryPatternIsOneCharacterClassRun:
    def test_the_lexer_holds_its_patterns_and_each_is_one_class_run(self) -> None:
        held = Patterns.held()
        assert len(held) >= 5, held
        bad = [(name, pattern) for name, pattern in held if not Patterns.is_one_class_run(pattern)]
        assert bad == [], f"patterns that are more than one character-class run: {bad}"

    def test_the_module_calls_nothing_of_re_but_compile(self) -> None:
        assert Patterns.re_uses(inspect.getsource(lexer_module)) == []

    @pytest.mark.parametrize(
        "pattern",
        ["(a|b)*", "[a-z]+x", "(?:[^'])*", "[a]*[b]*", r"(\w+)\1", "[^']*(?=')", "a+", "[a]{2,}"],
    )
    def test_a_pattern_that_could_backtrack_or_is_not_one_class_is_refused(
        self, pattern: str
    ) -> None:
        assert not Patterns.is_one_class_run(pattern)

    @pytest.mark.parametrize(
        "pattern",
        ["[ \t]+", "[^'\\\\\n\r]*", r"[A-Za-z0-9_$]*", "[\n\r" + chr(0x2028) + chr(0x2029) + "]"],
    )
    def test_the_runs_the_design_allows_are_accepted(self, pattern: str) -> None:
        assert Patterns.is_one_class_run(pattern)

    def test_a_call_of_re_other_than_compile_is_found(self) -> None:
        assert Patterns.re_uses("import re\nre.search('x', s)\nre.compile('[a]')\n") == ["search"]


class TestAStringBodyCostsTimeInProportionToItsLength:
    @staticmethod
    def seconds(text: str) -> float:
        start = time.perf_counter()
        lexer = Lexer(text)
        while lexer.next().kind != "eof":
            pass
        return time.perf_counter() - start

    @pytest.mark.parametrize("body", ["\\'" * 1, "\\\\x" * 1, "a\\" + "'"])
    def test_a_string_of_escapes_and_quotes_lexes_in_linear_time(self, body: str) -> None:
        small = "'" + body * 2_000 + "'"
        large = "'" + body * 32_000 + "'"
        assert self.seconds(large) < 16 * 4 * max(self.seconds(small), 1e-3)
