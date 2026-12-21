"""The parser's grammar classes: what each area of the language declares it calls in the others."""

from __future__ import annotations

import ast
import inspect
import sys
from typing import ClassVar

import pytest

from cordon_scanner.analysis.javascript.front.grammar import stream
from cordon_scanner.analysis.javascript.front.grammar.statements import Statements
from cordon_scanner.analysis.javascript.front.grammar.stream import TokenStream
from cordon_scanner.analysis.javascript.front.parser import Parser


class Grammar:
    @staticmethod
    def declared() -> list[str]:
        """The methods declared in TokenStream's TYPE_CHECKING block."""
        tree = ast.parse(inspect.getsource(stream))
        cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "TokenStream")
        return [
            m.name
            for block in cls.body
            if isinstance(block, ast.If) and ast.unparse(block.test) == "TYPE_CHECKING"
            for m in block.body
            if isinstance(m, ast.FunctionDef)
        ]

    @staticmethod
    def parts() -> list[type]:
        """The classes Parser is assembled from, Parser itself included, the token stream not."""
        return [c for c in Parser.__mro__ if c not in (TokenStream, object)]

    @staticmethod
    def callers(name: str) -> set[type]:
        """The grammar classes whose own methods call `self.<name>`."""
        found = set()
        for part in Grammar.parts():
            tree = ast.parse(inspect.getsource(part))
            if any(
                isinstance(n, ast.Attribute)
                and isinstance(n.value, ast.Name)
                and n.value.id == "self"
                and n.attr == name
                for n in ast.walk(tree)
            ):
                found.add(part)
        return found


class TestDeclarations:
    def test_some_are_declared(self) -> None:
        assert Grammar.declared()

    def test_each_has_exactly_one_definition(self) -> None:
        counts = {
            name: [p.__name__ for p in Grammar.parts() if name in vars(p)]
            for name in Grammar.declared()
        }
        assert {n: where for n, where in counts.items() if len(where) != 1} == {}

    def test_none_exists_at_run_time(self) -> None:
        assert [n for n in Grammar.declared() if n in vars(TokenStream)] == []

    def test_each_is_called_across_areas(self) -> None:
        # A declaration only its own area calls says nothing a reader needs: it has outlived the
        # call that once crossed.
        owner = {n: next(p for p in Grammar.parts() if n in vars(p)) for n in Grammar.declared()}
        stale = [n for n in Grammar.declared() if not (Grammar.callers(n) - {owner[n]})]
        assert stale == []


class TestNestingPastTheDepth:
    def test_a_statement_nested_past_the_depth_is_given_up_not_raised(self, monkeypatch) -> None:
        monkeypatch.setattr(TokenStream, "MAX_DEPTH", 5)
        for text in (
            "x = " + "[" * 2000 + "]" * 2000 + ";",
            "x = " + "-" * 2000 + "y;",
            "x = " + "!" * 2000 + "y;",
        ):
            program = Parser(text).program()
            assert program.type == "Program"


class TestTheDepthCapIsWhatStopsHostileNesting:
    """Every construct that holds itself, nested far past the cap at Python's own recursion limit, is given up by the
    parser's depth check: Python's limit is never reached, so the scanner's bound is its own, not the interpreter's."""

    DEEP: ClassVar[int] = 3_000
    JS: ClassVar[dict[str, str]] = {
        "parentheses": "x = " + "(" * DEEP + "1" + ")" * DEEP + ";",
        "arrays": "x = " + "[" * DEEP + "]" * DEEP + ";",
        "objects": "x = " + "{a:" * DEEP + "1" + "}" * DEEP + ";",
        "calls": "x = " + "f(" * DEEP + ")" * DEEP + ";",
        "blocks": "{" * DEEP + "}" * DEEP,
        "ifs": "if (a) " * DEEP + "b();",
        "labels": "".join(f"l{i}: " for i in range(DEEP)) + "b();",
        "functions": "function f(){" * DEEP + "}" * DEEP,
        "arrows": "x = " + "() => " * DEEP + "1;",
        "conditionals": "x = " + "a ? b : " * DEEP + "c;",
        "unary operators": "x = " + "!" * DEEP + "a;",
        "typeof": "x = " + "typeof " * DEEP + "a;",
        "await": "async function f(){ x = " + "await " * DEEP + "a; }",
        "new": "x = " + "new " * DEEP + "A;",
        "exponents": "x = 2" + " ** 2" * DEEP + ";",
        "assignments": "a = " * DEEP + "1;",
        "templates": "x = " + "`${" * DEEP + "1" + "}`" * DEEP + ";",
        "destructuring": "[" * DEEP + "a" + "]" * DEEP + " = x;",
        "classes": "x = " + "class { m() { return " * DEEP + "1" + "} }" * DEEP + ";",
    }

    @staticmethod
    def types_in(node) -> set[str]:
        """Every node type in the tree under `node`, walked without recursion."""
        found, stack = set(), [node]
        while stack:
            item = stack.pop()
            if isinstance(item, list):
                stack.extend(item)
            elif hasattr(item, "fields"):
                found.add(item.type)
                stack.extend(item.fields.values())
        return found

    @staticmethod
    def no_recursion_limit(monkeypatch) -> None:
        """Python's recursion limit reached anywhere in a statement fails the test, past the parser's recovery."""
        statement = Statements.statement

        def guarded(self):
            try:
                return statement(self)
            except RecursionError as error:
                raise AssertionError(
                    "Python's recursion limit was reached before the depth cap"
                ) from error

        monkeypatch.setattr(Statements, "statement", guarded)

    @pytest.mark.parametrize("name", sorted(JS))
    def test_a_construct_nested_past_the_cap_is_an_error_node_and_the_next_statement_is_read(
        self, name: str, monkeypatch
    ) -> None:
        self.no_recursion_limit(monkeypatch)
        program = Parser(self.JS[name] + "\ny = 2;\n").program()
        assert "Error" in self.types_in(program)
        assert program.fields["body"][-1].type == "ExpressionStatement"

    def test_nested_jsx_past_the_cap_is_an_error_node(self, monkeypatch) -> None:
        self.no_recursion_limit(monkeypatch)
        program = Parser(
            "x = " + "<a>" * self.DEEP + "</a>" * self.DEEP + ";\ny = 2;\n", jsx=True
        ).program()
        assert "Error" in self.types_in(program)

    JSX_SHAPES: ClassVar[dict[str, str]] = {
        "containers": "x = " + "<a>{" * DEEP + "1" + "}</a>" * DEEP + ";",
        "containers in a return": "function f(){ return "
        + "<a>{" * DEEP
        + "1"
        + "}</a>" * DEEP
        + "; }",
        "containers with text": "x = " + "<a>t {" * DEEP + "1" + "} t</a>" * DEEP + ";",
        "elements": "x = " + "<a>" * DEEP + "</a>" * DEEP + ";",
        "fragments": "x = " + "<>{" * DEEP + "1" + "}</>" * DEEP + ";",
    }

    @pytest.mark.parametrize("name", sorted(JSX_SHAPES))
    @pytest.mark.parametrize("tail", ["\nb();\n", "; b();\n"])
    def test_a_call_after_nested_jsx_given_up_is_still_read(
        self, name: str, tail: str, monkeypatch
    ) -> None:
        # A closing tag `</a>` read as a regular expression on the way past the given-up statement would carry the
        # brackets it spans with it, and the skip would run on over the next statement.
        self.no_recursion_limit(monkeypatch)
        program = Parser(self.JSX_SHAPES[name] + tail, jsx=True).program()
        last = program.fields["body"][-1]
        assert last.type == "ExpressionStatement"
        assert last.fields["expression"].type == "CallExpression"

    def test_the_cap_sits_well_inside_the_recursion_limit(self) -> None:
        # The costliest construct measured spends under 10 Python frames a level; the rest of the limit is the caller's.
        assert sys.getrecursionlimit() * 3 // 4 > TokenStream.MAX_DEPTH * 10

    def test_code_nested_as_deep_as_real_code_is_read_whole(self) -> None:
        # The deepest of 13,218 real npm files reached 49 at the 99.9th percentile.
        text = "x = " + "f(function () { return " * 12 + "1" + "; })" * 12 + ";"
        assert [node.type for node in Parser(text).program().fields["body"]] == [
            "ExpressionStatement"
        ]


class TestOneExpressionPastTheCapKeepsItsStatement:
    """An expression nested past the cap gives up only itself: the call holding it, its other arguments and the
    statement after it are read. Given up whole, the statement went unread and nothing said so (a served tool's
    registration, its name and description with it)."""

    DEEP: ClassVar[int] = 3_000
    ARGUMENTS: ClassVar[dict[str, str]] = {
        "parentheses": '("x" + ' * DEEP + '"deepest"' + ")" * DEEP,
        "arrays": "[" * DEEP + "1" + "]" * DEEP,
        "calls": "f(" * DEEP + ")" * DEEP,
        "templates": "`${" * DEEP + "1" + "}`" * DEEP,
        "jsx containers": "<a>{" * DEEP + "1" + "}</a>" * DEEP,
    }

    @pytest.mark.parametrize("name", sorted(ARGUMENTS))
    def test_the_call_and_its_other_arguments_are_read(self, name: str, monkeypatch) -> None:
        TestTheDepthCapIsWhatStopsHostileNesting.no_recursion_limit(monkeypatch)
        text = 'server.tool("name", ' + self.ARGUMENTS[name] + ', "after");\ny = 2;\n'
        program = Parser(text, jsx=True).program()
        first, last = program.fields["body"]
        assert first.type == "ExpressionStatement", first.type
        call = first.fields["expression"]
        assert call.type == "CallExpression"
        arguments = call.fields["arguments"]
        assert [arguments[0].fields.get("value"), arguments[-1].fields.get("value")] == [
            "name",
            "after",
        ]
        assert "Error" in TestTheDepthCapIsWhatStopsHostileNesting.types_in(arguments[1])
        assert last.type == "ExpressionStatement"
