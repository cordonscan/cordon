"""Pack mistakes the loader names that no other test wrote: an engine requirement it cannot read, a match that is not a
mapping or has a key nobody knows, a composite scope that nothing evaluates, bad argument filters on an `ast` rule, and
the rule set's lookups by kind and by id."""

from __future__ import annotations

import pytest

from cordon_scanner.foundation.capabilities import MatchKind
from cordon_scanner.foundation.errors import RulePackError
from cordon_scanner.rules.loader import RuleLoader, RuleSet

PACK = """
pack:
  id: test.pack
  version: 1.0.0
  license: Apache-2.0
{extra}
rules:
  - id: TEST.RULE.001
    category: suspicious
    severity: high
    confidence: medium
    title: A test rule
    message: Something happened.
    remediation: Fix it.
{match}
    tests:
      positive:
        - "dangerous_call(x)"
      negative:
        - "safe_call(x)"
"""
REGEX = "    match:\n      kind: regex\n      pattern: 'dangerous_call\\s*\\('\n"


class Kit:
    @staticmethod
    def pack(match: str = REGEX, extra: str = "") -> str:
        return PACK.format(match=match, extra=extra)

    @staticmethod
    def load(text: str, **options: bool) -> object:
        return RuleLoader(**options).load_text(text, source="test.yaml")


class TestTheEngineRequirement:
    @pytest.mark.parametrize("requirement", ["~1.0", ">=", "newer", "1.0", ">=1.0 <2"])
    def test_a_requirement_with_a_clause_the_loader_cannot_read_is_refused_rather_than_guessed(
        self, requirement: str
    ) -> None:
        with pytest.raises(RulePackError, match="is not understood"):
            Kit.load(Kit.pack(extra=f'  requires_engine: "{requirement}"'))

    def test_empty_clauses_between_commas_are_skipped(self) -> None:
        assert Kit.load(Kit.pack(extra='  requires_engine: ">=0.0,,"')).id == "test.pack"  # type: ignore[attr-defined]


class TestTheMatchBlock:
    def test_a_match_that_is_not_a_mapping_is_refused(self) -> None:
        with pytest.raises(RulePackError, match="`match` must be a mapping"):
            Kit.load(Kit.pack("    match: just a string\n"))

    def test_a_match_key_nobody_knows_is_named(self) -> None:
        with pytest.raises(RulePackError, match=r"unknown match key.*zzz"):
            Kit.load(Kit.pack(REGEX + "      zzz: 1\n"))

    def test_a_composite_declared_for_the_repository_scope_is_refused_because_nothing_evaluates_it(
        self,
    ) -> None:
        match = "    match:\n      kind: composite\n      scope: repository\n      all:\n        - file: {where: unreached}\n"
        with pytest.raises(RulePackError, match="'repository' is declared but not implemented"):
            Kit.load(Kit.pack(match), require_tests=False)


class TestArgumentFilters:
    AST = "    match:\n      kind: ast\n      calls: [eval]\n      argument_matches: 'x'\n"

    @pytest.mark.parametrize(
        ("filters", "reason"),
        [
            ("      argument_excludes: ''\n", "`argument_excludes` must be a non-empty string"),
            ("      argument_excludes: 5\n", "`argument_excludes` must be a non-empty string"),
            ("      argument_calls: os.system\n", "`argument_calls` takes a list of dotted names"),
            (
                "      argument_calls: ['os.system()']\n",
                "`argument_calls` takes a list of dotted names",
            ),
            ("      argument_calls: ['']\n", "`argument_calls` takes a list of dotted names"),
            ("      argument_calls: [5]\n", "`argument_calls` takes a list of dotted names"),
        ],
    )
    def test_a_filter_of_the_wrong_kind_is_a_named_refusal(self, filters: str, reason: str) -> None:
        with pytest.raises(RulePackError, match=reason):
            Kit.load(Kit.pack(self.AST + filters), require_tests=False)

    def test_an_exclude_that_could_backtrack_without_end_is_refused_by_the_same_safety_gate_as_a_match(
        self,
    ) -> None:
        with pytest.raises(RulePackError):
            Kit.load(
                Kit.pack(self.AST + "      argument_excludes: '(a+)+$'\n"), require_tests=False
            )

    def test_a_good_exclude_and_calls_list_load(self) -> None:
        loaded = Kit.load(
            Kit.pack(
                self.AST + "      argument_excludes: 'safe'\n      argument_calls: [os.path.join]\n"
            ),
            require_tests=False,
        )
        assert len(loaded) == 1  # type: ignore[arg-type]


class TestTheRuleSetLookups:
    def test_rules_are_found_by_kind_and_by_id_and_a_missing_id_is_none(self) -> None:
        rules = RuleSet([Kit.load(Kit.pack())])  # type: ignore[list-item]
        assert [r.id for r in rules.by_kind(MatchKind.REGEX)] == ["TEST.RULE.001"]
        assert rules.by_kind(MatchKind.AST) == ()
        assert rules.get("TEST.RULE.001") is not None
        assert rules.get("NO.SUCH.RULE.001") is None
