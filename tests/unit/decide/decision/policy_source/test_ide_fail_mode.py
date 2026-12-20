"""The policy default `defaults.degrade.ide_fail`: what the IDE point does when the decision cannot be had (row BP-8-1).

`closed` (the default) treats the artifact as not passing, `open` only warns. It is compiled into the bundle, a child under a
mandatory parent may close it and never open it, two parents give the stricter, a bundle that opens it needs a loosening, and a policy
that does not state it compiles to the same bytes as before (the field is absent, not `closed`).
"""

from __future__ import annotations

import pytest

from cordon_scanner.cloud.bundle_loosening import Loosening
from cordon_scanner.decide.decision.compiler import PolicyCompiler
from cordon_scanner.decide.decision.policy_source import PolicySource
from cordon_scanner.decide.decision.records import DecisionError, PolicyError


class Make:
    @staticmethod
    def source(
        id_: str,
        mode: str | None = None,
        *,
        mandatory: bool = False,
        extends: tuple[str, ...] = (),
        scope=("acme",),
    ):
        defaults: dict = {} if mode is None else {"degrade": {"ide_fail": mode}}
        return PolicySource.from_json(
            {
                "policy_schema": 2,
                "id": id_,
                "version": 1,
                "scope": list(scope),
                "rules": [],
                "defaults": defaults,
                "mandatory": mandatory,
                "extends": list(extends),
            }
        )

    @classmethod
    def compiled(cls, id_: str, mode: str | None = None, parents=(), **more):
        return PolicyCompiler.compile(cls.source(id_, mode, **more), parents)


class TestTheDefault:
    def test_nothing_stated_is_closed_and_the_compiled_policy_does_not_say_so(self) -> None:
        policy = Make.compiled("acme/base")
        assert policy.defaults.ide_fail_mode() == "closed"
        assert "ide_fail" not in policy.to_json()["defaults"]

    def test_what_is_stated_is_kept_and_in_the_digest(self) -> None:
        opened, closed = Make.compiled("acme/a", "open"), Make.compiled("acme/a", "closed")
        assert (opened.defaults.ide_fail_mode(), closed.defaults.ide_fail_mode()) == (
            "open",
            "closed",
        )
        assert opened.sha256 != closed.sha256 != Make.compiled("acme/a").sha256

    @pytest.mark.parametrize("word", ["Open", "fail", "", "warn"])
    def test_a_word_that_is_not_a_mode_is_refused(self, word: str) -> None:
        with pytest.raises((PolicyError, DecisionError)):
            Make.compiled("acme/a", word)


class TestInheritance:
    def test_a_child_under_a_mandatory_parent_may_close_it(self) -> None:
        parent = Make.compiled("org/root", "open", mandatory=True, scope=())
        child = Make.compiled("acme/team", "closed", parents=(parent,), extends=("org/root",))
        assert child.defaults.ide_fail_mode() == "closed"

    @pytest.mark.parametrize("parent_mode", ["closed", None])
    def test_a_child_under_a_mandatory_parent_may_not_open_it(
        self, parent_mode: str | None
    ) -> None:
        parent = Make.compiled("org/root", parent_mode, mandatory=True, scope=())
        with pytest.raises(PolicyError, match="ide_fail"):
            Make.compiled("acme/team", "open", parents=(parent,), extends=("org/root",))

    def test_a_child_that_is_not_under_a_mandatory_parent_may_open_it(self) -> None:
        parent = Make.compiled("org/root", "closed", scope=())
        child = Make.compiled("acme/team", "open", parents=(parent,), extends=("org/root",))
        assert child.defaults.ide_fail_mode() == "open"

    def test_a_child_that_states_nothing_inherits(self) -> None:
        parent = Make.compiled("org/root", "open", scope=())
        child = Make.compiled("acme/team", None, parents=(parent,), extends=("org/root",))
        assert child.defaults.ide_fail_mode() == "open"

    @pytest.mark.parametrize(
        ("left", "right", "want"),
        [
            ("open", "open", "open"),
            ("open", "closed", "closed"),
            ("closed", "open", "closed"),
            ("open", None, "closed"),
            (None, "open", "closed"),
            (None, None, "closed"),
        ],
    )
    def test_two_parents_give_the_stricter_an_unstated_one_being_closed(
        self, left, right, want
    ) -> None:
        one, two = Make.compiled("org/a", left, scope=()), Make.compiled("org/b", right, scope=())
        child = Make.compiled("acme/team", None, parents=(one, two), extends=("org/a", "org/b"))
        assert child.defaults.ide_fail_mode() == want


class TestALooseningBundle:
    def test_opening_it_is_a_loosening_and_closing_it_is_not(self) -> None:
        closed, opened = Make.compiled("acme/a", "closed"), Make.compiled("acme/a", "open")
        assert "default:ide_fail" in Loosening._defaults(closed, opened)
        assert "default:ide_fail" not in Loosening._defaults(opened, closed)
        assert "default:ide_fail" not in Loosening._defaults(closed, closed)
        assert "default:ide_fail" in Loosening._defaults(Make.compiled("acme/a"), opened)
