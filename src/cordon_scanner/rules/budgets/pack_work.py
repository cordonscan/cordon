"""The work a delivered pack's package-scope rules may ask of a scan, counted, not timed (LL-146b).

`PackTime` times a pack's text rules on a fixed corpus; a package-scope rule has no text to match. It asks terms of the facts one scan has of the
package: a `file` term is answered by one pass over the package's files, once per distinct term, and every other term by a set lookup. So the work is
countable, and a count is the same on every machine:

    terms evaluated   every term a rule writes (`all`, `any` and `unless`), each asked once per rule
    facts visited     files checked: the package's file count for each DISTINCT `file` term the scan asks

A pack is measured at load as if every term were asked, over `FILES` calibration files (the worst case: `all` stops at its first term that fails). The
limits are per rule (`MAX_TERMS_PER_RULE`), per pack (`PACK_FACTS`) and for all delivered packs together (`FEED_FACTS`, the distinct file terms of the
packs in order, which share one pass per term). A pack over a limit is refused with the reason, which the scan's result carries like any rule it did
not run (`FeedGaps`). The scan itself is held to `PACKAGE_FACTS` (`decide.package_rules`): past it the remaining package rules are not evaluated and
the scan is incomplete. The backend gate calls `PackWork.problem` as the scanner does.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, ClassVar, NamedTuple

from cordon_scanner.foundation.capabilities import MatchKind
from cordon_scanner.rules.fact_terms import FactTerms, Term

if TYPE_CHECKING:
    from collections.abc import Iterable

    from cordon_scanner.rules.pack import CompiledRule, RulePack


class Work(NamedTuple):
    terms_evaluated: int
    facts_visited: int
    file_terms: frozenset[Term]
    """The distinct `file` terms: what a scan shares across packs."""


class PackWork:
    FILES: ClassVar[int] = 200
    """The files a pack is measured over: a package of ordinary size."""
    MAX_TERMS_PER_RULE: ClassVar[int] = 64
    PACK_FACTS: ClassVar[int] = 1_000_000
    """Facts one pack may visit on the calibration files: 5,000 distinct file terms."""
    FEED_FACTS: ClassVar[int] = 2_000_000
    """Facts all delivered packs together may visit on the calibration files: 10,000 distinct file terms."""
    PACKAGE_FACTS: ClassVar[int] = 5_000_000
    """Facts one scan may visit in a package of any size, before it stops evaluating package rules and says so."""

    @staticmethod
    def package_rules(pack: RulePack) -> list[CompiledRule]:
        return [
            c
            for c in pack.rules
            if c.match.kind == MatchKind.COMPOSITE and c.match.scope == "package"
        ]

    @staticmethod
    def terms_of(compiled: CompiledRule) -> list[Term]:
        match = compiled.match
        return [FactTerms.of_spec(spec) for spec in (*match.all_of, *match.any_of, *match.unless)]

    @classmethod
    def measure(cls, pack: RulePack) -> Work:
        """The work the pack's package-scope rules ask over `FILES` files, every term asked."""
        evaluated, files = 0, set[Term]()
        for compiled in cls.package_rules(pack):
            terms = cls.terms_of(compiled)
            evaluated += len(terms)
            files.update(t for t in terms if t[0] == "file")
        return Work(evaluated, len(files) * cls.FILES, frozenset(files))

    @classmethod
    def problem(cls, pack: RulePack) -> str | None:
        """Why one pack asks too much, or None."""
        for compiled in cls.package_rules(pack):
            count = len(cls.terms_of(compiled))
            if count > cls.MAX_TERMS_PER_RULE:
                return f"rule {compiled.rule.id} has {count} terms, over the limit of {cls.MAX_TERMS_PER_RULE} a rule may have"
        work = cls.measure(pack)
        if work.facts_visited > cls.PACK_FACTS:
            return (
                f"its rules visit {work.facts_visited} facts on {cls.FILES} files "
                f"({len(work.file_terms)} distinct file terms), over its limit of {cls.PACK_FACTS}"
            )
        return None

    @classmethod
    def total_problem(cls, distinct: Iterable[Term]) -> str | None:
        """Why the delivered packs together ask too much, given the distinct file terms of the packs so far, or None."""
        visited = len(set(distinct)) * cls.FILES
        if visited > cls.FEED_FACTS:
            return f"with the packs before it the rules visit {visited} facts on {cls.FILES} files, over the {cls.FEED_FACTS} all packs may visit"
        return None


__all__ = ["PackWork", "Work"]
