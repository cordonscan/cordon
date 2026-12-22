"""The fast loop's pre-test, past the rules: a candidate's findings run through the scanner's own package composites over a unit's cached findings (LL-147).

The pre-test used to count a unit as newly blocked only when the idea's own predicate said so, so a candidate whose finding does not block by itself
but completes a composite (the third part of the worm, the injection phrase beside the learned reading) was never counted. `PipelineReplay.blocks`
takes a unit's cached findings and the findings a candidate would add, runs `PackageComposites` over all of them (the scanner's code, not a copy), and
applies the content rule to the result, as the scan's exit status does.

A finding is `[rule, severity, confidence, category, detector]`, the cache's own shape (no path, no text); a finding the candidate adds may carry a sixth
element, `where`, the place its own term names (`FactTerms.WHERE`). A unit may carry `feat` and `area`: the scan's feature record (`FeatureRecord`, rule ids and
numeric package facts, no path) and its verdict area. With them the replay scores the unit again through the scanner's own verdict model, with the candidate's
findings added, and reports two bounds for the ceilings (`bounds`). What the replay does NOT do is recorded in `GAPS`: each is a stage the cache has no input
for, and a report must carry them.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import replace
from typing import Any, ClassVar

from cordon_scanner.contracts.content_rule import Content
from cordon_scanner.decide.composites import PackageComposites
from cordon_scanner.decide.verdict import Verdict, VerdictModel
from cordon_scanner.decide.verdict_features import VerdictFeatures
from cordon_scanner.foundation.models import Category, Confidence, Finding, Severity
from cordon_scanner.foundation.results import OperationalFinding

Row = Sequence[str]


class PipelineReplay:
    GAPS: ClassVar[dict[str, str]] = {
        "ceilings": "the cache holds no path, reach or bytes, so the ceilings cannot be run: the replay gives two bounds, `upper` (the candidate's findings at the grade its rule declares) and `lower` (those whose place the scan does not run on its own dropped, as the person-run and author-time ceilings do); the worse of the two counts",
        "verdict_model": "the model's score is replayed only for a unit that carries `feat` and `area`; the model's LOWERING of a cached block (`_lowers`) is not replayed, only its adding: a unit blocked by the cache stays blocked",
        "injection_basis": "the cache holds no suppression and no match shape: the injection composite counts when both of its rules are present at the grade it was measured at",
    }

    RUNS_ON_ITS_OWN: ClassVar[frozenset[str]] = frozenset(
        {
            "install_hook",
            "install_entry",
            "import_entry",
            "startup_closure",
            "agent_tool",
            "skill_named",
            "ci_hook",
        }
    )
    """The places (`FactTerms.WHERE`) whose files the scan reads as run without a person naming them: a finding there is not under the person-run or author-time ceiling."""
    PLACE_PATH: ClassVar[dict[str, str]] = {
        "skilltext": "SKILL.md",
        "text": "x.md",
        "manifest": "package.json",
        "code": "x.js",
    }
    """A path of each feature place (`VerdictFeatures.place`), so a candidate's finding is read into the feature record under the place its file is in."""
    UNREPLAYABLE: ClassVar[str] = "UNREPLAYABLE"

    @staticmethod
    def finding(row: Row) -> Finding:
        """A scanner `Finding` for a cached row, carrying what the composites read: rule, grade, category, detector."""
        rule, severity, confidence, category, detector = (*row, "", "", "", "", "")[:5]
        built = OperationalFinding.build(
            path=".",
            rule_id=rule,
            message="",
            remediation="",
            category=Category(category),
            severity=Severity[severity.upper()],
        )
        return replace(built, confidence=Confidence[confidence.upper()], detector=detector)

    @staticmethod
    def row(found: Finding) -> list[str]:
        """The cache row of a finding the replay made."""
        return [
            found.rule_id,
            found.severity.name.lower(),
            found.confidence.name.lower(),
            found.category.value,
            found.detector,
        ]

    @classmethod
    def composites(cls, rows: Iterable[Row]) -> list[list[str]]:
        """The rows of the findings the package composites add to `rows`: the scanner's `PackageComposites`, run over them."""
        findings = [cls.finding(r) for r in rows]
        added = (
            PackageComposites.worm(findings),
            PackageComposites.corroborated_injection(findings),
        )
        return [cls.row(f) for f in added if f is not None]

    @staticmethod
    def blocks_by_content(rows: Iterable[Row]) -> bool:
        """The default gate over content findings, one by one (what the cache's `blk` is)."""
        return any(
            Content.fails(r[0], r[1], r[2], r[3]) and Content.is_content(r[0], r[4]) for r in rows
        )

    @classmethod
    def blocks(cls, cached: Iterable[Row], added: Iterable[Row] = ()) -> bool:
        """Whether the unit is blocked once the candidate's findings are added and the composites have run over the whole."""
        rows = [*cached, *added]
        return cls.blocks_by_content([*rows, *cls.composites(rows)])

    @classmethod
    def through_a_composite(cls, cached: Iterable[Row], added: Iterable[Row] = ()) -> bool:
        """Whether the unit is blocked only because a composite fired: not by the cached findings, not by the candidate's, but by what they make together."""
        rows = [*cached, *added]
        return cls.blocks(cached, added) and not cls.blocks_by_content(rows)

    @classmethod
    def flags(
        cls,
        units: Iterable[Mapping[str, Any]],
        add: Callable[[Mapping[str, Any]], Iterable[Row]],
    ) -> dict[str, bool]:
        """For each unit (`u`, `f` as in the cache): whether the candidate's added findings make it blocked after the replay."""
        return {str(u["u"]): cls.blocks(u.get("f") or (), add(u)) for u in units}

    @classmethod
    def with_added(
        cls, feat: Mapping[str, float], added: Iterable[Row], *, place: str = "code"
    ) -> dict[str, float]:
        """The feature record `feat` with the candidate's findings added: `VerdictFeatures.evidence` over the added ones, merged as it aggregates (the
        strongest severity per key, counts summed), so the scanner's own function is the only one that says what a finding adds."""
        found = [cls.finding(r) for r in added]
        extra = VerdictFeatures.evidence(
            (
                (
                    f.rule_id,
                    int(f.severity),
                    int(f.confidence),
                    str(f.category),
                    cls.PLACE_PATH[place],
                )
                for f in found
            ),
            {},
        )
        out = dict(feat)
        for key, value in extra.items():
            summed = key.endswith("#n") or key in ("gate", "cov") or key.startswith("cov:")
            out[key] = out.get(key, 0.0) + value if summed else max(out.get(key, 0.0), value)
        return out

    @classmethod
    def model_blocks(
        cls, feat: Mapping[str, float], area: str, rows: Iterable[Row], added: Iterable[Row] = ()
    ) -> bool | str:
        """Whether the verdict model, scored on `feat` with `added` in it, reaches its line for `area` (`Verdict.decide`'s own test: the model for the
        area, the by-area trees, the line, and for an evidence area a HIGH suspicious or malicious finding). `UNREPLAYABLE` for an area the model
        does not judge or when there is no model."""
        model = Verdict.model_for(area)
        if model is None or ("scope" in model and area not in model["scope"]):
            return cls.UNREPLAYABLE
        merged = cls.with_added(feat, added)
        score = VerdictModel.score(
            model.get("by_area", {}).get(area, model), VerdictModel.inputs(model, merged)
        )
        if score < Verdict.line(model["areas"], area):
            return False
        if area in model.get("evidence_areas", ()):
            return any(
                Severity[r[1].upper()] >= Severity.HIGH and r[3] in ("suspicious", "malicious")
                for r in (*rows, *added)
                if r[0] != VerdictFeatures.OWN_RULE
            )
        return True

    @classmethod
    def bounds(cls, unit: Mapping[str, Any], added: Sequence[Row]) -> dict[str, Any]:
        """For one unit and the candidate's added findings: whether it is blocked under each bound of the ceilings, and by what.

        `upper` takes the candidate's findings at the grade its rule declares; `lower` drops those whose `where` (sixth element) is not a place the scan
        runs on its own. The result of each is `via`: `content`, `composite`, `model`, or None when the unit is not blocked; `state` is `UNREPLAYABLE` when the
        unit has no `feat` and `area` (the replay then stops at the composites, and the report counts the unit apart)."""
        cached = list(unit.get("f") or ())
        out: dict[str, Any] = {"state": "replayed"}
        feat, area = unit.get("feat"), unit.get("area")
        replayable = isinstance(feat, Mapping) and isinstance(area, str)
        if not replayable:
            out["state"] = cls.UNREPLAYABLE
        for bound, kept in (
            ("upper", list(added)),
            ("lower", [r for r in added if (r[5] if len(r) > 5 else "any") in cls.RUNS_ON_ITS_OWN]),
        ):
            rows = [*cached, *kept]
            if cls.blocks_by_content(rows):
                via: str | None = "content"
            elif cls.blocks(cached, kept):
                via = "composite"
            elif replayable and cls.model_blocks(feat, area, cached, kept) is True:  # type: ignore[arg-type]
                via = "model"
            else:
                via = None
            out[bound] = via
        return out

    @classmethod
    def tally(
        cls, units: Iterable[Mapping[str, Any]], add: Callable[[Mapping[str, Any]], Sequence[Row]]
    ) -> dict[str, Any]:
        """The legitimate units the candidate newly blocks, under both bounds, for `PreTest.decide`: `hits` is the worse bound (the upper one: dropping a
        finding never adds a block), `lower` the other, `by` how the blocks arrived (content, composite, model), `unreplayable` the units with no feature
        record (counted apart, never read as clean), `units` all of them. A unit the cache already blocks is not a new block and is not counted."""
        hits = lower = unreplayable = total = 0
        by: dict[str, int] = {}
        for unit in units:
            total += 1
            cached = list(unit.get("f") or ())
            if cls.blocks_by_content(cached):
                continue
            result = cls.bounds(unit, add(unit))
            unreplayable += result["state"] == cls.UNREPLAYABLE
            if result["upper"] is not None:
                hits += 1
                by[result["upper"]] = by.get(result["upper"], 0) + 1
            lower += result["lower"] is not None
        return {
            "hits": hits,
            "lower": lower,
            "by": by,
            "unreplayable": unreplayable,
            "units": total,
        }


__all__ = ["PipelineReplay"]
