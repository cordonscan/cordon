"""LL-147: a candidate whose block arrives through a composite is counted by the pre-test, which runs the scanner's own composites over a unit's cached findings."""

from __future__ import annotations

from typing import Any, ClassVar

import pytest
from bench.cdi.pipeline_replay import PipelineReplay

from cordon_scanner.decide.verdict import Verdict

SELF_PUBLISH = ["SUSPECT.REGISTRY.SELF_PUBLISH.001", "medium", "medium", "suspicious", "capability"]
DECODE_EXEC = ["SUSPECT.DECODE_EXEC.001", "medium", "medium", "suspicious", "capability"]
REMOTE_CODE = ["SUSPECT.DROPPER.REMOTE_CODE.001", "medium", "medium", "suspicious", "capability"]


class TestAWormPartThatDoesNotBlockAloneCompletesTheComposite:
    def test_the_cached_findings_alone_do_not_block(self) -> None:
        assert PipelineReplay.blocks([SELF_PUBLISH, DECODE_EXEC]) is False

    def test_the_candidates_own_finding_does_not_block_by_the_content_rule(self) -> None:
        """Today's pre-test: the unit with the candidate's finding added, judged one finding at a time, is still not blocked."""
        assert PipelineReplay.blocks_by_content([SELF_PUBLISH, DECODE_EXEC, REMOTE_CODE]) is False

    def test_with_the_composites_the_unit_is_blocked_and_the_block_came_through_one(self) -> None:
        cached, added = [SELF_PUBLISH, DECODE_EXEC], [REMOTE_CODE]
        assert PipelineReplay.blocks(cached, added) is True
        assert PipelineReplay.through_a_composite(cached, added) is True

    def test_the_composite_is_the_scanners_own_finding(self) -> None:
        made = PipelineReplay.composites([SELF_PUBLISH, DECODE_EXEC, REMOTE_CODE])
        assert [r[0] for r in made] == ["MALWARE.WORM.SELF_PROPAGATION.001"]
        assert made[0][1] == "critical" and made[0][3] == "malicious"

    def test_two_of_three_parts_make_no_composite(self) -> None:
        assert PipelineReplay.composites([SELF_PUBLISH, REMOTE_CODE]) == []
        assert PipelineReplay.blocks([SELF_PUBLISH], [REMOTE_CODE]) is False

    def test_a_part_graded_under_medium_does_not_count(self) -> None:
        low = [*REMOTE_CODE[:1], "low", *REMOTE_CODE[2:]]
        assert PipelineReplay.blocks([SELF_PUBLISH, DECODE_EXEC], [low]) is False


class TestWhatTheReplayDoesNotChange:
    def test_a_unit_the_gate_already_blocks_is_not_counted_as_through_a_composite(self) -> None:
        blocking = ["MALWARE.EXFIL.001", "high", "high", "malicious", "capability"]
        assert PipelineReplay.blocks([blocking]) is True
        assert PipelineReplay.through_a_composite([blocking], []) is False

    def test_an_intel_finding_is_not_content(self) -> None:
        known = ["MALWARE.PACKAGE.KNOWN.001", "critical", "confirmed", "malicious", "intel"]
        assert PipelineReplay.blocks_by_content([known]) is False

    def test_nothing_added_and_nothing_cached_blocks_nothing(self) -> None:
        assert PipelineReplay.blocks([], []) is False

    def test_the_gaps_are_named_for_every_report(self) -> None:
        assert set(PipelineReplay.GAPS) == {"ceilings", "verdict_model", "injection_basis"}


class TestInjectionPhraseBesideTheLearnedReading:
    PHRASE: ClassVar[list[str]] = [
        "SUSPECT.AGENT.ATR.PROMPT_INJECTION.001",
        "medium",
        "low",
        "suspicious",
        "agents",
    ]
    READING: ClassVar[list[str]] = [
        "SUSPECT.AGENT.SKILL_INSTRUCTIONS.001",
        "low",
        "low",
        "suspicious",
        "agents",
    ]

    def test_both_present_make_the_corroborated_finding(self) -> None:
        made = PipelineReplay.composites([self.PHRASE, self.READING])
        assert [r[0] for r in made] == ["SUSPECT.AGENT.INJECTION_CORROBORATED.001"]

    def test_the_phrase_at_another_grade_is_not_the_one_measured(self) -> None:
        other = [self.PHRASE[0], "high", "high", *self.PHRASE[3:]]
        assert PipelineReplay.composites([other, self.READING]) == []


class TestFlagsOverUnits:
    def test_a_candidate_adding_the_third_part_flags_exactly_the_units_that_hold_the_other_two(
        self,
    ) -> None:
        units = [
            {"u": "a", "f": [SELF_PUBLISH, DECODE_EXEC]},
            {"u": "b", "f": [SELF_PUBLISH]},
            {"u": "c", "f": []},
        ]
        flagged = PipelineReplay.flags(units, lambda u: [REMOTE_CODE])
        assert flagged == {"a": True, "b": False, "c": False}


NEW = "SUSPECT.TEST.NEW.001"
NEW_ROW = [NEW, "high", "medium", "suspicious", "capability"]
WEAK_ROW = [NEW, "medium", "medium", "suspicious", "capability"]
"""WEAK_ROW does not block as a finding; NEW_ROW does."""


class Kit:
    @staticmethod
    def model(*, evidence_areas: tuple[str, ...] = ()) -> dict[str, Any]:
        """A one-tree model of the scanner's own shape: it scores a package high only when the feature of NEW is above zero."""
        return {
            "format": 2,
            "features": [f"r:{NEW}"],
            "baseline": -3.0,
            "trees": [
                [
                    {
                        "leaf": False,
                        "feature": 0,
                        "threshold": 0.0,
                        "left": 1,
                        "right": 2,
                        "missing_left": True,
                    },
                    {"leaf": True, "value": 0.0},
                    {"leaf": True, "value": 6.0},
                ]
            ],
            "areas": {"package": 0.5},
            "floor": [],
            "evidence_areas": list(evidence_areas),
        }

    @staticmethod
    def install(monkeypatch: pytest.MonkeyPatch, model: dict[str, Any] | None) -> None:
        monkeypatch.setattr(Verdict, "model_for", staticmethod(lambda area: model))

    UNIT: ClassVar[dict[str, Any]] = {"u": "a", "f": [], "feat": {"max": 1.0}, "area": "package"}


class TestTheFeatureRecordWithTheCandidateAdded:
    def test_a_new_rule_adds_its_keys_and_a_known_one_takes_the_stronger_grade_and_counts_twice(
        self,
    ) -> None:
        feat = {f"r:{NEW}": 1.0, f"r:{NEW}#n": 1.0, "max": 1.0, "gate": 0.0}
        merged = PipelineReplay.with_added(feat, [NEW_ROW])
        assert merged[f"r:{NEW}"] == 3.0 and merged[f"r:{NEW}#n"] == 2.0
        assert merged["max"] == 3.0 and merged["gate"] == 1.0

    def test_the_record_given_is_not_changed(self) -> None:
        feat = {"max": 1.0}
        PipelineReplay.with_added(feat, [NEW_ROW])
        assert feat == {"max": 1.0}

    def test_the_place_of_the_added_finding_is_the_place_key_it_adds_to(self) -> None:
        merged = PipelineReplay.with_added({}, [NEW_ROW], place="manifest")
        assert "w:manifest" in merged and "w:code" not in merged


class TestTheModelAddsABlockOnlyBecauseOfTheCandidate:
    def test_a_unit_under_the_line_goes_over_it_with_the_candidates_finding(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.install(monkeypatch, Kit.model())
        assert PipelineReplay.model_blocks({"max": 1.0}, "package", [], []) is False
        assert PipelineReplay.model_blocks({"max": 1.0}, "package", [], [NEW_ROW]) is True

    def test_an_evidence_area_blocks_only_beside_a_high_suspicious_finding(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.install(monkeypatch, Kit.model(evidence_areas=("package",)))
        weak = [NEW, "medium", "medium", "suspicious", "capability"]
        assert PipelineReplay.model_blocks({}, "package", [], [weak]) is False
        assert PipelineReplay.model_blocks({}, "package", [], [NEW_ROW]) is True

    def test_no_model_for_the_area_is_not_a_no_block_it_is_unreplayable(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.install(monkeypatch, None)
        assert PipelineReplay.model_blocks({}, "package", [], [NEW_ROW]) == "UNREPLAYABLE"
        scoped = {**Kit.model(), "scope": ["npm"]}
        Kit.install(monkeypatch, scoped)
        assert PipelineReplay.model_blocks({}, "package", [], [NEW_ROW]) == "UNREPLAYABLE"


class TestBothBoundsOfTheCeilings:
    def test_a_finding_where_the_scan_runs_on_its_own_blocks_under_both_bounds(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.install(monkeypatch, Kit.model())
        out = PipelineReplay.bounds(Kit.UNIT, [[*WEAK_ROW, "install_hook"]])
        assert out == {"state": "replayed", "upper": "model", "lower": "model"}

    def test_a_finding_where_a_person_runs_it_blocks_only_under_the_upper_bound(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.install(monkeypatch, Kit.model())
        out = PipelineReplay.bounds(Kit.UNIT, [[*WEAK_ROW, "any"]])
        assert out["upper"] == "model" and out["lower"] is None

    def test_a_unit_without_a_feature_record_is_unreplayable_and_still_gets_the_composites(
        self,
    ) -> None:
        unit = {"u": "a", "f": [SELF_PUBLISH, DECODE_EXEC]}
        out = PipelineReplay.bounds(unit, [[*REMOTE_CODE, "install_hook"]])
        assert out == {"state": "UNREPLAYABLE", "upper": "composite", "lower": "composite"}

    def test_a_unit_the_cache_already_blocks_is_blocked_by_content_under_both(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.install(monkeypatch, Kit.model())
        blocking = ["MALWARE.EXFIL.001", "high", "high", "malicious", "capability"]
        out = PipelineReplay.bounds({**Kit.UNIT, "f": [blocking]}, [])
        assert out["upper"] == out["lower"] == "content"

    def test_the_gap_for_the_ceilings_says_there_are_two_bounds_and_the_worse_counts(self) -> None:
        assert (
            "`upper`" in PipelineReplay.GAPS["ceilings"]
            and "worse of the two" in PipelineReplay.GAPS["ceilings"]
        )


class TestTheTallyForThePreTest:
    def test_hits_are_the_worse_bound_and_the_rest_is_counted_apart(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.install(monkeypatch, Kit.model())
        blocking = ["MALWARE.EXFIL.001", "high", "high", "malicious", "capability"]
        units = [
            {**Kit.UNIT, "u": "a"},
            {**Kit.UNIT, "u": "b", "f": [blocking]},
            {"u": "c", "f": []},
        ]
        tally = PipelineReplay.tally(units, lambda u: [[*WEAK_ROW, "any"]])
        assert tally == {"hits": 1, "lower": 0, "by": {"model": 1}, "unreplayable": 1, "units": 3}

    def test_the_pre_test_records_the_unreplayable_units_and_drops_nothing_for_them(self) -> None:
        from bench.cdi.pretest import PreTest

        kwargs: dict[str, Any] = {
            "families_caught": ["a", "b", "c", "d"],
            "own_family": "x",
            "legit_hits": 0,
            "legit_units": 2000,
            "milliseconds": 1,
            "budget_ms": 10,
        }
        assert "unreplayable" not in PreTest.decide("c", "npm", **kwargs)["legit"]
        assert PreTest.decide("c", "npm", **kwargs, unreplayable=7)["legit"]["unreplayable"] == 7
