"""The loop's run applies the leak guards and the strata where it is driven: a sealed member and its renamed dev sibling give no
candidate, a young malicious release is judged against young legitimate controls, and a stratum with too few controls is named.

On fact vectors only: no package and no sample is read; every record below is hand-made."""

from __future__ import annotations

import sys
from typing import Any

import pytest
from test_census import Kit as CensusKit
from test_distill import FactsKit

from support import ROOT as REPO

sys.path.insert(0, str(REPO))

from bench.cdi.candidate import FactoryRejection
from bench.cdi.census import COUNTED_ONLY, FAMILY_HELD
from bench.cdi.distill import Distiller
from bench.cdi.loop_run import LoopRun
from bench.cdi.test_cdi_skeleton import Build

PARAMS = {"min_families": 3, "budget": 0.5, "alpha": 0.5}
PLANTED = FactsKit.facts(
    [(True, ["install_entry"], ["read_file"]), (False, [], ["spawn", "egress"])]
)


class Window:
    @staticmethod
    def malicious(
        name: str,
        *,
        split: str = "train",
        content: str | None = None,
        age: float = 400,
        earlier: int = 50,
        digest: str | None = None,
        facts: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return {
            "key": name,
            "label": "mal",
            "tier": "confirmed",
            "ecosystem": "npm",
            "split": split,
            "digest": digest or f"d-{name}",
            "content": content if content is not None else f"c-{name}",
            "campaign": "",
            "age_days": age,
            "publisher_releases": earlier,
            "facts": facts or PLANTED,
        }

    @staticmethod
    def legit(
        n: int, *, split: str = "train", age: float = 400, earlier: int = 50
    ) -> list[dict[str, Any]]:
        ordinary = FactsKit.legit(n, split=split)
        return [
            {
                "key": f"{split}-legit-{age}-{earlier}-{i}",
                "label": "legit",
                "tier": None,
                "ecosystem": "npm",
                "split": split,
                "digest": f"dl-{split}-{age}-{i}",
                "content": "",
                "campaign": "",
                "age_days": age,
                "publisher_releases": earlier,
                "facts": ordinary[i].facts,
            }
            for i in range(n)
        ]

    @classmethod
    def confirming(cls) -> list[dict[str, Any]]:
        """The rows the distiller re-measures a chosen predicate on: more releases of an existing family and legitimate releases, split confirm."""
        return [
            *[cls.malicious(f"cf-{j}", split="confirm", content="c-a") for j in range(2)],
            *cls.legit(12, split="confirm"),
        ]

    @classmethod
    def two_clean_families(cls) -> list[dict[str, Any]]:
        return [cls.malicious(f"{f}-{j}", content=f"c-{f}") for f in ("a", "b") for j in range(2)]

    @classmethod
    def with_a_sealed_member_and_its_renamed_sibling(cls) -> list[dict[str, Any]]:
        """Two clean families, a third that exists in train only as a renamed copy of a sealed release, and the rest."""
        third = [
            cls.malicious("sealed-1", split="sealed", content="shared"),
            cls.malicious("renamed-1", split="train", content="shared"),
            cls.malicious("renamed-2", split="train", content="shared"),
        ]
        return [*cls.two_clean_families(), *third, *cls.legit(30), *cls.confirming()]


class TestASealedMemberAndItsRenamedSiblingGiveNoCandidate:
    def test_without_the_guard_the_renamed_sibling_would_make_the_third_family(self) -> None:
        records = Window.with_a_sealed_member_and_its_renamed_sibling()
        run = Distiller(**PARAMS).distill(LoopRun.units(records))
        assert run.candidate is not None, run.refused

    def test_the_loops_run_refuses_that_family_whole_and_makes_no_candidate(self) -> None:
        run, record = LoopRun.distill(
            Window.with_a_sealed_member_and_its_renamed_sibling(), **PARAMS
        )
        assert (
            run.candidate is None
            and record["refused_families"] == 1
            and record["refused_releases"] == 3
        )
        assert record["promotable"] is False

    def test_a_family_that_is_clean_throughout_still_makes_the_third_family(self) -> None:
        third = [Window.malicious(f"c-{j}", content="c-third") for j in range(2)]
        records = [*Window.two_clean_families(), *third, *Window.legit(30), *Window.confirming()]
        run, record = LoopRun.distill(records, minimum_controls=1, **PARAMS)
        assert run.candidate is not None and record["refused_families"] == 0

    def test_the_census_counts_the_renamed_sibling_and_routes_it_nowhere(self) -> None:
        facts = CensusKit.separable()
        records = [
            Window.malicious("sealed-1", split="sealed", content="shared", facts=facts),
            Window.malicious("renamed-1", content="shared", facts=facts),
            Window.malicious("a-0", facts=facts),
        ]
        report = LoopRun.census("w1", records, CensusKit.legit())
        by_key = {v.key: v for v in report.verdicts}
        assert FAMILY_HELD in by_key["renamed-1"].held and by_key["renamed-1"].route == COUNTED_ONLY
        assert by_key["a-0"].eligible is True

    def test_the_factory_refuses_a_miss_of_the_renamed_sibling(self) -> None:
        records = [
            Window.malicious("renamed-1", content="shared", digest="abc123"),
            Window.malicious("sealed-1", split="sealed", content="shared"),
        ]
        with pytest.raises(FactoryRejection, match="its family has a member outside train and dev"):
            LoopRun.factory(records, [Build.miss()], "sha256:aa", Build.manifests("dev"))

    def test_the_factory_takes_a_miss_whose_family_is_clean(self) -> None:
        records = [
            Window.malicious("clean-1", content="own", digest="abc123"),
            Window.malicious("other", content="elsewhere"),
        ]
        assert LoopRun.factory(records, [Build.miss()], "sha256:aa", Build.manifests("dev"))


class TestStrataAndTheirControls:
    def test_each_release_is_in_the_stratum_of_its_age_and_its_publishers_history(self) -> None:
        records = [
            Window.malicious("young", age=5, earlier=0),
            Window.malicious("old"),
            *Window.legit(2, age=5, earlier=0),
        ]
        by_key = {u.key: u.stratum for u in LoopRun.units(records)}
        assert by_key["young"] == "npm:under-30d:first" and by_key["old"] == "npm:1y-3y:established"

    def test_a_young_malicious_release_is_matched_only_with_young_legitimate_controls(self) -> None:
        records = [
            Window.malicious("young", age=5, earlier=0),
            *Window.legit(4, age=5, earlier=0),
            *Window.legit(500, age=900, earlier=80),
        ]
        have, short = LoopRun.controls(records, minimum=3)
        assert have == {"npm:under-30d:first": 4} and short == []

    def test_a_stratum_with_too_few_controls_is_named_in_the_runs_record_and_the_run_is_not_promotable(
        self,
    ) -> None:
        records = [
            *Window.two_clean_families(),
            Window.malicious("young", age=5, earlier=0),
            *Window.legit(40),
        ]
        for extra in range(2):
            records.append(Window.malicious(f"young-{extra}", age=5, earlier=0))
        _, record = LoopRun.distill(records, minimum_controls=10, **PARAMS)
        assert record["strata_short"] == ["npm:under-30d:first"]
        assert (
            record["strata_controls"]["npm:under-30d:first"] == 0 and record["promotable"] is False
        )

    def test_the_run_record_holds_counts_and_stratum_labels_only(self) -> None:
        _, record = LoopRun.distill(Window.with_a_sealed_member_and_its_renamed_sibling(), **PARAMS)
        text = str(record)
        assert "renamed" not in text and "sealed-1" not in text and "d-" not in text
        assert set(record) == {
            "refused_families",
            "refused_releases",
            "strata_controls",
            "strata_short",
            "promotable",
        }


class Stages:
    """Stand-ins for the gate and the shadow run that say what they were asked and answer as told."""

    def __init__(self, gate: str = "proceed", shadow: str = "proceed") -> None:
        self.calls: list[tuple[str, str]] = []
        self.answers = {"gate": gate, "shadow": shadow}

    def run(self, stage: str):
        def answer(candidate: str) -> dict[str, Any]:
            self.calls.append((stage, candidate))
            return {"decision": self.answers[stage], "stage": stage}

        return answer


class TestACandidateGoesThroughTheStagesInOrder:
    @staticmethod
    def advance(
        stages: Stages, *, hits: int, units: int = 4000, families=("a", "b", "c")
    ) -> dict[str, Any]:
        return LoopRun.advance(
            "cand-1",
            "npm",
            families_caught=families,
            own_family="own",
            legit_hits=hits,
            legit_units=units,
            milliseconds=10.0,
            budget_ms=100.0,
            gate=stages.run("gate"),
            shadow=stages.run("shadow"),
        )

    def test_a_candidate_that_fires_on_five_percent_of_the_legitimate_units_is_dropped_at_the_pretest(
        self,
    ) -> None:
        stages = Stages()
        record = self.advance(stages, hits=200)
        assert (record["decision"], record["stopped_at"]) == ("drop", "pretest")
        assert record["pretest"]["decision"] == "drop" and record["pretest"]["reasons"]
        assert record["pretest"]["legit"]["k"] == 200 and record["pretest"]["legit"]["n"] == 4000
        assert record["pretest"]["legit"]["upper"] > 0.05

    def test_neither_the_gate_nor_the_shadow_run_is_asked_about_it(self) -> None:
        stages = Stages()
        record = self.advance(stages, hits=200)
        assert stages.calls == [] and "gate" not in record and "shadow" not in record

    def test_a_sound_candidate_goes_to_the_gate_and_then_the_shadow_run_in_that_order(self) -> None:
        stages = Stages()
        record = self.advance(stages, hits=0)
        assert stages.calls == [("gate", "cand-1"), ("shadow", "cand-1")]
        assert (record["decision"], record["stopped_at"]) == ("proceed", None)
        assert record["pretest"]["decision"] == "proceed"

    def test_a_candidate_the_gate_refuses_is_never_run_in_shadow(self) -> None:
        stages = Stages(gate="drop")
        record = self.advance(stages, hits=0)
        assert stages.calls == [("gate", "cand-1")] and record["stopped_at"] == "gate"
        assert "shadow" not in record

    def test_a_candidate_the_shadow_run_refuses_is_dropped_there_with_both_earlier_records(
        self,
    ) -> None:
        stages = Stages(shadow="drop")
        record = self.advance(stages, hits=0)
        assert record["stopped_at"] == "shadow" and record["gate"]["decision"] == "proceed"

    def test_too_few_families_out_of_family_also_stops_it_before_the_gate(self) -> None:
        stages = Stages()
        record = self.advance(stages, hits=0, families=("own",))
        assert record["stopped_at"] == "pretest" and stages.calls == []


class TestTheCensusReportsAGapAsABlockOnItsOwnLine:
    """LL-94: a malicious release the scan did not read to the end is a block by a gap: on the UNSCORED line, never a
    content miss for a generator; LOST is measured against the previous window's record, and says so when there is none."""

    @staticmethod
    def records() -> list[dict[str, Any]]:
        unread = {**CensusKit.separable(), "complete": False, "content_complete": False}
        return [
            Window.malicious("usable-1", facts=CensusKit.separable()),
            Window.malicious("gap-1", facts=unread),
        ]

    def test_the_gap_release_is_on_the_unscored_line_and_the_other_is_usable(self) -> None:
        report = LoopRun.census("w1", self.records(), CensusKit.legit())
        assert {v.key: v.unscored for v in report.verdicts} == {"usable-1": False, "gap-1": True}
        assert report.lines()[:2] == ["usable: 1", "UNSCORED: 1 (a block by a gap)"]
        assert (report.counts()["usable"], report.counts()["unscored"]) == (1, 1)

    def test_a_gap_release_is_never_fed_to_a_generator(self) -> None:
        report = LoopRun.census("w1", self.records(), CensusKit.legit())
        assert "gap-1" not in {v.key for v in report.for_generators()}

    def test_without_a_previous_window_lost_is_not_measured_and_says_so(self) -> None:
        report = LoopRun.census("w1", self.records(), CensusKit.legit())
        assert report.lines()[2] == "LOST: not measured (no previous window)"

    def test_a_usable_miss_the_previous_window_blocked_is_lost_and_a_gap_block_is_not(self) -> None:
        report = LoopRun.census(
            "w1", self.records(), CensusKit.legit(), previously_blocked=["usable-1", "gap-1"]
        )
        assert report.lines()[2] == "LOST: 1"
        none = LoopRun.census("w1", self.records(), CensusKit.legit(), previously_blocked=[])
        assert none.lines()[2] == "LOST: 0"
