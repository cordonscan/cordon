"""A file the teacher saw run that the static facts call unreached opens one reader item of the start mechanism class."""

from __future__ import annotations

import sys

import pytest

from support import ROOT as REPO

sys.path.insert(0, str(REPO))

from bench.cdi.census import NOT_DETECTION, READING_GAP, MissRow, Verdict
from bench.cdi.loop_run import LoopRun
from bench.cdi.reader_items import OPEN, ReaderTracker
from bench.cdi.start_path import KIND, StartPaths, UnknownMechanism
from test_census import TRUNCATED, Kit

KEY = "a" * 16
OTHER = "b" * 16


class Helpers:
    @staticmethod
    def facts():
        unreached = Kit.file(False, [], ["spawn"])
        unreached["key"] = KEY
        reached = Kit.file(True, ["import_entry"], ["egress"])
        reached["key"] = OTHER
        return Kit.facts([reached, unreached])

    @staticmethod
    def observation(executed, split="train", tier="confirmed", key="m1"):
        return {
            "row": MissRow(key, "fam", "npm", split, tier, Helpers.facts()),
            "executed": executed,
        }


class TestAComputedPathStartOpensOneItemOfThatClass:
    def test_one_unreached_file_run_by_a_computed_path_opens_one_item(self) -> None:
        tracker = ReaderTracker()
        verdicts = StartPaths.verdicts(
            [Helpers.observation([{"file": KEY, "mechanism": "computed_path"}])]
        )
        tracker.apply("w1", verdicts)
        assert list(tracker.items) == [(KIND, "computed_path")]
        item = tracker.items[(KIND, "computed_path")]
        assert item.status == OPEN and item.units == 1 and item.families == ["fam"]

    def test_two_units_with_the_same_mechanism_share_the_one_item(self) -> None:
        both = [
            Helpers.observation([{"file": KEY, "mechanism": "computed_path"}], key=k)
            for k in ("m1", "m2")
        ]
        tracker = ReaderTracker()
        tracker.apply("w1", StartPaths.verdicts(both))
        assert len(tracker.items) == 1 and tracker.items[(KIND, "computed_path")].units == 2

    def test_another_mechanism_is_another_item(self) -> None:
        runs = [{"file": KEY, "mechanism": "computed_path"}, {"file": KEY, "mechanism": "eval"}]
        tracker = ReaderTracker()
        tracker.apply("w1", StartPaths.verdicts([Helpers.observation(runs)]))
        assert sorted(tracker.items) == [(KIND, "computed_path"), (KIND, "eval")]


class TestWhatOpensNothing:
    def test_a_file_the_facts_reach_opens_nothing(self) -> None:
        assert (
            StartPaths.verdicts(
                [Helpers.observation([{"file": OTHER, "mechanism": "computed_path"}])]
            )
            == []
        )

    def test_a_file_the_record_does_not_list_opens_nothing(self) -> None:
        assert (
            StartPaths.verdicts([Helpers.observation([{"file": "c" * 16, "mechanism": "eval"}])])
            == []
        )

    def test_a_unit_where_nothing_ran_opens_nothing(self) -> None:
        assert StartPaths.verdicts([Helpers.observation([])]) == []

    def test_a_mechanism_outside_the_list_is_refused(self) -> None:
        with pytest.raises(UnknownMechanism):
            StartPaths.verdicts([Helpers.observation([{"file": KEY, "mechanism": "magic"}])])

    def test_a_held_unit_opens_no_item_and_is_counted_apart(self) -> None:
        verdicts = StartPaths.verdicts(
            [Helpers.observation([{"file": KEY, "mechanism": "computed_path"}], split="held")]
        )
        assert verdicts[0].route == "counted_only"
        tracker = ReaderTracker()
        tracker.apply("w1", verdicts)
        assert tracker.items == {}


RUN = ({"file": KEY, "mechanism": "computed_path"},)


class Loop:
    @staticmethod
    def record(
        key: str, executed=None, *, split: str = "train", digest: str = "", facts=None
    ) -> dict:
        record = {
            "key": key,
            "label": "mal",
            "tier": "confirmed",
            "ecosystem": "npm",
            "split": split,
            "digest": digest or f"d-{key}",
            "content": f"c-{key}",
            "campaign": "",
            "age_days": 400,
            "publisher_releases": 50,
            "facts": facts or Helpers.facts(),
        }
        if executed is not None:
            record["executed"] = executed
        return record

    @staticmethod
    def opened(records) -> dict:
        tracker = ReaderTracker()
        tracker.apply("w1", LoopRun.census("w1", records, Kit.legit()).verdicts)
        return {k: v for k, v in tracker.items.items() if k[0] == KIND}


class TestTheLoopsCensusTeachesTheStartPath:
    def test_a_record_with_an_unreached_file_run_by_a_computed_path_opens_one_item_of_that_class(
        self,
    ) -> None:
        opened = Loop.opened([Loop.record("m1", RUN)])
        assert list(opened) == [(KIND, "computed_path")]
        assert (
            opened[(KIND, "computed_path")].status == OPEN
            and opened[(KIND, "computed_path")].units == 1
        )

    def test_the_verdict_is_a_reading_gap_that_keeps_the_census_s_own_gaps(self) -> None:
        plain = {v.key: v for v in LoopRun.census("w1", [Loop.record("m1")], Kit.legit()).verdicts}[
            "m1"
        ]
        taught = {
            v.key: v for v in LoopRun.census("w1", [Loop.record("m1", RUN)], Kit.legit()).verdicts
        }["m1"]
        assert taught.klass == READING_GAP and taught.route == "reader"
        assert set(plain.gaps) < set(taught.gaps) and (KIND, "computed_path") in taught.gaps

    def test_the_census_s_own_reading_gaps_stay_beside_the_start_path(self) -> None:
        facts = Helpers.facts()
        unread = Kit.file(True, ["import_entry"], [], unread=[TRUNCATED])
        unread["key"] = "d" * 16
        facts = {
            **facts,
            "files": [*facts["files"], unread],
            "gaps": {TRUNCATED: 1},
            "complete": False,
        }
        plain = LoopRun.census("w1", [Loop.record("m1", facts=facts)], Kit.legit()).verdicts[0]
        taught = LoopRun.census("w1", [Loop.record("m1", RUN, facts=facts)], Kit.legit()).verdicts[
            0
        ]
        assert plain.klass == READING_GAP and plain.gaps
        assert set(taught.gaps) == {*plain.gaps, (KIND, "computed_path")}

    def test_a_miss_the_census_finds_is_not_a_detection_problem_stays_so(self) -> None:
        row = MissRow("m1", "fam", "npm", "train", "confirmed", Helpers.facts())
        verdict = Verdict(
            "m1", "fam", NOT_DETECTION, (), None, True, (), "counted_only", "harness_fault"
        )
        assert StartPaths.merged([verdict], [row], {"m1": RUN}) == [verdict]

    def test_a_record_without_observations_opens_no_start_path_item(self) -> None:
        assert Loop.opened([Loop.record("m1")]) == {}

    def test_a_file_the_facts_reach_opens_nothing(self) -> None:
        assert (
            Loop.opened([Loop.record("m1", [{"file": OTHER, "mechanism": "computed_path"}])]) == {}
        )

    def test_a_held_unit_opens_nothing(self) -> None:
        assert Loop.opened([Loop.record("m1", RUN, split="held")]) == {}

    def test_a_dev_release_in_a_family_with_a_sealed_member_opens_nothing(self) -> None:
        records = [
            Loop.record("m1", RUN, split="dev", digest="same"),
            Loop.record("m2", split="sealed", digest="same"),
        ]
        assert Loop.opened(records) == {}

    def test_the_miss_record_the_loop_writes_names_the_start_mechanism(self) -> None:
        facts = {
            "m1": {
                "artifact_id": "art:m1@1.0",
                "artifact_digest": "d-m1",
                "label_ref": "label:m1",
                "label_state": "confirmed",
                "baseline": {"scanner_version": "s", "intel_version": "i", "model_version": None},
                "reproduce": {
                    "command": "cordon scan fixture-m1.tgz",
                    "scan_output_digest": "sha256:dead",
                },
                "detectors_ran": ["capability"],
            }
        }
        done = LoopRun.misses(
            "w1", [Loop.record("m1", RUN)], Kit.legit(), facts, [], {"m1": "t.py"}
        )
        absent = done["records"][0]["absent_or_misweighted"]
        assert {"what": KIND, "why": "left unread: computed_path"} in absent
