"""The process ladder of a detection change and the merge check that refuses a change without its record."""

from __future__ import annotations

import copy
import sys

import pytest

from support import ROOT as REPO

sys.path.insert(0, str(REPO))

from bench.cdi.ladder import Ladder, MergeCheck

GOOD = {
    "ceiling": {"rows": 300, "minutes": 3},
    "fast": {"unseen_gained": 5, "unseen_lost": 0, "benign_n": 2000, "benign_newly_blocked": 1},
    "full": {"malware_lost": 0, "denominator": 5400, "expected_denominator": 5400},
    "paired_gate": {"decision": "pass", "lost": 0},
}
DETECTION = "src/cordon_scanner/detect/code/x.py"


class Records:
    @staticmethod
    def changed(path: list[str], value):
        record = copy.deepcopy(GOOD)
        node = record
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = value
        return record

    @staticmethod
    def commit(record, paths=(DETECTION,), sha="a" * 40):
        return {"sha": sha, "paths": list(paths), "record": record}


class TestTheLadder:
    def test_a_change_that_passes_every_step_is_complete(self) -> None:
        outcome = Ladder.run(GOOD)
        assert (
            outcome["complete"] is True
            and outcome["killed_at"] is None
            and len(outcome["steps"]) == 3
        )

    @pytest.mark.parametrize(
        "path,value,step,reason",
        [
            (["ceiling", "minutes"], 6, "ceiling", "over 5"),
            (["ceiling", "rows"], 0, "ceiling", "not stated"),
            (["fast", "unseen_gained"], 2, "fast", "under +3 unseen"),
            (["fast", "unseen_lost"], 1, "fast", "loses 1 unseen"),
            (["fast", "benign_n"], 1999, "fast", "fixed benign set is 2000"),
            (["fast", "benign_newly_blocked"], None, "fast", "not all stated"),
            (["full", "malware_lost"], 2, "full", "loses 2 malware"),
            (["full", "denominator"], 100, "full", "whole development data"),
        ],
    )
    def test_each_step_stops_a_change_and_says_why(self, path, value, step, reason) -> None:
        outcome = Ladder.run(Records.changed(path, value))
        assert outcome["complete"] is False and outcome["killed_at"] == step
        failed = next(s for s in outcome["steps"] if s["step"] == step)
        assert reason in failed["reason"]

    def test_a_change_killed_at_the_fast_step_never_reaches_the_full_run(self) -> None:
        outcome = Ladder.run(Records.changed(["fast", "unseen_gained"], 0))
        assert [(s["step"], s["reason"]) for s in outcome["steps"]][2] == ("full", "not reached")

    def test_exactly_three_unseen_units_gained_passes_and_five_minutes_passes(self) -> None:
        record = Records.changed(["fast", "unseen_gained"], 3)
        record["ceiling"]["minutes"] = 5
        assert Ladder.run(record)["complete"] is True

    def test_a_record_with_no_steps_is_not_complete(self) -> None:
        assert Ladder.run({})["complete"] is False and Ladder.run({})["killed_at"] == "ceiling"


class TestTheMergeCheck:
    def test_a_detection_change_with_its_record_is_accepted(self) -> None:
        assert MergeCheck.check([Records.commit(GOOD)]) == []

    def test_a_detection_change_with_no_record_is_refused(self) -> None:
        assert MergeCheck.check([Records.commit(None)]) == [
            f"{'a' * 12}: a detection change has no ladder record"
        ]

    def test_a_change_with_no_fast_ab_record_is_refused(self) -> None:
        record = {k: v for k, v in GOOD.items() if k != "fast"}
        assert MergeCheck.check([Records.commit(record)]) == [f"{'a' * 12}: no fast A/B record"]

    def test_a_change_with_no_paired_gate_record_is_refused(self) -> None:
        record = {k: v for k, v in GOOD.items() if k != "paired_gate"}
        assert MergeCheck.check([Records.commit(record)]) == [f"{'a' * 12}: no paired-gate record"]

    def test_a_paired_gate_decision_that_lost_a_unit_is_refused(self) -> None:
        problems = MergeCheck.check([Records.commit(Records.changed(["paired_gate", "lost"], 1))])
        assert problems == [f"{'a' * 12}: the paired gate did not pass with lose-0"]

    def test_a_paired_gate_that_did_not_pass_is_refused(self) -> None:
        problems = MergeCheck.check(
            [Records.commit(Records.changed(["paired_gate", "decision"], "reject"))]
        )
        assert problems == [f"{'a' * 12}: the paired gate did not pass with lose-0"]

    def test_a_ladder_step_that_fails_is_named_with_its_commit(self) -> None:
        problems = MergeCheck.check([Records.commit(Records.changed(["fast", "unseen_gained"], 1))])
        assert problems == [
            f"{'a' * 12}: the fast step fails: under +3 unseen: the change is killed here"
        ]

    def test_a_change_that_touches_no_detection_code_needs_no_record(self) -> None:
        assert (
            MergeCheck.check(
                [
                    Records.commit(
                        None, paths=["docs/guide.md", "tests/unit/x.py", "bench/cdi/gate.py"]
                    )
                ]
            )
            == []
        )

    @pytest.mark.parametrize(
        "path",
        [
            "src/cordon_scanner/rules/loader.py",
            "src/cordon_scanner/decide/verdict.py",
            "src/cordon_scanner/engine/pipeline/detection.py",
            "src/cordon_scanner/analysis/python/x.py",
        ],
    )
    def test_the_detection_directories_each_need_a_record(self, path: str) -> None:
        assert len(MergeCheck.check([Records.commit(None, paths=[path])])) == 1

    def test_each_commit_of_a_range_is_judged_on_its_own(self) -> None:
        commits = [
            Records.commit(GOOD, sha="1" * 40),
            Records.commit(None, sha="2" * 40),
            Records.commit(None, paths=["README.md"], sha="3" * 40),
        ]
        assert MergeCheck.check(commits) == [f"{'2' * 12}: a detection change has no ladder record"]
