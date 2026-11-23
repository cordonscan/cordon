"""Every confirmed miss of a new batch gets a DetectionMiss record by itself. Hand-made records only: no package is read."""

from __future__ import annotations

import sys
from typing import Any

from test_census import Kit

from support import ROOT as REPO

sys.path.insert(0, str(REPO))

from bench.cdi.census import FACTS_EXIST, NO_SEPARATING_FACT, READING_GAP, Census, Report
from bench.cdi.loop_run import LoopRun
from bench.cdi.miss_batch import NEEDED_BY_CLASS, MissBatch

BASELINE = {"scanner_version": "afae550", "intel_version": "s3", "model_version": None}


class Batch:
    @staticmethod
    def report() -> Report:
        rows = [
            Kit.row("gap", Kit.unread(), family="f1"),
            Kit.row("same", Kit.contained(), family="f2"),
            Kit.row("facts", Kit.separable(), family="f3"),
        ]
        return Census.run("w1", rows, Kit.legit())

    @staticmethod
    def facts(
        state: str = "confirmed", keys: tuple[str, ...] = ("gap", "same", "facts")
    ) -> dict[str, dict[str, Any]]:
        return {
            key: {
                "artifact_id": f"art:{key}@1.0",
                "artifact_digest": f"digest-{key}",
                "label_ref": f"label:{key}",
                "label_state": state,
                "baseline": BASELINE,
                "reproduce": {
                    "command": f"cordon scan fixture-{key}.tgz",
                    "scan_output_digest": "sha256:dead",
                },
                "detectors_ran": ["capability"],
            }
            for key in keys
        }

    @staticmethod
    def tests(*keys: str) -> dict[str, str]:
        return {key: f"tests/regression/test_{key}.py" for key in keys}


class TestEveryConfirmedMissOfANewBatchGetsARecord:
    def test_each_miss_with_a_regression_test_is_recorded_with_no_one_writing_it(self) -> None:
        done = MissBatch.run(Batch.report(), Batch.facts(), [], Batch.tests("gap", "same", "facts"))
        assert sorted(r["miss_id"] for r in done["records"]) == ["facts", "gap", "same"]
        assert done["counts"] == {
            "recorded": 3,
            "already_recorded": 0,
            "unconfirmed": 0,
            "no_regression_test": 0,
        }

    def test_each_record_says_what_was_absent_why_it_failed_and_what_is_needed(self) -> None:
        done = MissBatch.run(Batch.report(), Batch.facts(), [], Batch.tests("gap", "same", "facts"))
        by_id = {r["miss_id"]: r for r in done["records"]}
        assert by_id["gap"]["needed"]["kind"] == NEEDED_BY_CLASS[READING_GAP] == "extractor"
        assert by_id["same"]["needed"]["kind"] == NEEDED_BY_CLASS[NO_SEPARATING_FACT]
        assert by_id["facts"]["needed"]["kind"] == NEEDED_BY_CLASS[FACTS_EXIST] == "rule"
        assert by_id["gap"]["absent_or_misweighted"][0]["why"].startswith("left unread")
        assert f"census class {READING_GAP}" in by_id["gap"]["failure_mechanism"]
        assert by_id["facts"]["regression_test_ref"] == "tests/regression/test_facts.py"

    def test_a_miss_that_already_has_a_record_is_not_made_again(self) -> None:
        done = MissBatch.run(
            Batch.report(), Batch.facts(), ["gap", "facts"], Batch.tests("gap", "same", "facts")
        )
        assert [r["miss_id"] for r in done["records"]] == ["same"]
        assert done["counts"]["already_recorded"] == 2

    def test_running_the_same_batch_again_after_recording_it_records_nothing(self) -> None:
        first = MissBatch.run(
            Batch.report(), Batch.facts(), [], Batch.tests("gap", "same", "facts")
        )
        again = MissBatch.run(
            Batch.report(),
            Batch.facts(),
            [r["miss_id"] for r in first["records"]],
            Batch.tests("gap", "same", "facts"),
        )
        assert again["records"] == [] and again["counts"]["already_recorded"] == 3

    def test_a_window_with_no_misses_gives_no_records(self) -> None:
        done = MissBatch.run(Census.run("w0", [], Kit.legit()), {}, [], {})
        assert done["records"] == [] and done["counts"]["recorded"] == 0


class TestWhatIsLeftOutIsCountedNotDropped:
    def test_a_miss_whose_label_is_not_confirmed_is_left_out_and_counted(self) -> None:
        facts = Batch.facts()
        facts["same"]["label_state"] = "silver"
        done = MissBatch.run(Batch.report(), facts, [], Batch.tests("gap", "same", "facts"))
        assert sorted(r["miss_id"] for r in done["records"]) == ["facts", "gap"]
        assert done["counts"]["unconfirmed"] == 1

    def test_a_corroborated_label_counts_as_confirmed(self) -> None:
        done = MissBatch.run(
            Batch.report(), Batch.facts("corroborated"), [], Batch.tests("gap", "same", "facts")
        )
        assert done["counts"]["recorded"] == 3

    def test_a_miss_with_no_regression_test_is_refused_and_named_and_the_rest_of_the_batch_is_still_recorded(
        self,
    ) -> None:
        done = MissBatch.run(Batch.report(), Batch.facts(), [], Batch.tests("gap", "facts"))
        assert sorted(r["miss_id"] for r in done["records"]) == ["facts", "gap"]
        assert done["no_regression_test"] == ["same"] and done["counts"]["no_regression_test"] == 1

    def test_the_counts_a_report_is_made_from_hold_no_miss_id(self) -> None:
        done = MissBatch.run(Batch.report(), Batch.facts(), [], Batch.tests("gap", "facts"))
        assert all(isinstance(value, int) for value in done["counts"].values())


class TestTheLoopRunsItOnEveryBatch:
    def test_the_loops_window_gives_the_records_of_its_new_confirmed_misses(self) -> None:
        from test_loop_run import Window

        records = [
            Window.malicious("gap", facts=Kit.unread(), content="g"),
            Window.malicious("facts", facts=Kit.separable(), content="s"),
        ]
        done = LoopRun.misses(
            "w1",
            records,
            Kit.legit(),
            Batch.facts(keys=("gap", "facts")),
            [],
            Batch.tests("gap", "facts"),
        )
        assert sorted(r["miss_id"] for r in done["records"]) == ["facts", "gap"]
