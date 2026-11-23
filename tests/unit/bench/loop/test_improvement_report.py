"""The demonstrated-improvement report against the frozen baseline: every number recomputed from the recorded rows."""

from __future__ import annotations

import copy
import sys

import pytest

from support import ROOT as REPO

sys.path.insert(0, str(REPO))

from bench.cdi.improvement_report import ImprovementReport, ReportMismatch
from bench.cdi.scorecard import Baseline, BaselineEdited, Proportions

BASE = Baseline.freeze({"mal_blocked": 300, "mal_n": 400, "benign_blocked": 6, "benign_n": 3000})
BASE_SECONDS = 600.0
LIMITS = "raised-16777216-10000"


class Rows:
    @staticmethod
    def make(
        content_caught: int = 340,
        intel_caught: int = 372,
        mal_n: int = 400,
        benign_n: int = 3000,
        content_fp: int = 6,
        intel_fp: int = 7,
    ):
        rows = []
        for i in range(mal_n):
            rows.append(
                {
                    "k": f"m{i}",
                    "kind": "malware",
                    "content_blocked": i < content_caught,
                    "intel_blocked": i < intel_caught,
                    "seconds": 0.2,
                    "limits": LIMITS,
                }
            )
        for i in range(benign_n):
            rows.append(
                {
                    "k": f"b{i}",
                    "kind": "benign",
                    "content_blocked": i < content_fp,
                    "intel_blocked": i < intel_fp,
                    "seconds": 0.2,
                    "limits": LIMITS,
                }
            )
        return rows

    @staticmethod
    def report(rows=None):
        return ImprovementReport.build(rows or Rows.make(), BASE, baseline_seconds=BASE_SECONDS)


class TestWhatTheReportStates:
    def test_both_sides_state_counts_denominators_and_intervals(self) -> None:
        r = Rows.report()
        assert (r["content_only"]["recall"]["k"], r["content_only"]["recall"]["n"]) == (340, 400)
        assert r["content_only"]["recall"]["interval"] == Proportions.wilson(340, 400)
        assert (
            r["with_intel"]["recall"]["k"],
            r["with_intel"]["benign_rate"]["k"],
            r["with_intel"]["benign_rate"]["n"],
        ) == (372, 7, 3000)
        assert (r["n"], r["limits"]) == (3400, LIMITS)

    def test_false_positives_are_counted_per_side_and_never_named(self) -> None:
        r = Rows.report()
        assert (r["content_only"]["false_positives"], r["with_intel"]["false_positives"]) == (6, 7)
        assert [k for k in r if k in ("rows", "units", "keys", "names")] == []

    def test_each_side_is_set_against_the_frozen_baseline_with_its_gain_and_bounds(self) -> None:
        r = Rows.report()
        assert r["baseline_digest"] == BASE["digest"]
        gain = r["against_baseline"]["with_intel"]
        assert gain["recall_gain"] > r["against_baseline"]["content_only"]["recall_gain"] > 0
        assert gain["recall_gain_low"] <= gain["recall_gain"] <= gain["recall_gain_high"]

    def test_overhead_has_the_median_the_p99_and_the_ratio_of_sums_to_the_baseline(self) -> None:
        r = Rows.report()
        assert r["overhead"] == {
            "median_seconds": 0.2,
            "p99_seconds": 0.2,
            "ratio_of_sums": round(3400 * 0.2 / 600.0, 6),
        }

    def test_the_slowest_one_percent_shows_in_the_p99(self) -> None:
        rows = Rows.make()
        for row in rows[:40]:
            row["seconds"] = 9.0
        assert Rows.report(rows)["overhead"]["p99_seconds"] == 9.0

    def test_no_rows_mixed_or_missing_limits_or_no_baseline_time_is_refused(self) -> None:
        with pytest.raises(ReportMismatch, match="there are none"):
            ImprovementReport.build([], BASE, baseline_seconds=1.0)
        with pytest.raises(ReportMismatch, match="one set of limits"):
            ImprovementReport.build(
                [{**r, "limits": ""} for r in Rows.make()], BASE, baseline_seconds=1.0
            )
        mixed = Rows.make()
        mixed[0]["limits"] = "shipped"
        with pytest.raises(ReportMismatch, match="one set of limits"):
            ImprovementReport.build(mixed, BASE, baseline_seconds=1.0)
        with pytest.raises(ReportMismatch, match="baseline's time"):
            ImprovementReport.build(Rows.make(), BASE, baseline_seconds=0)


class TestEveryNumberIsRecomputable:
    def test_a_report_recomputed_from_its_rows_verifies(self) -> None:
        ImprovementReport.verify(Rows.report(), Rows.make(), BASE, BASE_SECONDS)

    @pytest.mark.parametrize(
        "path",
        [
            ["content_only", "mal_blocked"],
            ["with_intel", "benign_blocked"],
            ["overhead", "ratio_of_sums"],
            ["n"],
            ["limits"],
        ],
    )
    def test_a_number_edited_in_the_report_is_refused(self, path) -> None:
        edited = copy.deepcopy(Rows.report())
        node = edited
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = "other" if path[-1] == "limits" else node[path[-1]] + 1
        with pytest.raises(ReportMismatch):
            ImprovementReport.verify(edited, Rows.make(), BASE, BASE_SECONDS)

    def test_other_rows_than_the_ones_the_report_names_are_refused(self) -> None:
        with pytest.raises(ReportMismatch, match="not the ones the report names"):
            ImprovementReport.verify(Rows.report(), Rows.make(intel_caught=380), BASE, BASE_SECONDS)

    def test_the_order_of_the_rows_does_not_change_the_digest(self) -> None:
        rows = Rows.make()
        assert ImprovementReport.rows_digest(rows) == ImprovementReport.rows_digest(
            list(reversed(rows))
        )

    def test_an_edited_baseline_is_refused(self) -> None:
        edited = {"counts": {**BASE["counts"], "mal_blocked": 399}, "digest": BASE["digest"]}
        with pytest.raises(BaselineEdited):
            ImprovementReport.verify(Rows.report(), Rows.make(), edited, BASE_SECONDS)

    def test_a_different_baseline_time_changes_the_overhead_and_is_refused(self) -> None:
        with pytest.raises(ReportMismatch, match="overhead"):
            ImprovementReport.verify(Rows.report(), Rows.make(), BASE, 300.0)
