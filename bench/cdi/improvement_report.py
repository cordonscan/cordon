"""The demonstrated-improvement report against the frozen baseline, every number recomputable from the recorded rows.

From one recorded row per unit (its kind, whether the content rules alone blocked it, whether the build with intelligence blocked
it, and its scan time) the report states, with the denominators and the limits the rows were scanned under:

    content only      recall on malware and the share of benign units blocked, each with its 95% interval
    with intel        the same, for the build that also reads the intelligence feed
    false positives   the benign units each side blocks (a count, never a name)
    against baseline  the incremental value of each side over the frozen baseline (`Scorecard`)
    overhead          the median and 99th percentile scan time, and the ratio of summed times to the baseline's

The report carries the sha256 of the rows. `ImprovementReport.verify` recomputes every number from the rows and refuses a report that
differs in any: nothing in it is typed in. Nothing here names a unit."""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Mapping, Sequence
from typing import Any

from bench.cdi.scorecard import Baseline, Proportions, Scorecard


class ReportMismatch(ValueError):
    """A report states a number the rows do not give, or its rows are not the ones it names."""


class ImprovementReport:
    @staticmethod
    def rows_digest(rows: Sequence[Mapping[str, Any]]) -> str:
        canonical = sorted(
            json.dumps(
                {
                    k: r[k]
                    for k in ("k", "kind", "content_blocked", "intel_blocked", "seconds", "limits")
                },
                sort_keys=True,
            )
            for r in rows
        )
        return hashlib.sha256("\n".join(canonical).encode("utf-8")).hexdigest()

    @staticmethod
    def _side(rows: Sequence[Mapping[str, Any]], field: str) -> dict[str, Any]:
        malware = [r for r in rows if r["kind"] == "malware"]
        benign = [r for r in rows if r["kind"] == "benign"]
        caught = sum(1 for r in malware if r[field])
        false_blocks = sum(1 for r in benign if r[field])
        return {
            "mal_blocked": caught,
            "mal_n": len(malware),
            "benign_blocked": false_blocks,
            "benign_n": len(benign),
            "recall": {
                "k": caught,
                "n": len(malware),
                "interval": Proportions.wilson(caught, len(malware)),
            },
            "benign_rate": {
                "k": false_blocks,
                "n": len(benign),
                "interval": Proportions.wilson(false_blocks, len(benign)),
            },
            "false_positives": false_blocks,
        }

    @staticmethod
    def _p99(values: Sequence[float]) -> float:
        ordered = sorted(values)
        return ordered[min(len(ordered) - 1, int(0.99 * len(ordered)))] if ordered else 0.0

    @classmethod
    def build(
        cls,
        rows: Sequence[Mapping[str, Any]],
        baseline: Mapping[str, Any],
        *,
        baseline_seconds: float,
    ) -> dict[str, Any]:
        """The report of the rows against the frozen baseline. Every row carries the label of the profile limits it was
        scanned under and they must all be one; `baseline_seconds` is the baseline's summed scan time over the same units."""
        if not rows:
            raise ReportMismatch("a report is made from recorded rows, and there are none")
        labels = {str(r.get("limits", "")) for r in rows}
        if len(labels) != 1 or not next(iter(labels)) or baseline_seconds <= 0:
            raise ReportMismatch("a report states one set of limits and the baseline's time")
        limits = next(iter(labels))
        content, intel = cls._side(rows, "content_blocked"), cls._side(rows, "intel_blocked")
        times = [float(r["seconds"]) for r in rows]
        return {
            "rows_sha256": cls.rows_digest(rows),
            "n": len(rows),
            "limits": limits,
            "baseline_digest": baseline["digest"],
            "content_only": content,
            "with_intel": intel,
            "against_baseline": {
                "content_only": Scorecard.of(
                    baseline,
                    {k: content[k] for k in ("mal_blocked", "mal_n", "benign_blocked", "benign_n")},
                ),
                "with_intel": Scorecard.of(
                    baseline,
                    {k: intel[k] for k in ("mal_blocked", "mal_n", "benign_blocked", "benign_n")},
                ),
            },
            "overhead": {
                "median_seconds": sorted(times)[len(times) // 2],
                "p99_seconds": cls._p99(times),
                "ratio_of_sums": round(sum(times) / baseline_seconds, 6),
            },
        }

    @classmethod
    def verify(
        cls,
        report: Mapping[str, Any],
        rows: Sequence[Mapping[str, Any]],
        baseline: Mapping[str, Any],
        baseline_seconds: float,
    ) -> None:
        """Recomputes the report from the rows; raises `ReportMismatch` naming the first part that differs."""
        Baseline.check(dict(baseline))
        if report.get("rows_sha256") != cls.rows_digest(rows):
            raise ReportMismatch("the rows are not the ones the report names")
        fresh = cls.build(rows, baseline, baseline_seconds=baseline_seconds)
        for part, value in fresh.items():
            if not cls._equal(report.get(part), value):
                raise ReportMismatch(f"{part} is not what the rows give")

    @classmethod
    def _equal(cls, a: Any, b: Any) -> bool:
        if isinstance(a, float) and isinstance(b, float):
            return math.isclose(a, b, rel_tol=0, abs_tol=1e-9)
        if isinstance(a, Mapping) and isinstance(b, Mapping):
            return a.keys() == b.keys() and all(cls._equal(a[k], b[k]) for k in a)
        if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):
            return len(a) == len(b) and all(cls._equal(x, y) for x, y in zip(a, b, strict=True))
        return bool(a == b)
