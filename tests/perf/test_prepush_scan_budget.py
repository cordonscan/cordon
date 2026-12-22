"""A fixed, hashed corpus of invented packages may not scan slower or with more memory than the recorded budget.

The corpus (`tests/kits/perf_corpus.py`, its hash checked in `tests/unit/engine/performance`) is scanned in a fresh
interpreter; the p99 package scan time is read in units of a fixed pure-Python workload, and the traced peak memory is
taken in its own pass. Both are held to the budgets of `tests/unit/data/perf/baseline.json`.

A `perf` test: it runs in the latency job (and the full pre-push gate), serially and without coverage. Inside the
coverage-instrumented `-n auto` suite it shared four cores with three other workers, ran past pytest's 600 s
faulthandler timeout, and ended its worker (run 48725036387); a timing measured there says more about the neighbours
than about the scanner.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from kits.perf_corpus import PerfCorpus
from support import ROOT

pytestmark = pytest.mark.perf

BASELINE = json.loads(
    (ROOT / "tests" / "unit" / "data" / "perf" / "baseline.json").read_text(encoding="utf-8")
)


class TestNoRegression:
    def test_the_p99_scan_time_and_the_peak_memory_are_within_the_budget(
        self, tmp_path: Path
    ) -> None:
        measured = PerfCorpus.measure(tmp_path)
        assert measured["pid"] != os.getpid()  # a fresh interpreter, not this xdist worker
        assert measured["packages"] == PerfCorpus.PACKAGES
        assert measured["p99_ratio"] <= BASELINE["budget"]["p99_ratio"], measured
        assert measured["peak_kb"] <= BASELINE["budget"]["peak_kb"], measured

    def test_the_measurement_runs_without_the_runners_coverage_hook(self, monkeypatch) -> None:
        monkeypatch.setenv("COV_CORE_SOURCE", "cordon_scanner")
        monkeypatch.setenv("COV_CORE_CONFIG", ".coveragerc")
        monkeypatch.setenv("COVERAGE_PROCESS_START", ".coveragerc")
        monkeypatch.setenv("CORDON_KEPT", "1")
        env = PerfCorpus.child_env()
        assert not [k for k in env if k.startswith("COV_CORE_") or k == "COVERAGE_PROCESS_START"]
        assert env["CORDON_KEPT"] == "1" and env["PYTHONPATH"]

    def test_the_budget_is_above_every_recorded_run(self) -> None:
        for name, runs in BASELINE["measured"].items():
            assert max(runs) < BASELINE["budget"][name]
