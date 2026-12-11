"""What one more scan worker costs in memory: its unique set, measured per worker and held to the recorded figure.

`worker_memory.py` scans the repository's own conformance cases with four workers and samples every process of the
scan from /proc: resident, proportional and unique (private) pages. `worker_memory_record.json` is a recorded run.
Here the measurement is run again and each worker's peak unique set must stay within 1.5 times the worst recorded
worker's, and every worker must share pages with its template (unique below resident): a worker that stopped being
forked from the template, or that holds memory of its own, fails. It reads /proc: where there is none (macOS,
Windows) the measurement is refused by name, and that refusal is what the test asserts there.
"""

from __future__ import annotations

import json
import sys

import pytest

from support import ROOT

pytestmark = [pytest.mark.perf]

PERF = ROOT / "tests" / "perf"
sys.path.insert(0, str(PERF))

from worker_memory import NoProcFilesystem, WorkerMemory  # noqa: E402

RECORD = json.loads((PERF / "worker_memory_record.json").read_text(encoding="utf-8"))
#: The most one worker's unique set may reach: 1.5 times the worst recorded worker.
BUDGET_KB = int(1.5 * max(w["uss_kb"] for w in RECORD["workers"]))


class TestTheRecord:
    def test_it_holds_each_workers_three_figures(self) -> None:
        assert RECORD["jobs"] == 4 and RECORD["processes"] == len(RECORD["workers"]) >= 2
        for worker in RECORD["workers"]:
            assert 0 < worker["uss_kb"] <= worker["pss_kb"] <= worker["rss_kb"]


class TestWhereThereIsNoProc:
    def test_the_measurement_is_refused_by_name_and_no_scan_is_started(
        self, tmp_path, monkeypatch
    ) -> None:
        monkeypatch.setattr(WorkerMemory, "PROC", tmp_path)
        with pytest.raises(NoProcFilesystem, match="only on Linux"):
            WorkerMemory.measure(4)


class TestAScanNow:
    def test_each_worker_costs_no_more_than_the_record_allows_and_shares_its_template(self) -> None:
        if not WorkerMemory.has_proc():
            # macOS and Windows have no per-process rollups: there the measurement says so, it never passes empty.
            with pytest.raises(NoProcFilesystem):
                WorkerMemory.measure(4)
            return
        measured = WorkerMemory.measure(4)
        workers = measured["workers"]
        assert len(workers) >= 2, measured
        for worker in workers:
            assert worker["uss_kb"] <= BUDGET_KB, (
                worker["uss_kb"],
                BUDGET_KB,
                measured["uss_mb_max"],
            )
            assert worker["uss_kb"] < worker["rss_kb"], worker
