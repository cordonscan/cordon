"""A committed bench result keeps the measured totals and rates and never a record per sample: no object under
bench/results carries a "sample" key, and no list of per-sample records survives. Per-sample rows stay in the run's own
output volume; what is tracked is what the documentation cites."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from support import ROOT as REPO

ROOT = REPO / "bench" / "results"


class SampleKeys:
    @staticmethod
    def count(value) -> int:
        if isinstance(value, dict):
            return int("sample" in value) + sum(SampleKeys.count(v) for v in value.values())
        if isinstance(value, list):
            return sum(SampleKeys.count(v) for v in value)
        return 0

    @staticmethod
    def files() -> list[Path]:
        return sorted(p for p in ROOT.rglob("*") if p.suffix in (".json", ".jsonl"))


class TestNoCommittedResultNamesASample:
    def test_there_are_results_to_check(self):
        assert SampleKeys.files()

    @pytest.mark.parametrize(
        "path", SampleKeys.files(), ids=lambda p: p.relative_to(ROOT).as_posix()
    )
    def test_no_object_in_the_file_is_a_per_sample_record(self, path):
        text = path.read_text(encoding="utf-8", errors="replace")
        rows = (
            [json.loads(line) for line in text.splitlines() if line.strip()]
            if path.suffix == ".jsonl"
            else [json.loads(text)]
        )
        assert sum(SampleKeys.count(r) for r in rows) == 0, (
            f"{path.relative_to(ROOT).as_posix()} names samples one by one"
        )

    def test_the_counter_finds_a_nested_record(self):
        assert SampleKeys.count({"malware": {"verdicts": [{"sample": "x"}, {"sample": "y"}]}}) == 2
