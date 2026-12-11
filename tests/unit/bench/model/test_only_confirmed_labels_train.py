"""SI-O2, the label guardrail: a benchmark sample trains as malicious only when the benchmark's manifest says its label
is confirmed, and never when its source is a benchmark measured elsewhere. Constructed rows only: no corpus."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from support import ROOT

sys.path.insert(0, str(ROOT / "bench" / "model"))

from verdict_train import BENCHMARK_ELSEWHERE, VerdictTrain


class Manifest:
    """Four benchmark samples: one confirmed, one only suspected, one with no status, one confirmed but from a benchmark
    kept for measurement elsewhere."""

    ELSEWHERE = sorted(BENCHMARK_ELSEWHERE)[0]
    ENTRIES = (
        ("bench/npm/confirmed-1.0.0.tgz", "confirmed", "constructed"),
        ("bench/npm/suspected-1.0.0.tgz", "suspected", "constructed"),
        ("bench/npm/unstated-1.0.0.tgz", None, "constructed"),
        ("bench/npm/elsewhere-1.0.0.tgz", "confirmed", ELSEWHERE),
    )

    @staticmethod
    def row(unit: str) -> dict:
        return {"file": unit, "findings": [], "verdict": {"area": "npm", "package": {"files": 3.0}}}

    @classmethod
    def arguments(cls, tmp_path: Path) -> argparse.Namespace:
        manifest, scans = tmp_path / "manifest.jsonl", tmp_path / "scans.jsonl"
        lines = []
        for path, status, source in cls.ENTRIES:
            entry = {
                "path": path,
                "source": source,
                "ecosystem": "npm",
                "family": path,
                "split": "train",
            }
            if status is not None:
                entry["status"] = status
            lines.append(json.dumps(entry))
        manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
        scans.write_text(
            "".join(json.dumps(cls.row(p)) + "\n" for p, _, _ in cls.ENTRIES), encoding="utf-8"
        )
        corpus, benign = tmp_path / "corpus.txt", tmp_path / "benign.jsonl"
        corpus.write_text("", encoding="utf-8")
        benign.write_text("", encoding="utf-8")
        return argparse.Namespace(
            adjudication=[], benchmark=(manifest, scans), benign=benign, corpus=corpus, eco=None, family_map=None,
            features=[], labelled=[], malware=None, override=[], registry=[], registry_scans=[], registry_units=None,
            established=None,
        )  # fmt: skip


class TestOnlyAConfirmedLabelTrains:
    def test_the_confirmed_sample_trains_as_malicious_and_no_other_does(
        self, tmp_path: Path
    ) -> None:
        data, _ = VerdictTrain.load(Manifest.arguments(tmp_path))
        assert {row["file"] for row in data if row["label"] == 1} == {
            "bench/npm/confirmed-1.0.0.tgz"
        }

    def test_a_sample_whose_label_is_not_confirmed_trains_neither_way(self, tmp_path: Path) -> None:
        data, _ = VerdictTrain.load(Manifest.arguments(tmp_path))
        trained = {row["file"] for row in data}
        assert not trained & {"bench/npm/suspected-1.0.0.tgz", "bench/npm/unstated-1.0.0.tgz"}

    def test_a_confirmed_sample_of_a_benchmark_measured_elsewhere_does_not_train(
        self, tmp_path: Path
    ) -> None:
        data, _ = VerdictTrain.load(Manifest.arguments(tmp_path))
        assert "bench/npm/elsewhere-1.0.0.tgz" not in {row["file"] for row in data}
