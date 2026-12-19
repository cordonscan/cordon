#!/usr/bin/env python3
"""Builds the judge's neighbour index from the labelled DEV half the shipped verdict model was refitted on. Runs ONLY
inside safe-run (--network none), never on the host, with only the DEV refit inputs mounted (cordon-refit-inputs at
/in, this repository read-only at /code, the output volume cordon-neighbour-out at /out):

    python -I /code/bench/judge/neighbour_build.py --out /out --corpus /in/corpus.txt
        --benign /in/benign.jsonl --malware /in/malware.jsonl --family-map /in/families.json
        --labelled skills=/in/skills.jsonl

The rows are read the way the refit read them: `VerdictTrain.load` from the same inputs (reviews/release-080/34), so
each row's `half` is the one the refit trained and held out by (`load`'s own split; the refit gave no `--split`). The
options that would move a row to another half are not offered here. A row is taken only when it is on the work half
and labelled 0 or 1; a held-out row, an unlabelled one, or one whose features reach nothing on the shipped feature list
is counted and left out. The held-out half's own inputs are never mounted, so the work-half filter is the second guard,
not the first. What is written is the label and the sparse folded vector of each row; never the row's file, family,
source, findings or any other string. The output folder must be empty (a fresh volume holding nothing else) and the
file is checked with the same `IndexShape.check` the loader and the landing use before it is written.

It prints counts only: rows read, taken per label, left out per reason, entries written. Never a value from a row.
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from cordon_scanner.judge.neighbour_index import IndexShape, NeighbourIndex  # noqa: E402

LABEL = {1: "malicious", 0: "benign"}


class NeighbourBuild:
    def __init__(self, models: Path | None = None) -> None:
        self.empty = NeighbourIndex.empty(models)
        self.space = NeighbourIndex(self.empty["features"], [])
        self.counts: Counter[str] = Counter()

    @staticmethod
    def options(argv: list[str] | None) -> argparse.Namespace:
        """The refit's inputs, and nothing that changes a row's half."""
        p = argparse.ArgumentParser(
            description="Build the judge's neighbour index (counts only printed)."
        )
        p.add_argument("--out", type=Path, required=True)
        p.add_argument("--corpus", type=Path, required=True)
        p.add_argument("--benign", type=Path, required=True)
        p.add_argument("--malware", type=Path, required=True)
        p.add_argument("--family-map", type=Path)
        p.add_argument("--labelled", nargs="*", default=[])
        p.add_argument("--adjudication", type=Path, nargs="*", default=[])
        p.add_argument("--eco")
        a = p.parse_args(argv)
        # What `load` reads that the refit did not give, at its defaults in `verdict_train.main`.
        for name in ("features", "override", "registry", "registry_scans"):
            setattr(a, name, [])
        for name in ("benchmark", "registry_units", "established"):
            setattr(a, name, None)
        return a

    @staticmethod
    def load(a: argparse.Namespace) -> list[dict]:
        """`VerdictTrain.load`'s rows: the trainer's own reading, halves included."""
        sys.path.insert(0, str(ROOT / "bench" / "model"))
        from verdict_train import VerdictTrain

        return VerdictTrain.load(a)[0]

    def entry(self, row: dict) -> tuple[str, list[list[float]]] | None:
        self.counts["rows"] += 1
        if not row or "half" not in row:
            self.counts["left_out_unlabelled_or_malformed"] += 1
            return None
        if row.get("half") != "work":
            self.counts["left_out_not_work_half"] += 1
            return None
        label = LABEL.get(row.get("label")) if not isinstance(row.get("label"), bool) else None
        features = row.get("f")
        if label is None or not isinstance(features, dict):
            self.counts["left_out_unlabelled_or_malformed"] += 1
            return None
        numeric = {
            k: float(v)
            for k, v in features.items()
            if isinstance(k, str) and isinstance(v, int | float) and not isinstance(v, bool)
        }
        vector = self.space.vector(numeric)
        if not vector:
            self.counts["left_out_no_feature_on_the_list"] += 1
            return None
        pairs = sorted(vector.items())[: IndexShape.MAX_PAIRS]
        self.counts[f"taken_{label}"] += 1
        return label, [[at, round(value, 6)] for at, value in pairs]

    def build(self, rows: list[dict]) -> dict:
        entries = []
        for row in rows:
            found = self.entry(row)
            if found is not None:
                entries.append({"label": found[0], "v": found[1]})
        if len(entries) > IndexShape.MAX_ENTRIES:
            raise SystemExit("refused: more entries than the index takes")
        index = {**self.empty, "entries": entries}
        IndexShape.check(index, self.empty["features"], self.empty["fold"])
        self.counts["entries"] = len(entries)
        return index

    @classmethod
    def main(cls, argv: list[str] | None = None) -> int:
        a = cls.options(argv)
        if not a.out.is_dir() or any(a.out.iterdir()):
            print("refused: the output folder must be an empty, fresh volume")
            return 2
        build = cls()
        index = build.build(cls.load(a))
        NeighbourIndex.write(index, a.out / NeighbourIndex.FILE)
        for key in sorted(build.counts):
            print(f"{key}={build.counts[key]}")
        return 0


if __name__ == "__main__":
    raise SystemExit(NeighbourBuild.main())
