#!/usr/bin/env python3
"""Builds the judge's neighbour index from the labelled DEV halves' prepared rows. Runs ONLY inside safe-run
(--network none), never on the host:

    SAFE_PURPOSE=other SAFE_REASON="neighbour index build" \\
      safe-run.sh neighbour-build IMAGE cordon-neighbour-out -c VOLUME:/in1 ... -r SCANNER_REPO:/code \\
      -- python -I /code/bench/judge/neighbour_build.py --out /out /in1/rows.jsonl ...

Each input is a prepared-rows file as `verdict_train.py --dump-prepared` writes it (a size line, then one row a line).
A row is taken only when it is on the work (DEV) half and labelled 0 or 1; a held-out row, an unlabelled one, one
whose features reach nothing on the shipped feature list, or any file that is not prepared rows, is counted and left
out. What is written is the label and the sparse folded vector of each row; never the row's file, family, source,
findings or any other string. The output folder must be empty (a fresh volume holding nothing else) and the file is
checked with the same `IndexShape.check` the loader and the landing use before it is written.

It prints counts only: rows read, taken per label, left out per reason, entries written. Never a value from a row.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from collections.abc import Iterator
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
    def rows(path: Path) -> Iterator[dict]:
        """The rows of one prepared-rows file; a file without its size line is not one, and yields nothing."""
        with path.open(encoding="utf-8") as handle:
            head = handle.readline()
            try:
                first = json.loads(head)
            except ValueError:
                first = None
            if not isinstance(first, dict) or set(first) != {"__size__"}:
                raise SystemExit("refused: an input is not a prepared-rows file (no size line)")
            for line in handle:
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except ValueError:
                    yield {}
                    continue
                yield row if isinstance(row, dict) else {}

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
            k: float(v) for k, v in features.items() if isinstance(k, str) and isinstance(v, int | float)
            and not isinstance(v, bool)
        }  # fmt: skip
        vector = self.space.vector(numeric)
        if not vector:
            self.counts["left_out_no_feature_on_the_list"] += 1
            return None
        pairs = sorted(vector.items())[: IndexShape.MAX_PAIRS]
        self.counts[f"taken_{label}"] += 1
        return label, [[at, round(value, 6)] for at, value in pairs]

    def build(self, inputs: list[Path]) -> dict:
        entries = []
        for path in inputs:
            for row in self.rows(path):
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
        parser = argparse.ArgumentParser(
            description="Build the judge's neighbour index (counts only printed)."
        )
        parser.add_argument("--out", type=Path, required=True)
        parser.add_argument("inputs", type=Path, nargs="+")
        args = parser.parse_args(argv)
        if not args.out.is_dir() or any(args.out.iterdir()):
            print("refused: the output folder must be an empty, fresh volume")
            return 2
        build = cls()
        index = build.build(args.inputs)
        NeighbourIndex.write(index, args.out / NeighbourIndex.FILE)
        for key in sorted(build.counts):
            print(f"{key}={build.counts[key]}")
        return 0


if __name__ == "__main__":
    raise SystemExit(NeighbourBuild.main())
