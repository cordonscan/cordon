#!/usr/bin/env python3
"""Checks that a built neighbour index holds only numbers and labels of the shipped format, and lands it over the
shipped index. Standard library only.

Runs ONLY inside a hardened container (no network, no capabilities, read-only root) that mounts exactly:
  /in    the volume cordon-neighbour-out, read-only, which must hold the one file neighbours.json.gz and nothing else;
  /dest  the scanner repository's src/cordon_scanner/judge/data folder, writable, which holds the shipped index;
and this file read-only. The landing runs on a real index only under its own named exception in the host guard.

It REPLACES the shipped neighbours.json.gz (never adds one) and only when the new file passes every check:
* a gzip of one JSON object with exactly the keys format, fold, features, entries; no NaN or infinity anywhere;
* format, fold and the feature list EQUAL to the shipped index's: the only strings the file can carry are the
  shipped feature names, its own keys and the two labels;
* every entry exactly {label, v}, the label `malicious` or `benign`, v a non-empty list of [index, number] pairs,
  indices strictly rising inside the feature list, every number finite; bounded in size, entries and pairs.
It prints one line: the byte count, the entry count and the sha256 of the landed file, or one fixed reason code.
These are the rules of `cordon_scanner.judge.neighbour_index.IndexShape`; a test holds the two to the same verdicts.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import math
import sys
from pathlib import Path
from typing import Any

NAME = "neighbours.json.gz"
FORMAT = 1
LABELS = ("malicious", "benign")
KEYS = frozenset({"format", "fold", "features", "entries"})
ENTRY_KEYS = frozenset({"label", "v"})
MAX_COMPRESSED = 16 * 1024 * 1024
MAX_PLAIN = 160 * 1024 * 1024
MAX_ENTRIES = 300_000
MAX_PAIRS = 4_096


class Refused(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class LandCheck:
    @staticmethod
    def read(body: bytes) -> dict[str, Any]:
        if len(body) > MAX_COMPRESSED:
            raise Refused("TOO_LARGE")
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(body)) as handle:
                plain = handle.read(MAX_PLAIN + 1)
        except (OSError, EOFError) as error:
            raise Refused("NOT_GZIP") from error
        if len(plain) > MAX_PLAIN:
            raise Refused("TOO_LARGE")

        def refuse(_name: str) -> Any:
            raise Refused("NOT_FINITE")

        try:
            data = json.loads(plain.decode("utf-8"), parse_constant=refuse)
        except (ValueError, UnicodeDecodeError) as error:
            raise Refused("NOT_JSON") from error
        if not isinstance(data, dict):
            raise Refused("NOT_AN_INDEX")
        return data

    @staticmethod
    def check(index: dict[str, Any], shipped: dict[str, Any]) -> None:
        features = shipped.get("features")
        if (
            set(shipped) != KEYS
            or not isinstance(features, list)
            or not all(isinstance(n, str) for n in features)
        ):
            raise Refused("SHIPPED_NOT_AN_INDEX")
        if set(index) != KEYS:
            raise Refused("KEYS")
        if (
            index["format"] != FORMAT
            or isinstance(index["format"], bool)
            or shipped["format"] != FORMAT
        ):
            raise Refused("FORMAT")
        if index["fold"] != shipped["fold"]:
            raise Refused("FOLD")
        if index["features"] != features:
            raise Refused("FEATURES")
        entries = index["entries"]
        if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
            raise Refused("ENTRIES")
        width = len(features)
        for entry in entries:
            if (
                not isinstance(entry, dict)
                or set(entry) != ENTRY_KEYS
                or entry["label"] not in LABELS
            ):
                raise Refused("ENTRY")
            pairs = entry["v"]
            if not isinstance(pairs, list) or not 0 < len(pairs) <= MAX_PAIRS:
                raise Refused("VECTOR")
            last = -1
            for pair in pairs:
                if not isinstance(pair, list) or len(pair) != 2:
                    raise Refused("VECTOR")
                at, value = pair
                if not isinstance(at, int) or isinstance(at, bool) or not last < at < width:
                    raise Refused("VECTOR")
                if (
                    not isinstance(value, int | float)
                    or isinstance(value, bool)
                    or not math.isfinite(value)
                ):
                    raise Refused("VECTOR")
                last = at


class Landing:
    def __init__(self, source: Path, dest: Path) -> None:
        self.source, self.dest = source, dest

    def land(self) -> str:
        found = list(self.source.iterdir())
        if (
            [entry.name for entry in found] != [NAME]
            or not found[0].is_file()
            or found[0].is_symlink()
        ):
            raise Refused("VOLUME_HOLDS_OTHER")
        shipped_path = self.dest / NAME
        if not shipped_path.is_file() or shipped_path.is_symlink():
            raise Refused("NO_SHIPPED_INDEX")
        shipped = LandCheck.read(shipped_path.read_bytes())
        body = found[0].read_bytes()
        index = LandCheck.read(body)
        LandCheck.check(index, shipped)
        staged = self.dest / f".{NAME}.landing"
        staged.write_bytes(body)
        staged.replace(shipped_path)
        landed = shipped_path.read_bytes()
        return f"landed bytes={len(landed)} entries={len(index['entries'])} sha256={hashlib.sha256(landed).hexdigest()}"


class Command:
    @staticmethod
    def run(argv: list[str], source: Path = Path("/in"), dest: Path = Path("/dest")) -> int:
        if len(argv) != 1:
            print("refused: USAGE")
            return 2
        try:
            print(Landing(source, dest).land())
        except Refused as refusal:
            print(f"refused: {refusal.code}")
            return 1
        return 0


if __name__ == "__main__":
    raise SystemExit(Command.run(sys.argv))
