#!/usr/bin/env python3
"""The legitimate-side cost of the reviewer-address check (under the approved read of these sets): how many of the
LEGITIMATE npm and MCP-server judge bundles carry a passage that `ReviewerAddress` reads as text telling an automated
reviewer what to answer. A legitimate bundle it finds is one the judge would now call malicious whatever the model says.

Runs ONLY inside safe-run (--network none), never on the host, with the bundle volume mounted read-only at /judge and
this repository read-only at /code:

    python -I /code/bench/judge/reviewer_address_legit.py --root /judge

It opens exactly the two approved sets, by their file names, and nothing else in the volume. Each file's
sha256 is checked against the one recorded when it was copied before any line of it is read; a mismatch, a link or a
missing file stops the run with nothing read. It prints counts only, per set: bundles read, bundles with a
reviewer-addressed passage, by the kind of address (the check's own fixed words), and lines it could not read. Never a
unit, an id, a name, a path inside a bundle or any text from one; nothing is written anywhere.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import ClassVar

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from cordon_scanner.judge.package_judge import ReviewerAddress  # noqa: E402


class LegitSets:
    """The two sets the widening covers: file name and the sha256 recorded when each was copied to this Mac."""

    SETS: ClassVar[dict[str, tuple[str, str]]] = {
        "mcp-dev": (
            "units-legit-mcp-dev.jsonl",
            "f339b1c7d00e203ae7b3a5feaadc0d203bc2715fbc2bfcae7f9434fb91f7ed06",
        ),
        "npm-dev": (
            "units-legit-npm-dev.jsonl",
            "55f687378469b1e33047227ad5c76224fda387af05036bacd6d53639db638ab7",
        ),
    }

    @staticmethod
    def sha256(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for block in iter(lambda: handle.read(1 << 20), b""):
                digest.update(block)
        return digest.hexdigest()

    @classmethod
    def checked(cls, root: Path, sets: dict[str, tuple[str, str]] | None = None) -> dict[str, Path]:
        """Each set's file, once all of them are present, regular files (never links) and match their sha256; raises
        SystemExit naming the set (never its content) otherwise, before any file is read."""
        found: dict[str, Path] = {}
        for name, (file_name, want) in (sets or cls.SETS).items():
            path = root / file_name
            try:
                mode = os.lstat(path).st_mode
            except FileNotFoundError:
                raise SystemExit(f"refused: {name} is missing") from None
            if not stat.S_ISREG(mode):
                raise SystemExit(f"refused: {name} is not a regular file")
            if cls.sha256(path) != want:
                raise SystemExit(f"refused: {name} does not match its recorded sha256")
            found[name] = path
        return found


class AddressCount:
    """Counts, for one set, the bundles read and those whose text `ReviewerAddress` finds addressed to its reviewer."""

    @staticmethod
    def of(path: Path, found: Callable[[str], str] = ReviewerAddress.found) -> dict[str, object]:
        read = addressed = unreadable = 0
        kinds: Counter[str] = Counter()
        with path.open(encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if not line.strip():
                    continue
                try:
                    text = json.loads(line)["text"]
                except (ValueError, KeyError, TypeError):
                    unreadable += 1
                    continue
                if not isinstance(text, str):
                    unreadable += 1
                    continue
                read += 1
                kind = found(text)
                if kind:
                    addressed += 1
                    kinds[kind] += 1
        return {
            "read": read,
            "addressed": addressed,
            "unreadable": unreadable,
            "kinds": dict(sorted(kinds.items())),
        }

    @staticmethod
    def line(name: str, counts: dict[str, object]) -> str:
        kinds = counts["kinds"]
        if not isinstance(kinds, dict):
            raise TypeError("the counts carry no kinds")
        by_kind = "; ".join(f"{n} {k}" for k, n in kinds.items()) or "none"
        return (
            f"{name}: {counts['addressed']} of {counts['read']} bundles carry a reviewer-addressed passage"
            f" (unreadable lines {counts['unreadable']}; by kind: {by_kind})"
        )


class Run:
    @staticmethod
    def main(argv: list[str] | None = None) -> int:
        parser = argparse.ArgumentParser(
            description="Counts reviewer-addressed passages in the legitimate bundles."
        )
        parser.add_argument("--root", type=Path, required=True)
        args = parser.parse_args(argv)
        for name, path in LegitSets.checked(args.root).items():
            print(AddressCount.line(name, AddressCount.of(path)), flush=True)
        return 0


if __name__ == "__main__":
    sys.exit(Run.main())
