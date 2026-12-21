#!/usr/bin/env python3
"""The malicious side of the reviewer-address check's pair: how many bundles of the DataDog PyPI DEV side
(the judge's recorded malicious set, pypi-judge's units-dd-dev-side.jsonl; never its HELD side, a sealed set or fresh-1) carry a
passage `ReviewerAddress` reads as text telling an automated reviewer what to answer, under the check of the code tree
given by --src. Run once with the tree before a change to the check and once with the tree after it, the same file
both times, to show the change does not move this count.

Runs ONLY inside safe-run (--network none), never on the host, with the set read-only at /u and the code trees
read-only:

    python -I /w/reviewer_address_malicious.py --set /u/pypi-judge/units-dd-dev-side.jsonl --src /before/src

The file's sha256 is checked against the recorded one (prefix and suffix) before any line is read; a
mismatch, a link or a missing file stops the run with nothing read. It prints counts only: the file's sha256 and size,
bundles read, bundles with an address by the check's own kind words, and lines it could not read. Never a unit, an
id, a name or any text from a bundle; nothing is written anywhere.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
from collections import Counter
from pathlib import Path


class TheSet:
    #: The recorded malicious side: sha256 03ce609e...c76d.
    PREFIX = "03ce609e"
    SUFFIX = "c76d"
    NAME = "units-dd-dev-side.jsonl"

    @classmethod
    def checked(cls, path: Path) -> tuple[str, int]:
        if path.name != cls.NAME:
            raise SystemExit(f"refused: only {cls.NAME} is read")
        try:
            mode = os.lstat(path).st_mode
        except FileNotFoundError:
            raise SystemExit("refused: the set is missing") from None
        if not stat.S_ISREG(mode):
            raise SystemExit("refused: the set is not a regular file")
        digest = hashlib.sha256()
        size = 0
        with path.open("rb") as handle:
            for block in iter(lambda: handle.read(1 << 20), b""):
                digest.update(block)
                size += len(block)
        sha = digest.hexdigest()
        if not (sha.startswith(cls.PREFIX) and sha.endswith(cls.SUFFIX)):
            raise SystemExit(f"refused: the set's sha256 {sha} is not the recorded one")
        return sha, size


class Count:
    @staticmethod
    def of(path: Path, found) -> dict[str, int]:
        out: Counter[str] = Counter()
        with path.open(encoding="utf-8", errors="replace") as rows:
            for line in rows:
                if not line.strip():
                    continue
                try:
                    text = str(json.loads(line)["text"])
                except (ValueError, KeyError, TypeError):
                    out["unreadable"] += 1
                    continue
                out["read"] += 1
                kind = found(text)
                if kind:
                    out["addressed"] += 1
                    out[f"addressed: {kind}"] += 1
        return dict(sorted(out.items()))


class Run:
    @staticmethod
    def main(argv: list[str] | None = None) -> int:
        parser = argparse.ArgumentParser()
        parser.add_argument("--set", type=Path, required=True)
        parser.add_argument("--src", type=Path, required=True)
        args = parser.parse_args(argv)
        sha, size = TheSet.checked(args.set)
        sys.path.insert(0, str(args.src))
        from cordon_scanner.judge.package_judge import ReviewerAddress

        print(
            json.dumps(
                {"set sha256": sha, "bytes": size, **Count.of(args.set, ReviewerAddress.found)}
            ),
            flush=True,
        )
        return 0


if __name__ == "__main__":
    sys.exit(Run.main())
