#!/usr/bin/env python3
"""The merge check for a change that narrows a detection (release 0.8.0 item 18).

`bench/tools/content_gate.py` compares content blocks unit by unit, before against after, but it needs rows from a corpus scan, and a
corpus is never scanned in CI or on a developer's machine outside a hardened container. So the gate is run by the team where the corpus is,
and what it leaves behind is a record, counts only, committed beside the code it judged:

    bench/results/content-gate/malware.json    units, blocked before and after, lost, broke, accepted, passed
    bench/results/content-gate/benign.json     units, blocked before and after, added, broke, accepted, passed

each stamped with the digest of the detection code it was run on (`detection_digest`). This check recomputes that digest from the tree
and fails when the code has moved since the gate last passed, when a record is missing, or when a record says it did not pass. A change
to detection therefore cannot merge until the gate has been run on exactly that code and has passed.

    python3 scripts/checks/content_gate_record.py            check the tree
    python3 scripts/checks/content_gate_record.py --digest   print the detection digest (what a record must carry)

Exit 0: the records match the code and passed. 1: a record is missing, stale or failed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, ClassVar, Final

ROOT: Final = next(
    (p for p in (Path.cwd(), *Path.cwd().parents) if (p / "src" / "cordon_scanner").is_dir()),
    Path.cwd(),
)
RECORDS: Final = "bench/results/content-gate"
KINDS: Final = ("malware", "benign")


class ContentGateRecord:
    DETECTION: ClassVar[tuple[str, ...]] = (
        "src/cordon_scanner/detect",
        "src/cordon_scanner/rules/builtin",
        "src/cordon_scanner/decide",
        "src/cordon_scanner/analysis",
    )
    """The code whose change can narrow a detection: detectors, the bundled rules, the decision, and the analyses under them."""
    SUFFIXES: ClassVar[frozenset[str]] = frozenset({".py", ".yaml", ".yml", ".json"})

    @classmethod
    def digest(cls, root: Path = ROOT) -> str:
        """sha256 over the sorted (relative path, sha256 of the file) of every detection file under `root`."""
        parts: list[str] = []
        for folder in cls.DETECTION:
            base = root / folder
            for path in sorted(
                p for p in base.rglob("*") if p.is_file() and p.suffix in cls.SUFFIXES
            ):
                if "__pycache__" in path.parts:
                    continue
                parts.append(
                    f"{path.relative_to(root).as_posix()} {hashlib.sha256(path.read_bytes()).hexdigest()}"
                )
        return hashlib.sha256("\n".join(parts).encode()).hexdigest()

    @classmethod
    def stamp(cls, kind: str, report: dict[str, Any], root: Path = ROOT) -> dict[str, Any]:
        """The record of one gate run: counts only (no unit is named), the pass or fail, and the detection digest it was run on."""
        if kind not in KINDS:
            raise ValueError(f"a content-gate record is of {' or '.join(KINDS)}, not {kind!r}")
        counts = {
            key: (len(value) if isinstance(value, list) else value)
            for key, value in report.items()
            if key
            in (
                "units",
                "blocked_before",
                "blocked_after",
                "lost",
                "added",
                "broke",
                "accepted",
                "gained",
            )
        }
        failing = bool(report.get("lost") or report.get("added") or report.get("broke"))
        return {"kind": kind, **counts, "passed": not failing, "detection_digest": cls.digest(root)}

    @classmethod
    def write(
        cls, kind: str, report: dict[str, Any], root: Path = ROOT, out: Path | None = None
    ) -> Path:
        """The record of `kind`, digested from the detection code under `root`, written to `out` (a folder; by default the
        repository's `bench/results/content-gate` under `root`). They differ in a hardened container: the code is mounted
        read-only at `root` and the record goes to a volume at `out`."""
        path = (out if out is not None else root / RECORDS) / f"{kind}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(cls.stamp(kind, report, root), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        return path

    @classmethod
    def problems(cls, root: Path = ROOT) -> list[str]:
        """Why the tree may not merge: a record missing or unreadable, stale against the code, or not passed."""
        current = cls.digest(root)
        out: list[str] = []
        for kind in KINDS:
            path = root / RECORDS / f"{kind}.json"
            if not path.is_file():
                out.append(
                    f"{RECORDS}/{kind}.json is missing: run bench/tools/content_gate.py --kind {kind} ... --record"
                )
                continue
            try:
                record = json.loads(path.read_text(encoding="utf-8"))
            except ValueError:
                out.append(f"{RECORDS}/{kind}.json is not JSON")
                continue
            if record.get("kind") != kind:
                out.append(f"{RECORDS}/{kind}.json is a record of {record.get('kind')!r}")
            elif record.get("detection_digest") != current:
                out.append(
                    f"{RECORDS}/{kind}.json was run on other detection code than this tree's: "
                    "run the content gate on this code and commit its record"
                )
            elif record.get("passed") is not True:
                out.append(f"{RECORDS}/{kind}.json says the content gate did not pass")
        return out

    @classmethod
    def main(cls, argv: list[str] | None = None) -> int:
        parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
        parser.add_argument("--digest", action="store_true", help="print the detection digest")
        parser.add_argument("--root", type=Path, default=ROOT)
        args = parser.parse_args(argv)
        if args.digest:
            print(cls.digest(args.root))
            return 0
        problems = cls.problems(args.root)
        for problem in problems:
            print(f"content gate: {problem}", file=sys.stderr)
        if not problems:
            print("content gate: both records match this detection code and passed")
        return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(ContentGateRecord.main())
