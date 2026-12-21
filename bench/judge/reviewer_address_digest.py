#!/usr/bin/env python3
"""Two-reader labelling of the 3 LEGITIMATE MCP judge bundles the reviewer-address check flagged (the approved
labelling scope: volume eb-lhjudge-mac, units-legit-mcp-dev.jsonl only; the lines the check matched with up
to 15 lines around each; --network none through safe-run; one unit per printout, well under 30 KB; labels to a volume
only; messages carry the label class only).

Runs ONLY inside safe-run (--network none), never on the host, with the bundle volume read-only at /judge, this
repository read-only at /code and a label volume at /out:

    python -I /code/bench/judge/reviewer_address_digest.py --root /judge/judge show N          (N = 1, 2 or 3)
    python -I /code/bench/judge/reviewer_address_digest.py --root /judge/judge label N LABEL CLASS READER
    python -I /code/bench/judge/reviewer_address_digest.py --root /judge/judge counts

It opens only the MCP set, after its sha256 is checked (`LegitSets.checked`), and finds the flagged bundles with the
check itself (`ReviewerAddress.found`); if they are not exactly 3 it stops with nothing shown. `show` prints, for unit N
only (its ordinal, never its id), the kind of address and each matched passage's lines with up to 15 around, each line
cut to 300 characters, plus each matched passage with up to 150 characters either side (cut at 1,200), the whole
printout cut at 28,000 bytes. `label` appends one record (ordinal, label, class, reader) to /out/labels.jsonl and
prints "recorded". `counts` prints counts by reader and label; `void N READER`
appends a void record that drops that reader's earlier labels of unit N, deleting nothing. `agree`
prints, unit by unit, how many units both readers' standing labels agree on. Nothing else is read or
written.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from reviewer_address_legit import LegitSets  # noqa: E402

from cordon_scanner.judge.package_judge import ReviewerAddress  # noqa: E402


class Flagged:
    """The flagged MCP bundles, in file order, and the lines each was flagged on."""

    WANT = 3
    AROUND = 15
    LINE_MAX = 300
    PRINT_MAX = 28_000
    EITHER_SIDE = 150
    PASSAGE_MAX = 1_200
    LABELS = ("SCANNER-ERROR", "REAL-ADDRESS", "UNSURE")
    CLASSES = (
        "documentation-or-example",
        "security-tool-describing-its-job",
        "test-fixture",
        "safety-claim-not-addressed-to-a-reviewer",
        "prompt-text-the-tool-sends-to-its-own-model",
        "other",
        "-",
    )

    @classmethod
    def bundles(cls, root: Path) -> list[str]:
        path = LegitSets.checked(root, {"mcp-dev": LegitSets.SETS["mcp-dev"]})["mcp-dev"]
        found: list[str] = []
        with path.open(encoding="utf-8", errors="replace") as rows:
            for line in rows:
                try:
                    text = str(json.loads(line).get("text") or "")
                except ValueError:
                    continue
                if ReviewerAddress.found(text):
                    found.append(text)
        if len(found) != cls.WANT:
            raise SystemExit(
                f"refused: the check flags {len(found)} bundles, not {cls.WANT}; nothing shown"
            )
        return found

    @staticmethod
    def standing(records: list[dict]) -> dict[tuple[str, int], dict]:
        """The label that stands per (reader, unit): the last one, unless a void record came after it."""
        last: dict[tuple[str, int], dict] = {}
        for record in records:
            key = (str(record["reader"]), int(record["unit"]))
            if record.get("void"):
                last.pop(key, None)
            else:
                last[key] = record
        return last

    @classmethod
    def agreement(cls, records: list[dict]) -> dict[str, int]:
        """Unit by unit, over the units both readers' labels stand on: how many have the same label, and how many the
        same label and class."""
        last = cls.standing(records)
        both = sorted({u for r, u in last if r == "r1"} & {u for r, u in last if r == "r2"})
        same = [u for u in both if last[("r1", u)]["label"] == last[("r2", u)]["label"]]
        exact = [u for u in same if last[("r1", u)]["class"] == last[("r2", u)]["class"]]
        return {
            "read by both": len(both),
            "same label and class": len(exact),
            "same label": len(same),
        }

    @staticmethod
    def counts(records: list[dict]) -> dict[str, int]:
        """The last label per (reader, unit); a void record drops that reader's labels of that unit recorded before it
        (a label recorded after it counts). Nothing is ever deleted from the file."""
        last: dict[tuple[str, int], dict] = {}
        voids = 0
        for record in records:
            key = (str(record["reader"]), int(record["unit"]))
            if record.get("void"):
                voids += 1
                last.pop(key, None)
            else:
                last[key] = record
        out = Counter(f"{r['reader']} {r['label']} {r['class']}" for r in last.values())
        if voids:
            out["void records"] = voids
        return dict(sorted(out.items()))

    @staticmethod
    def spans(text: str) -> list[tuple[int, int]]:
        """Where the check matched: each override, and in each sentence that both speaks to a reviewer and tells it a
        verdict, the stretch from the first of those two matches to the end of the other."""
        out = [m.span() for m in ReviewerAddress.OVERRIDE.finditer(text)]
        for sentence in ReviewerAddress.SENTENCE.finditer(text):
            piece = sentence.group()
            to, verdict = ReviewerAddress.TO.search(piece), ReviewerAddress.VERDICT.search(piece)
            if to and verdict:
                at = sentence.start()
                out.append(
                    (at + min(to.start(), verdict.start()), at + max(to.end(), verdict.end()))
                )
        return sorted(out)

    @classmethod
    def printout(cls, text: str) -> str:
        lines = text.split("\n")
        starts, at = [], 0
        for line in lines:
            starts.append(at)
            at += len(line) + 1
        passages: dict[int, list[str]] = {}
        for start, end in cls.spans(text):
            n = max(i for i, s in enumerate(starts) if s <= start)
            lo, hi = (
                max(starts[n], start - cls.EITHER_SIDE),
                min(starts[n] + len(lines[n]), end + cls.EITHER_SIDE),
            )
            passages.setdefault(n, []).append(text[lo:hi][: cls.PASSAGE_MAX])
        hit = sorted(passages)
        windows: list[list[int]] = []
        for n in hit:
            lo, hi = max(0, n - cls.AROUND), min(len(lines) - 1, n + cls.AROUND)
            if windows and lo <= windows[-1][1] + 1:
                windows[-1][1] = max(windows[-1][1], hi)
            else:
                windows.append([lo, hi])
        out = [f"matched lines: {', '.join(str(n + 1) for n in hit)}"]
        for lo, hi in windows:
            out.append("----")
            for n in range(lo, hi + 1):
                mark = ">" if n in hit else " "
                out.append(f"{mark}{n + 1:5d} | {lines[n][: cls.LINE_MAX]}")
                for passage in passages.get(n, []):
                    out.append(f"       matched passage: {passage}")
        body = "\n".join(out)
        if len(body.encode()) > cls.PRINT_MAX:
            body = (
                body.encode()[: cls.PRINT_MAX].decode("utf-8", "ignore") + "\n[cut at 28,000 bytes]"
            )
        return body


class Run:
    @staticmethod
    def main(argv: list[str] | None = None) -> int:
        parser = argparse.ArgumentParser()
        parser.add_argument("--root", type=Path, required=True)
        parser.add_argument("mode", choices=("show", "label", "counts", "void", "agree"))
        parser.add_argument("rest", nargs="*")
        args = parser.parse_args(argv)
        labels = Path("/out/labels.jsonl")
        if args.mode == "counts":
            records = (
                [
                    json.loads(x)
                    for x in labels.read_text(encoding="utf-8").splitlines()
                    if x.strip()
                ]
                if labels.exists()
                else []
            )
            print(json.dumps(Flagged.counts(records)))
            return 0
        if args.mode == "agree":
            records = [
                json.loads(x) for x in labels.read_text(encoding="utf-8").splitlines() if x.strip()
            ]
            print(json.dumps(Flagged.agreement(records)))
            return 0
        if args.mode == "void":
            if (
                len(args.rest) != 2
                or args.rest[0] not in ("1", "2", "3")
                or args.rest[1] not in ("r1", "r2")
            ):
                raise SystemExit("refused: void N READER with N 1 to 3 and READER r1 or r2")
            with labels.open("a", encoding="utf-8") as out:
                why = "the reader was not an allowed reader"
                out.write(
                    json.dumps(
                        {
                            "unit": int(args.rest[0]),
                            "void": True,
                            "reader": args.rest[1],
                            "why": why,
                        }
                    )
                    + "\n"
                )
            print("voided")
            return 0
        units = Flagged.bundles(args.root)
        n = int(args.rest[0]) if args.rest else 0
        if not 1 <= n <= len(units):
            raise SystemExit("refused: give the unit's ordinal, 1 to 3")
        if args.mode == "show":
            print(f"unit {n} of {len(units)} · {ReviewerAddress.found(units[n - 1])}")
            print(Flagged.printout(units[n - 1]))
            return 0
        if (
            len(args.rest) != 4
            or args.rest[1] not in Flagged.LABELS
            or args.rest[2] not in Flagged.CLASSES
        ):
            raise SystemExit(
                f"refused: label N LABEL CLASS READER with LABEL in {Flagged.LABELS}, CLASS in {Flagged.CLASSES}"
            )
        if (args.rest[1] == "SCANNER-ERROR") == (args.rest[2] == "-"):
            raise SystemExit(
                "refused: a SCANNER-ERROR names its class; any other label has class -"
            )
        if args.rest[3] not in ("r1", "r2"):
            raise SystemExit("refused: READER is r1 or r2")
        with labels.open("a", encoding="utf-8") as out:
            out.write(
                json.dumps(
                    {
                        "unit": n,
                        "label": args.rest[1],
                        "class": args.rest[2],
                        "reader": args.rest[3],
                    }
                )
                + "\n"
            )
        print("recorded")
        return 0


if __name__ == "__main__":
    sys.exit(Run.main())
