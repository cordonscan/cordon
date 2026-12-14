#!/usr/bin/env python3
"""Measures the published package verdict's safe side (exit criterion 1, reviews/big-picture/15): the share of a benign
set the judge blocks, with its Wilson upper bound against 0.5%. Runs ONLY inside safe-run (--network none), never on the
host, with the benign set mounted read-only, the judge's model servers inside the same container on the loopback, this
repository read-only at /code and the output volume at /out:

    python -I /code/bench/judge/safe_side_run.py --pool benign-2000 --list /in/benign-work.txt --root /corpus
        --seed <seed> --take 2000 --out /out --triage http://127.0.0.1:8080/v1 --triage-model <name>
        --confirm http://127.0.0.1:8081/v1 --confirm-model <name>

The judge is `PackageJudge` as published: triage, then the confirming model on what triage flags; a release is blocked
when the verdict is malicious. The units are a seeded sample of the list, taken in the sample's own random order, so a
run stopped part way has measured a uniform random share of the set and says how much. A run picks up where the last
one stopped (same pool, list, seed and take, or it refuses). A unit the judge could not answer for is counted apart as
unscored, never as passed or blocked.

The verdicts are written by the unit's place in the sample (never its name, path or any text from it) to
/out/<pool>/verdicts.jsonl. The summary at /out/<pool>/summary.json is the pool result the measurement service reads
(`usable_both` judged, `blocked_candidate` blocked, `unscored`, `list_sha256`). It prints counts only: the list's size
and sha256, judged, blocked, unscored, the share done, the Wilson upper bound and seconds per unit. Never a unit.
Both model URLs must be on the loopback: text from the set never leaves the container.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any, ClassVar

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from cordon_scanner.detect.agents.language_model.review import JudgeError  # noqa: E402
from cordon_scanner.judge.package_judge import (  # noqa: E402
    PackageJudge,
    PackagePrompts,
    ReleaseBundle,
)
from cordon_scanner.judge.providers import ChatCompletionsProvider  # noqa: E402


class LoopbackModel(ChatCompletionsProvider):
    """A model server inside the measuring container, spoken to in the chat-completions shape."""

    NAME: ClassVar[str] = "loopback"


class SafeSide:
    Z: ClassVar[float] = 1.959963984540054
    CEILING: ClassVar[float] = 0.005
    LOOPBACK: ClassVar[frozenset[str]] = frozenset({"127.0.0.1", "localhost", "::1"})

    @classmethod
    def wilson_upper(cls, blocked: int, n: int) -> float:
        if n <= 0:
            return 1.0
        z2 = cls.Z * cls.Z
        p = blocked / n
        centre = p + z2 / (2 * n)
        half = cls.Z * math.sqrt(p * (1 - p) / n + z2 / (4 * n * n))
        return min(1.0, (centre + half) / (1 + z2 / n))

    @classmethod
    def loopback(cls, url: str) -> str:
        host = urllib.parse.urlsplit(url).hostname or ""
        if host not in cls.LOOPBACK:
            raise SystemExit(
                "refused: a model URL is not on the loopback; nothing from the set may leave"
            )
        return url

    @staticmethod
    def sample(units: list[str], seed: str, take: int) -> list[str]:
        """`take` units of the sorted, de-duplicated list in a seeded random order (all of them when `take` is 0 or
        larger than the list)."""
        ordered = sorted(set(units))
        count = len(ordered) if take <= 0 else min(take, len(ordered))
        return random.Random(seed).sample(ordered, count)  # noqa: S311 -- a reproducible draw, not a secret

    @staticmethod
    def summary(pool: str, meta: dict[str, Any], rows: list[dict[str, Any]]) -> dict[str, Any]:
        judged = [r for r in rows if r["verdict"] in ("malicious", "benign")]
        blocked = sum(r["verdict"] == "malicious" for r in judged)
        return {
            **meta,
            "pool_id": pool,
            "ecosystem": "pypi",
            "kind": "benign",
            "split": "work",
            "sealed": False,
            "usable_both": len(judged),
            "blocked_candidate": blocked,
            "unscored": len(rows) - len(judged),
            "done": len(rows),
            "share_done": len(rows) / meta["take"] if meta["take"] else 0.0,
            "wilson_upper": SafeSide.wilson_upper(blocked, len(judged)),
            "within_ceiling": bool(judged)
            and SafeSide.wilson_upper(blocked, len(judged)) <= SafeSide.CEILING,
        }

    @classmethod
    def main(cls, argv: list[str] | None = None) -> int:
        a = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
        a.add_argument("--pool", required=True, choices=("benign-2000", "benign-work"))
        a.add_argument("--list", required=True, type=Path)
        a.add_argument("--root", required=True, type=Path)
        a.add_argument("--seed", required=True)
        a.add_argument("--take", type=int, default=0)
        a.add_argument("--out", required=True, type=Path)
        a.add_argument("--triage", required=True)
        a.add_argument("--triage-model", required=True)
        a.add_argument("--confirm", required=True)
        a.add_argument("--confirm-model", required=True)
        a.add_argument("--stop-after", type=float, default=0.0, help="seconds; 0 runs to the end")
        args = a.parse_args(argv)
        triage = LoopbackModel(args.triage_model, cls.loopback(args.triage))
        confirm = LoopbackModel(args.confirm_model, cls.loopback(args.confirm))
        raw = args.list.read_bytes()
        units = cls.sample(
            [u for u in raw.decode().splitlines() if u.strip()], args.seed, args.take
        )
        meta = {
            "list_sha256": hashlib.sha256(raw).hexdigest(),
            "seed": args.seed,
            "take": len(units),
            "prompt_version": PackagePrompts.VERSION,
            "triage_model": triage.label,
            "confirm_model": confirm.label,
            "scorer_version": "safe_side_run-1",
        }
        out = args.out / args.pool
        out.mkdir(parents=True, exist_ok=True)
        state = out / "run.json"
        if state.exists() and json.loads(state.read_text()) != meta:
            raise SystemExit(
                "refused: this pool was started with another list, seed, take or judge"
            )
        state.write_text(json.dumps(meta, sort_keys=True))
        verdicts = out / "verdicts.jsonl"
        rows = (
            [json.loads(line) for line in verdicts.read_text().splitlines()]
            if verdicts.exists()
            else []
        )
        print(
            f"list units {len(raw.decode().splitlines())} sha256 {meta['list_sha256']} take {len(units)} "
            f"resuming at {len(rows)}",
            flush=True,
        )
        judge = PackageJudge(triage, confirm)
        started = time.monotonic()
        with verdicts.open("a") as sink:
            for place in range(len(rows), len(units)):
                if args.stop_after and time.monotonic() - started > args.stop_after:
                    break
                t0 = time.monotonic()
                try:
                    verdict = judge.judge(ReleaseBundle.build(args.root / units[place]))
                    row = {"place": place, "verdict": verdict.verdict, "stage": verdict.stage}
                except (JudgeError, OSError, ValueError, EOFError) as error:
                    row = {
                        "place": place,
                        "verdict": "unscored",
                        "stage": 0,
                        "reason": type(error).__name__,
                    }
                row["seconds"] = round(time.monotonic() - t0, 2)
                sink.write(json.dumps(row) + "\n")
                sink.flush()
                rows.append(row)
                if len(rows) % 25 == 0:
                    s = cls.summary(args.pool, meta, rows)
                    print(
                        f"done {s['done']} judged {s['usable_both']} blocked {s['blocked_candidate']} "
                        f"unscored {s['unscored']}",
                        flush=True,
                    )
        s = cls.summary(args.pool, meta, rows)
        (out / "summary.json").write_text(json.dumps(s, sort_keys=True, indent=1))
        spent = [r["seconds"] for r in rows]
        print(
            f"{args.pool}: done {s['done']} of {s['take']} ({s['share_done']:.1%}), judged {s['usable_both']}, "
            f"blocked {s['blocked_candidate']}, unscored {s['unscored']}, Wilson upper {s['wilson_upper']:.4%}, "
            f"within 0.5% {s['within_ceiling']}, seconds per unit {sum(spent) / max(1, len(spent)):.1f}",
            flush=True,
        )
        return 0


if __name__ == "__main__":
    sys.exit(SafeSide.main())
