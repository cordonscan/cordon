#!/usr/bin/env python3
"""Unknown-attack recall: content only, on malware published after the rules were written (MEAS-3).

```
  DataDog dataset @ FROZEN (the snapshot every rule was developed against)
        │
        │   samples added after it: never read by anyone working on the rules
        ▼
  partial clone (history, no contents) ──► only the added sample blobs fetched
        │
        ▼
  cordon scan --offline --advisories empty.json    (no intel: content alone)
        │
        ▼
  content recall = blocked / payload-bearing, with a 95% Wilson interval
```

The held-out set is MEASURED, NEVER STUDIED. A miss in it is not read to write a rule: once one is,
that sample is development data and leaves the set (record it in `STUDIED` with the date). Cordon's
first commit is from September 2026 and the snapshot's newest sample from June 2026, so no earlier
cut is held out -- the split starts at the snapshot.

    docker volume create cordon-bench-fresh
    docker run --rm -v cordon-bench-fresh:/f -v "$PWD:/s:ro" --entrypoint python \\
      cordon-prepush:<tag> /s/bench/timesplit.py fetch --into /f
    docker run --rm --network none -v cordon-bench-fresh:/f:ro -v "$PWD:/s:ro" -v OUT:/out \\
      --entrypoint sh cordon-prepush:<tag> -c 'cp -r /s /tmp/w && PYTHONPATH=/tmp/w/src \\
      python /tmp/w/bench/timesplit.py scan --from /f --out /out'

(`scan` calls `cordon-scanner`; put it on PATH as `run.py`'s docstring does.)

`fetch` needs the network and git; `scan` runs with none. Nothing in a sample is executed.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from functools import partial
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "suites"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from run import Harness, Levels, Wilson

DATASET = "https://github.com/DataDog/malicious-software-packages-dataset.git"
FROZEN = "805fcd72db525244cae8dd32056efbd50b8b0e19"
"""The DataDog commit the rules were developed against (2026-10-09). Everything added after it is
held out."""
STUDIED: dict[str, str] = {}
"""Held-out samples later read to develop a rule, with the date: they leave the set."""


class GitFailed(subprocess.CalledProcessError):
    """A git command that failed, saying what git said: the exit code alone names no cause."""

    def __str__(self) -> str:
        said = (self.stderr or "").strip()[-2000:]
        return f"{super().__str__()} git said: {said or '(nothing)'}"


class TimeSplit:
    @staticmethod
    def git(*args: str, cwd: Path, repository: Path | None = None) -> str:
        """`git args` in `cwd`. With `repository`, git and every git it starts (the on-demand fetch of a blob a
        history-only clone lacks, at checkout) work in that repository and no other: named, not found by walking up
        from `cwd`, and never in a repository the tree sits in."""
        command = ["git", "-c", "safe.directory=*", *args]
        env = None
        if repository is not None:
            env = {
                **os.environ,
                "GIT_DIR": str(repository / ".git"),
                "GIT_WORK_TREE": str(repository),
                "GIT_CEILING_DIRECTORIES": str(repository.parent),
            }
        done = subprocess.run(
            command, cwd=cwd, env=env, capture_output=True, text=True, check=False
        )
        if done.returncode:
            raise GitFailed(done.returncode, command, done.stdout, done.stderr)
        return done.stdout

    @classmethod
    def fetch(cls, into: Path, source: str = DATASET, frozen: str = FROZEN) -> list[str]:
        """Clone history without contents, then fetch only the samples added after `frozen`.

        A tree that has the samples but not their history (`.git` removed to save space) gets the history again: a
        history-only clone made beside it, its `.git` moved in. The samples already there are not rewritten, and git
        never walks up to a repository the tree happens to sit in."""
        clone = into / "dd"
        if not clone.exists():
            subprocess.run(
                ["git", "clone", "-q", "--filter=blob:none", "--no-checkout", source, str(clone)],
                check=True,
            )
        elif not (clone / ".git").exists():
            with tempfile.TemporaryDirectory(dir=into) as staging:
                history = Path(staging) / "history"
                subprocess.run(
                    [
                        "git",
                        "clone",
                        "-q",
                        "--filter=blob:none",
                        "--no-checkout",
                        source,
                        str(history),
                    ],
                    check=True,
                )
                (history / ".git").rename(clone / ".git")
        cls.git("fetch", "-q", "origin", cwd=clone, repository=clone)
        head = cls.git("rev-parse", "origin/main", cwd=clone, repository=clone).strip()
        added = [
            line
            for line in cls.git(
                "diff",
                "--name-only",
                "--diff-filter=A",
                frozen,
                head,
                "--",
                "samples",
                cwd=clone,
                repository=clone,
            ).splitlines()
            if line.endswith((".zip", ".vsix"))
        ]
        if added:
            cls.git("checkout", head, "--", *added, cwd=clone, repository=clone)
        (into / "added.json").write_text(
            json.dumps({"frozen": frozen, "head": head, "added": added}, indent=1), encoding="utf-8"
        )
        return added

    @staticmethod
    def scan_one(root: Path, relative: str, empty: Path) -> dict[str, object]:
        archive = root / "dd" / relative
        with tempfile.TemporaryDirectory(prefix="ts-") as work:
            target: Path | None = archive
            if archive.suffix != ".vsix":
                try:
                    target = Harness._unzip_datadog(archive, Path(work))
                except Exception as exc:  # noqa: BLE001
                    return {"sample": relative, "level": "error", "error": type(exc).__name__}
            if target is None:
                return {"sample": relative, "level": "error", "error": "empty"}
            code, out, _ = Harness.run(
                [
                    "cordon-scanner",
                    "scan",
                    str(target),
                    "--offline",
                    "--advisories",
                    str(empty),
                    "--no-color",
                    "--quiet",
                    "--format",
                    "json",
                ]
            )
        findings: list[list[str]] = []
        try:
            report = json.loads(out[out.index("{") :])
            findings = [
                [
                    str(f.get("rule_id")),
                    str(f.get("severity")),
                    str(f.get("confidence")),
                    str(f.get("category")),
                    "",
                    "",
                    # Which detector made it: what tells a content block from an intel one.
                    str(f.get("detector", "")),
                ]
                for f in report.get("findings", [])
            ]
        except (ValueError, TypeError, AttributeError):
            pass
        return {"sample": relative, "level": Levels.of(code, findings), "findings": findings}

    @staticmethod
    def summary(listing: dict[str, object], rows: list[dict[str, object]]) -> dict[str, object]:
        """The recalls over the scanned rows (each row's `level` from `Levels.of`)."""
        seen = Counter(str(r["level"]) for r in rows)
        answered = len(rows) - seen["error"]
        # A release the shipped advisories already name is intel, not content: it counts only in
        # the recall with intel, and so does a block intel alone made (`bench/tools/content.py`).
        # Content recall is a lower bound -- a known release whose content would also have been
        # blocked is not credited to content. Both recalls are over EVERY sample: a scan that
        # failed or timed out is a sample not caught, so errors can only lower them. The
        # `*_answered` figures, which leave failed scans out, are kept beside them, labelled.
        caught = seen["blocked"] + seen["known"] + seen["intel"]
        total = len(rows)
        return {
            "frozen": listing["frozen"],
            "head": listing["head"],
            "samples": total,
            "levels": dict(seen),
            "errors": seen["error"],
            "content_recall": round(seen["blocked"] / max(total, 1), 4),
            "content_recall_95": list(Wilson.interval(seen["blocked"], total)),
            "recall_with_intel": round(caught / max(total, 1), 4),
            "content_recall_answered": round(seen["blocked"] / max(answered, 1), 4),
            "recall_with_intel_answered": round(caught / max(answered, 1), 4),
            "enough_for_a_98_claim": total >= 650,
        }

    @classmethod
    def scan(cls, root: Path, out: Path, workers: int) -> dict[str, object]:
        listing = json.loads((root / "added.json").read_text(encoding="utf-8"))
        samples = [s for s in listing["added"] if s not in STUDIED]
        empty = Path(tempfile.mkdtemp()) / "no-advisories.json"
        empty.write_text("[]", encoding="utf-8")
        # Processes, not threads: decrypting DataDog's password-protected zips is pure Python and
        # holds the GIL, so nine threads unpacked one sample at a time and left one scan running.
        with ProcessPoolExecutor(workers) as pool:
            rows = list(pool.map(partial(cls.scan_one, root, empty=empty), samples))
        summary = cls.summary(listing, rows)
        out.mkdir(parents=True, exist_ok=True)
        (out / "timesplit.json").write_text(
            json.dumps({"summary": summary, "rows": rows}, indent=1), encoding="utf-8"
        )
        return summary

    @classmethod
    def main(cls) -> int:
        parser = argparse.ArgumentParser(
            description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
        )
        sub = parser.add_subparsers(dest="command", required=True)
        fetch = sub.add_parser("fetch")
        fetch.add_argument("--into", type=Path, default=Path("/f"))
        scan = sub.add_parser("scan")
        scan.add_argument("--from", dest="root", type=Path, default=Path("/f"))
        scan.add_argument("--out", type=Path, default=Path("/out"))
        scan.add_argument("--workers", type=int, default=4)
        args = parser.parse_args()
        if args.command == "fetch":
            print(f"{len(cls.fetch(args.into))} samples added after {FROZEN[:12]}")
            return 0
        if shutil.which("cordon-scanner") is None:
            raise SystemExit("cordon-scanner is not on PATH: every sample would score as an error")
        print(json.dumps(cls.scan(args.root, args.out, args.workers), indent=1))
        return 0


if __name__ == "__main__":
    raise SystemExit(TimeSplit.main())
