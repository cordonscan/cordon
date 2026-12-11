"""The merge gate of the detection ladder: every detection change made since the gate started has its ladder record.

    python -m bench.cdi.ladder_gate              # the commits from the start to HEAD
    python -m bench.cdi.ladder_gate --head SHA   # the commits from the start to SHA

The start is the commit that wired this gate into CI, named in `ladder_gate.json` beside this file. A detection change
made before it is grandfathered: a commit is, when its change to the detection paths is one the start's own history
already holds, which `git patch-id` decides. A patch-id survives a rebase or a cherry-pick, so moving an old change
onto a new branch does not make it new, while a change first written after the start always needs its record. A date
decides nothing here: a commit's dates are whatever its author sets.

A record is `ladder_records/<patch-id>.json` beside this file, keyed by that patch-id so it survives the same rebases,
and holds the ladder's numbers and the paired-gate decision (`ladder.Ladder`, `ladder.MergeCheck`). The patch-id is of
the commit's change to the detection paths only, so adding the record in the same commit does not change it.

Exit 0 when every such commit has a complete record; 1 with one line per problem otherwise, and 1 when the start is
not set, is not a commit, or is not in HEAD's history (a gate that cannot say where it starts refuses, it never passes).
Runs where the scanner is installed (the bench package imports it); the gate reads only git and the records,
and nothing here reads a unit."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Final

from bench.cdi.ladder import DETECTION_PATHS, MergeCheck

HERE: Final = Path(__file__).resolve().parent
CONFIG: Final = HERE / "ladder_gate.json"
RECORDS: Final = HERE / "ladder_records"
SHA: Final = re.compile(r"^[0-9a-f]{40}$")


class GateRefused(RuntimeError):
    """The gate cannot say where it starts."""


class Git:
    def __init__(self, root: Path) -> None:
        self.root = root

    def run(self, *args: str, stdin: str | None = None) -> str:
        done = subprocess.run(
            ["git", "-C", str(self.root), *args],
            input=stdin,
            capture_output=True,
            text=True,
            check=False,
        )
        if done.returncode != 0:
            raise GateRefused(f"git {args[0]} failed: {done.stderr.strip()[:200]}")
        return done.stdout

    def patch_ids(self, *revisions: str) -> dict[str, str]:
        """`{commit sha: patch-id}` of the non-merge commits in `revisions` that change a detection path, each patch-id
        over the detection paths only."""
        patches = self.run(
            "log",
            "-p",
            "--no-merges",
            # Every commit, not git's simplified history: a path-limited log otherwise drops a side branch whose
            # merge leaves the detection files as they were, and a change on it would never be checked.
            "--full-history",
            "--no-color",
            "--format=commit %H",
            *revisions,
            "--",
            *DETECTION_PATHS,
        )
        if not patches.strip():
            return {}
        out: dict[str, str] = {}
        for line in self.run("patch-id", "--stable", stdin=patches).splitlines():
            patch_id, sha = line.split()
            out[sha] = patch_id
        return out

    def paths(self, sha: str) -> list[str]:
        return [
            p
            for p in self.run("diff-tree", "--no-commit-id", "--name-only", "-r", sha).splitlines()
            if p
        ]


class LadderGate:
    def __init__(self, root: Path, config: dict[str, Any], records: Path) -> None:
        self.git = Git(root)
        self.config = config
        self.records = records

    def start(self, head: str) -> str:
        start = str(self.config.get("start") or "")
        if not SHA.match(start):
            raise GateRefused("ladder_gate.json names no start commit (a full 40-character sha)")
        try:
            self.git.run("cat-file", "-e", f"{start}^{{commit}}")
        except GateRefused:
            raise GateRefused(
                f"the start {start[:12]} is not a commit in this repository"
            ) from None
        try:
            self.git.run("merge-base", "--is-ancestor", start, head)
        except GateRefused:
            raise GateRefused(
                f"the start {start[:12]} is not in the history of {head[:12]}"
            ) from None
        return start

    def record(self, patch_id: str) -> dict[str, Any] | None:
        path = self.records / f"{patch_id}.json"
        if not path.is_file():
            return None
        try:
            found = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {"unreadable": True}
        return found if isinstance(found, dict) else {"unreadable": True}

    def problems(self, head: str = "HEAD") -> list[str]:
        start = self.start(head)
        grandfathered = set(self.git.patch_ids(start).values())
        commits = []
        for sha, patch_id in self.git.patch_ids(f"{start}..{head}").items():
            if patch_id in grandfathered:
                continue
            commits.append(
                {"sha": sha, "paths": self.git.paths(sha), "record": self.record(patch_id)}
            )
        return MergeCheck.check(commits)


class LadderGateCli:
    @staticmethod
    def main(argv: list[str] | None = None) -> int:
        parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
        parser.add_argument("--head", default="HEAD")
        parser.add_argument("--root", default=".")
        args = parser.parse_args(argv)
        try:
            config = json.loads(CONFIG.read_text(encoding="utf-8"))
            problems = LadderGate(Path(args.root), config, RECORDS).problems(args.head)
        except (GateRefused, OSError, ValueError) as refused:
            print(f"ladder gate: refused: {refused}")
            return 1
        for line in problems:
            print(f"ladder gate: {line}")
        if not problems:
            print("ladder gate: every detection change since the start has its ladder record")
        return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(LadderGateCli.main())
