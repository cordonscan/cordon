"""The seal log: every look at a sealed or held set is one line in an append-only, hash-chained file, and a set that has not been
re-sealed within `RESEAL_DAYS` is overdue.

One entry per line of JSON: `n`, `kind` (`seal`, `look` or `reseal`), `set`, `at` (UTC), `who` (a person or tool), `why` (a short
reason), `ref` (the run, script or document the entry rests on), `prev` (the previous entry's hash) and `hash` (sha256 of the entry
without it). An entry names a set by its label; it never holds a unit, a name from a set, a path inside one, or a result. The chain
is checked on every read: an entry changed or removed after it was written breaks the chain from there on.

The log lives in a Docker volume (`cordon-seal-log`, the file `seal-log.jsonl`), written only from a container started through
`safe-run.sh`; it is never a file in a repository. The gate (`Gate.sealed_looks`) states each sealed set's look count and refuses a
run that scores a held or sealed set with no look recorded for it, a broken chain, or an overdue re-seal.

    python -m bench.cdi.seal_log status --log /out/seal-log.jsonl
    python -m bench.cdi.seal_log look --log LOG --set NAME --who WHO --why WHY --ref RUN
    python -m bench.cdi.seal_log seal|reseal --log LOG --set NAME --who WHO --why WHY --ref REF
    python -m bench.cdi.seal_log check --log LOG        (exit 1 when the chain is broken or a set is overdue)
    python -m bench.cdi.seal_log seed --log LOG --seed bench/cdi/seal_seed.json   (an empty log only)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar

GENESIS = "0" * 64


class SealLogRefused(ValueError):
    """An entry or a log that does not meet the rules above, said in one line."""


class SealLog:
    KINDS: ClassVar[tuple[str, ...]] = ("seal", "look", "reseal")
    RESEAL_DAYS: ClassVar[int] = 90
    FIELDS: ClassVar[tuple[str, ...]] = (
        "n",
        "kind",
        "set",
        "at",
        "who",
        "why",
        "ref",
        "prev",
        "hash",
    )
    NAME: ClassVar[re.Pattern[str]] = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
    TEXT: ClassVar[re.Pattern[str]] = re.compile(r"[^\n\r]{1,160}")

    @staticmethod
    def digest(entry: dict[str, Any]) -> str:
        body = {k: v for k, v in entry.items() if k != "hash"}
        return hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()

    @staticmethod
    def moment(text: Any) -> datetime:
        try:
            when = datetime.fromisoformat(str(text))
        except ValueError as error:
            raise SealLogRefused(f"not an ISO 8601 time: {text!r}") from error
        if when.tzinfo is None:
            raise SealLogRefused(f"a time needs a UTC offset: {text!r}")
        return when.astimezone(UTC)

    @classmethod
    def read(cls, path: str | Path) -> list[dict[str, Any]]:
        """The entries in order. A line that is not an entry of this shape is refused, not skipped."""
        target = Path(path)
        if not target.exists():
            return []
        entries = []
        for number, line in enumerate(target.read_text(encoding="utf-8").splitlines(), 1):
            try:
                entry = json.loads(line)
            except ValueError as error:
                raise SealLogRefused(f"line {number} is not JSON") from error
            if not isinstance(entry, dict) or set(entry) != set(cls.FIELDS):
                raise SealLogRefused(f"line {number} is not a seal log entry")
            entries.append(entry)
        return entries

    @classmethod
    def verify(cls, path: str | Path) -> list[str]:
        """What is wrong with the log's chain, in words; empty when it holds."""
        try:
            entries = cls.read(path)
        except SealLogRefused as refused:
            return [str(refused)]
        problems: list[str] = []
        previous = GENESIS
        for index, entry in enumerate(entries, 1):
            if entry["n"] != index:
                problems.append(f"entry {index} is numbered {entry['n']}")
            if entry["prev"] != previous:
                problems.append(f"entry {index} does not follow the entry before it")
            if cls.digest(entry) != entry["hash"]:
                problems.append(f"entry {index} was changed after it was written")
            previous = entry["hash"]
        return problems

    @classmethod
    def append(
        cls, path: str | Path, *, kind: str, set_name: str, at: str, who: str, why: str, ref: str
    ) -> dict[str, Any]:
        """Adds one entry to a log whose chain holds; refuses a bad entry or a broken log."""
        if kind not in cls.KINDS:
            raise SealLogRefused(f"kind is one of {', '.join(cls.KINDS)}")
        if not cls.NAME.fullmatch(set_name):
            raise SealLogRefused("a set is named by a short lower-case label")
        for label, text in (("who", who), ("why", why), ("ref", ref)):
            if not cls.TEXT.fullmatch(text):
                raise SealLogRefused(f"{label} is one line of at most 160 characters")
        problems = cls.verify(path)
        if problems:
            raise SealLogRefused("the log's chain is broken: " + problems[0])
        entries = cls.read(path)
        entry: dict[str, Any] = {
            "n": len(entries) + 1,
            "kind": kind,
            "set": set_name,
            "at": cls.moment(at).isoformat(),
            "who": who,
            "why": why,
            "ref": ref,
            "prev": entries[-1]["hash"] if entries else GENESIS,
        }
        entry["hash"] = cls.digest(entry)
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n")
        return entry

    @classmethod
    def looks(cls, path: str | Path, set_name: str) -> int:
        return sum(1 for e in cls.read(path) if e["set"] == set_name and e["kind"] == "look")

    @classmethod
    def looked_for(cls, path: str | Path, set_name: str, ref: str) -> bool:
        """Whether a look at the set is recorded for this run (its `ref`)."""
        return any(
            e["set"] == set_name and e["kind"] == "look" and e["ref"] == ref for e in cls.read(path)
        )

    @classmethod
    def last_sealed(cls, path: str | Path, set_name: str) -> datetime | None:
        times = [
            cls.moment(e["at"])
            for e in cls.read(path)
            if e["set"] == set_name and e["kind"] in ("seal", "reseal")
        ]
        return max(times) if times else None

    @classmethod
    def overdue(cls, path: str | Path, now: datetime, days: int | None = None) -> list[str]:
        """The sets whose last seal or re-seal is older than `days` (90 unless said)."""
        limit = timedelta(days=cls.RESEAL_DAYS if days is None else days)
        names = sorted({e["set"] for e in cls.read(path)})
        out = []
        for name in names:
            sealed = cls.last_sealed(path, name)
            if sealed is None or now - sealed > limit:
                out.append(name)
        return out

    @classmethod
    def status(cls, path: str | Path, now: datetime) -> dict[str, dict[str, Any]]:
        late = set(cls.overdue(path, now))
        report = {}
        for name in sorted({e["set"] for e in cls.read(path)}):
            sealed = cls.last_sealed(path, name)
            report[name] = {
                "looks": cls.looks(path, name),
                "last_sealed": sealed.isoformat() if sealed else None,
                "overdue": name in late,
            }
        return report

    @classmethod
    def seed(cls, path: str | Path, seed_path: str | Path) -> int:
        """Writes the entries of a reviewed seed table into an empty log, once; a log that has entries is refused."""
        if cls.read(path):
            raise SealLogRefused(
                "the log already has entries: it is seeded once, into an empty log"
            )
        table = json.loads(Path(seed_path).read_text(encoding="utf-8"))
        rows = table.get("entries") if isinstance(table, dict) else None
        if not isinstance(rows, list) or not rows:
            raise SealLogRefused("the seed table has no entries")
        for row in rows:
            cls.append(
                path,
                kind=row["kind"],
                set_name=row["set"],
                at=row["at"],
                who=row["who"],
                why=row["why"],
                ref=row["ref"],
            )
        return len(rows)

    @classmethod
    def main(cls, argv: list[str] | None = None) -> int:
        parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
        parser.add_argument(
            "command", choices=["status", "check", "look", "seal", "reseal", "seed"]
        )
        parser.add_argument("--log", required=True)
        parser.add_argument("--set", dest="set_name", default="")
        parser.add_argument("--who", default="")
        parser.add_argument("--why", default="")
        parser.add_argument("--ref", default="")
        parser.add_argument("--at", default="")
        parser.add_argument("--seed", default="")
        args = parser.parse_args(argv)
        now = datetime.now(UTC)
        try:
            if args.command == "status":
                print(json.dumps(cls.status(args.log, now), sort_keys=True))
                return 0
            if args.command == "check":
                problems = cls.verify(args.log)
                late = [] if problems else cls.overdue(args.log, now)
                print(json.dumps({"chain_problems": problems, "overdue": late}, sort_keys=True))
                return 1 if problems or late else 0
            if args.command == "seed":
                print(json.dumps({"seeded": cls.seed(args.log, args.seed)}))
                return 0
            entry = cls.append(
                args.log,
                kind=args.command,
                set_name=args.set_name,
                at=args.at or now.isoformat(),
                who=args.who,
                why=args.why,
                ref=args.ref,
            )
            print(json.dumps({"n": entry["n"], "kind": entry["kind"], "set": entry["set"]}))
            return 0
        except SealLogRefused as refused:
            print(json.dumps({"refused": str(refused)}))
            return 2


__all__ = ["SealLog", "SealLogRefused"]

if __name__ == "__main__":
    sys.exit(SealLog.main())
