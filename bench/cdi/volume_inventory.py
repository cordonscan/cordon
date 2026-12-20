"""The storage inventory: every volume the loop's data lives on, with exactly one storage class, read before anything is
deleted.

    python -m bench.cdi.volume_inventory --inventory volume-inventory.json --present NAMES.txt [--delete NAMES.txt]

The inventory is a JSON document `{"schema": "volume-inventory/1", "volumes": [{"name", "class", "archived"?}, ...]}`.
The classes:
  keep_forever        malware bytes of every ecosystem; never deleted
  derived             working copies made for a round; deleted after it
  regression          a released ecosystem's regression set (the sealed held-out legitimate units, every legitimate
                      package ever blocked, the fixed seeded sample); never deleted
  archive_then_free   manifests and scan results; deleted only once its archive is recorded (`"archived": true`)
  free                deleted at will
  not_ours            another owner's; never deleted

`present` is the names of the volumes that exist, one per line (read by whoever lists them; this module never lists or
touches a volume). The check finds a present volume with no class, a volume listed more than once (two entries are two
classes even when they agree), and a class that is none of the six. A delete list is refused whole while the check finds
anything, and refused whole when any volume on it may not be deleted: nothing is deleted on a partial answer.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, ClassVar, Final

SCHEMA: Final = "volume-inventory/1"


class VolumeInventory:
    CLASSES: ClassVar[tuple[str, ...]] = (
        "keep_forever",
        "derived",
        "regression",
        "archive_then_free",
        "free",
        "not_ours",
    )
    #: Deleted at will; `archive_then_free` joins them only once its archive is recorded.
    DELETABLE: ClassVar[frozenset[str]] = frozenset({"derived", "free"})

    @staticmethod
    def load(path: Path) -> list[dict[str, Any]]:
        document = json.loads(path.read_text(encoding="utf-8"))
        if document.get("schema") != SCHEMA:
            raise ValueError(f"the inventory is not {SCHEMA}")
        return [dict(entry) for entry in document.get("volumes", [])]

    @classmethod
    def problems(cls, entries: list[dict[str, Any]], present: list[str]) -> list[str]:
        """What stops the inventory from being read as one class per volume; empty when it can be."""
        found: list[str] = []
        listed = Counter(str(e.get("name", "")) for e in entries)
        for name, times in sorted(listed.items()):
            if times > 1:
                found.append(f"{name}: listed {times} times, so it has more than one class")
        for entry in entries:
            if entry.get("class") not in cls.CLASSES:
                found.append(f"{entry.get('name', '')}: class {entry.get('class')!r} is not one of the six")
        for name in sorted(set(present) - set(listed)):
            found.append(f"{name}: present but has no class")
        return found

    @classmethod
    def may_delete(cls, entry: dict[str, Any]) -> bool:
        if entry.get("class") in cls.DELETABLE:
            return True
        return entry.get("class") == "archive_then_free" and entry.get("archived") is True

    @classmethod
    def deletion(cls, entries: list[dict[str, Any]], present: list[str], wanted: list[str]) -> dict[str, Any]:
        """`{"allowed": bool, "refusals": [...]}` for deleting `wanted`, refused whole on any problem."""
        refusals = cls.problems(entries, present)
        by_name = {str(e.get("name", "")): e for e in entries}
        for name in wanted:
            entry = by_name.get(name)
            if entry is None:
                refusals.append(f"{name}: not in the inventory")
            elif not cls.may_delete(entry):
                refusals.append(f"{name}: class {entry.get('class')} is not deleted")
        return {"allowed": not refusals and bool(wanted), "refusals": refusals}

    @staticmethod
    def names(path: Path) -> list[str]:
        return [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]

    @classmethod
    def main(cls, argv: list[str] | None = None) -> int:
        parser = argparse.ArgumentParser(
            prog="python -m bench.cdi.volume_inventory",
            description="Check that every volume has exactly one storage class, and whether a delete list may run.",
        )
        parser.add_argument("--inventory", required=True, type=Path)
        parser.add_argument("--present", required=True, type=Path, help="the names of the volumes that exist")
        parser.add_argument("--delete", type=Path, help="the names asked to be deleted")
        args = parser.parse_args(argv)
        entries, present = cls.load(args.inventory), cls.names(args.present)
        if args.delete is None:
            found = cls.problems(entries, present)
            print(json.dumps({"volumes": len(present), "problems": found}, indent=1))
            return 1 if found else 0
        answer = cls.deletion(entries, present, cls.names(args.delete))
        print(json.dumps(answer, indent=1))
        return 0 if answer["allowed"] else 1


if __name__ == "__main__":
    sys.exit(VolumeInventory.main())
