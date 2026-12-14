"""The sealed-unit assertion for the refit rescan: every unit of the malicious dev pool (DEVMAL) must be in the
non-sealed list (matched by the `file` field the harness keys on), and the exit status says so: 0 when none is outside
it, 2 when any is. HARVEST and L1_L2 are counted and reported, never a failure (a legitimate unit outside the list is
reconciled by class in the run note). Counts only; no key printed.
usage: sealed_assert.py <non-sealed list>   (lever_pair at /lp)"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import ClassVar


class SealedAssert:
    MUST_BE_LISTED: ClassVar[tuple[str, ...]] = ("DEVMAL",)
    SETS: ClassVar[tuple[str, ...]] = ("DEVMAL", "HARVEST", "L1_L2")

    @staticmethod
    def listed_names(lines: list[str]) -> set[str]:
        """The names a non-sealed list holds: each row's `file` and its basename."""
        listed: set[str] = set()
        for line in lines:
            if line.strip():
                file = str(json.loads(line).get("file"))
                listed.add(file)
                listed.add(os.path.basename(file))  # noqa: PTH119 -- the guard keeps basename's meaning
        return listed

    @staticmethod
    def outside(keys: list[str], listed: set[str]) -> list[str]:
        """The keys of a set that the list does not hold, by the key or by its basename."""
        return [k for k in keys if k not in listed and os.path.basename(k) not in listed]  # noqa: PTH119

    @classmethod
    def main(cls) -> None:
        sys.path[:0] = ["/lp", "/t", "/s/src"]
        import lever_pair

        listed = cls.listed_names(Path(sys.argv[1]).read_text(encoding="utf-8").splitlines())
        refused = False
        for name in cls.SETS:
            keys = [u["k"] for u in lever_pair.Harness.units(name, "all")]
            out = len(cls.outside(keys, listed))
            print(
                f"SET {name} UNITS {len(keys)} IN THE NON SEALED LIST {len(keys) - out} NOT IN IT {out}"
            )
            refused = refused or (name in cls.MUST_BE_LISTED and out > 0)
        if refused:
            print("REFUSED: a unit of the malicious dev pool is not in the non-sealed list")
            sys.exit(2)


if __name__ == "__main__":
    SealedAssert.main()
