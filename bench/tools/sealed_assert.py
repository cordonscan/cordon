"""The sealed-unit assertion for the refit rescan: every unit of the malicious dev pool (DEVMAL) must be in the non-sealed list (matched by the `file` field the harness
keys on), and the exit status says so: 0 when none is outside it, 2 when any is. HARVEST and L1_L2 are counted and reported, never a failure (a legitimate unit outside the
list is reconciled by class in the run note). Counts only; no key printed.
usage: sealed_assert.py <non-sealed list>   (lever_pair at /lp)"""
import json
import os
import sys
from pathlib import Path

MUST_BE_LISTED = ("DEVMAL",)
SETS = ("DEVMAL", "HARVEST", "L1_L2")


def listed_names(lines):
    """The names a non-sealed list holds: each row's `file` and its basename."""
    listed = set()
    for line in lines:
        if line.strip():
            file = str(json.loads(line).get("file"))
            listed.add(file)
            listed.add(os.path.basename(file))
    return listed


def outside(keys, listed):
    """The keys of a set that the list does not hold, by the key or by its basename."""
    return [k for k in keys if k not in listed and os.path.basename(k) not in listed]


def main():
    sys.path[:0] = ["/lp", "/t", "/s/src"]
    import lever_pair

    listed = listed_names(Path(sys.argv[1]).read_text().splitlines())
    refused = False
    for name in SETS:
        keys = [u["k"] for u in lever_pair.Harness.units(name, "all")]
        out = len(outside(keys, listed))
        print(f"SET {name} UNITS {len(keys)} IN THE NON SEALED LIST {len(keys) - out} NOT IN IT {out}")
        refused = refused or (name in MUST_BE_LISTED and out > 0)
    if refused:
        print("REFUSED: a unit of the malicious dev pool is not in the non-sealed list")
        sys.exit(2)


if __name__ == "__main__":
    main()
