"""What the isolated analysis adds to the static scan over a measured set: the measurement service's combining step.

Each unit carries the static scan's outcome (blocked or not, and whether a content rule blocked it or intel alone)
and at most one analysis verdict: malicious, suspicious, incomplete, or none. A verdict only adds, as it does in the
scanner: a malicious verdict blocks a unit the static scan passed; a suspicious one holds it for review, counted
apart and never as a block; incomplete and none change nothing; nothing clears a static block.

The report states, for content alone, the static scan, and the static scan with analysis, the blocked count and its
rate with a 95% Wilson interval, on the malicious units (recall) and on the legitimate ones (benign block rate), and
what analysis added on each side. It names no unit: the keys enter only the list digest. The verdicts come from a
`VerdictSource`; the dry run uses stub verdicts, the real run the feed's analysis records for the same units.
"""

from __future__ import annotations

import hashlib
import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import ClassVar


@dataclass(frozen=True)
class Unit:
    """One measured release: its label, the static scan's outcome and the analysis verdict for its bytes."""

    key: str
    label: str
    static_blocked: bool
    content_blocked: bool
    analysis: str | None = None


class VerdictSource:
    """Analysis verdicts by unit key. The dry run's stub is a fixed mapping; a unit missing from it has none."""

    def __init__(self, verdicts: Mapping[str, str]) -> None:
        self.verdicts = dict(verdicts)

    def verdict(self, key: str) -> str | None:
        return self.verdicts.get(key)


class CombinedRun:
    LABELS: ClassVar[frozenset[str]] = frozenset({"malicious", "legit"})
    VERDICTS: ClassVar[frozenset[str]] = frozenset({"malicious", "suspicious", "incomplete"})
    SIDES: ClassVar[tuple[str, ...]] = ("content", "static", "combined")
    Z: ClassVar[float] = 1.959964

    @classmethod
    def interval(cls, k: int, n: int) -> tuple[float, float]:
        """Wilson interval at 95%, widened outward to four places so a rounded bound never claims more than the data.
        An empty side knows nothing: its interval is the whole range, never a certain zero."""
        if n == 0:
            return (0.0, 1.0)
        p, z = k / n, cls.Z
        centre = p + z * z / (2 * n)
        spread = z * ((p * (1 - p) + z * z / (4 * n)) / n) ** 0.5
        denominator = 1 + z * z / n
        low, high = (centre - spread) / denominator, (centre + spread) / denominator
        return (max(0.0, math.floor(low * 10_000) / 10_000), min(1.0, math.ceil(high * 10_000) / 10_000))

    @classmethod
    def with_verdicts(cls, units: Iterable[Unit], source: VerdictSource) -> list[Unit]:
        return [
            Unit(u.key, u.label, u.static_blocked, u.content_blocked, source.verdict(u.key))
            for u in units
        ]

    @classmethod
    def outcome(cls, unit: Unit) -> dict[str, bool]:
        """Whether each side blocks the unit, and whether analysis holds it for review."""
        if unit.label not in cls.LABELS:
            raise ValueError("a unit's label is malicious or legit")
        if unit.analysis is not None and unit.analysis not in cls.VERDICTS:
            raise ValueError(
                "an analysis verdict is malicious, suspicious or incomplete; there is no clean one"
            )
        if unit.content_blocked and not unit.static_blocked:
            raise ValueError("a content block is a static block")
        combined = unit.static_blocked or unit.analysis == "malicious"
        return {
            "content": unit.content_blocked,
            "static": unit.static_blocked,
            "combined": combined,
            "held": not combined and unit.analysis == "suspicious",
        }

    @classmethod
    def report(cls, units: Iterable[Unit], *, name: str) -> dict[str, object]:
        rows = list(units)
        keys = sorted(u.key for u in rows)
        if len(set(keys)) != len(keys):
            raise ValueError("a unit appears twice in the set")
        outcomes = [(u, cls.outcome(u)) for u in rows]
        sides: dict[str, dict[str, object]] = {}
        for label, measure in (("malicious", "recall"), ("legit", "benign_block_rate")):
            mine = [(u, o) for u, o in outcomes if u.label == label]
            n = len(mine)
            block = {side: sum(o[side] for _, o in mine) for side in cls.SIDES}
            sides[label] = {
                "n": n,
                "measure": measure,
                **{
                    side: {
                        "k": block[side],
                        "rate": round(block[side] / n, 4) if n else None,
                        "interval": cls.interval(block[side], n),
                    }
                    for side in cls.SIDES
                },
                "added_by_analysis": block["combined"] - block["static"],
                "held_for_review": sum(o["held"] for _, o in mine),
                "with_a_verdict": sum(u.analysis is not None for u, _ in mine),
            }
        return {
            "set": name,
            "units": len(rows),
            "list_sha256": hashlib.sha256("\n".join(keys).encode()).hexdigest(),
            "malicious": sides["malicious"],
            "legit": sides["legit"],
        }


__all__ = ["CombinedRun", "Unit", "VerdictSource"]
