"""The stages a candidate rule passes in order, and the first one it cannot.

A candidate that would block legitimate packages is stopped by the earliest stage that can see it: the pre-test (the Wilson upper bound
of its legitimate fire rate, `PreTest`), the gate (the rate on the benign sets within the ecosystem budget), the shadow run (the
rate seen on live scans while it only warns) and the device's rollback (`RuleBreaker.THRESHOLD`, the share of local scans it may
block in a day). The last stage is the kill-switch drill: a learned rule does not reach customers unless we have recently proved we
can take one back fast, so it stops a candidate when the latest drill record is missing, older than `DRILL_MAX_AGE`, or applied by the
connected scanners slower than `DRILL_MAX_APPLY`. `Stages.run` takes the rate each stage would see (and the drill record) and returns
the stage that stopped the candidate, or none.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar

from bench.cdi.pretest import PreTest

from cordon_scanner.cloud.agent.rule_breaker import RuleBreaker


class Stages:
    ORDER: ClassVar[tuple[str, ...]] = ("pretest", "gate", "shadow", "rollback", "drill")
    GATE_BUDGET: ClassVar[float] = 0.003
    """The share of an ecosystem's benign units a block may add at the gate (the loop's `--budget` of 0.3%)."""
    SHADOW_BUDGET: ClassVar[float] = 0.01
    DRILL_MAX_AGE: ClassVar[timedelta] = timedelta(days=30)
    """How old the latest kill-switch drill may be."""
    DRILL_MAX_APPLY: ClassVar[timedelta] = timedelta(hours=1)
    """How long after publication connected scanners may first run on a switched-off pack."""

    @classmethod
    def run(
        cls,
        rates: Mapping[str, tuple[int, int]],
        drill: Mapping[str, Any] | None = None,
        now: datetime | None = None,
        refused: Mapping[str, str | None] | None = None,
    ) -> dict[str, Any]:
        """`rates` gives `(blocked, units)` for each rate stage that has a measurement; a stage with none is passed over. `drill` is
        the latest kill-switch drill record (`{"at": ISO time, "applied_seconds": seconds until connected scanners ran on it}`); with
        none, or a stale or slow one, the candidate is stopped at `drill`. The record names the stage that stopped the candidate
        (`stopped_at`), the stages it passed, and why. `refused` names stages whose own check has already said no, with the reason
        (the gate's failed gates): such a stage stops the candidate there whatever a rate says. A stage named with no reason was
        checked by its own gate and passed."""
        passed: list[str] = []
        for stage in cls.ORDER:
            if refused and stage in refused:
                if refused[stage]:
                    return {"stopped_at": stage, "passed": passed, "reason": refused[stage]}
                passed.append(stage)
                continue
            if stage == "drill":
                reason = cls.drill_refusal(drill, now or datetime.now(UTC))
                if reason is not None:
                    return {"stopped_at": stage, "passed": passed, "reason": reason}
                passed.append(stage)
                continue
            if stage not in rates:
                continue
            blocked, units = rates[stage]
            reason = cls.refusal(stage, blocked, units)
            if reason is not None:
                return {"stopped_at": stage, "passed": passed, "reason": reason}
            passed.append(stage)
        return {"stopped_at": None, "passed": passed, "reason": ""}

    @classmethod
    def drill_refusal(cls, drill: Mapping[str, Any] | None, now: datetime) -> str | None:
        """Why the latest drill does not let a candidate through, or None."""
        if not drill:
            return "no kill-switch drill is on record"
        try:
            at = datetime.fromisoformat(str(drill["at"]))
            applied = float(drill["applied_seconds"])
        except (KeyError, TypeError, ValueError):
            return "the drill record has no readable time or time to apply"
        if at.tzinfo is None:
            at = at.replace(tzinfo=UTC)
        if applied < 0:
            return "the drill record's time to apply is negative"
        if now - at > cls.DRILL_MAX_AGE:
            return f"the latest drill is {(now - at).days} days old, over {cls.DRILL_MAX_AGE.days}"
        if applied > cls.DRILL_MAX_APPLY.total_seconds():
            return f"connected scanners took {applied:.0f} s to apply it, over {cls.DRILL_MAX_APPLY.total_seconds():.0f} s"
        return None

    @classmethod
    def refusal(cls, stage: str, blocked: int, units: int) -> str | None:
        rate = blocked / units if units else 1.0
        if stage == "pretest":
            upper = PreTest.legit_bound(blocked, units)
            return None if upper <= PreTest.LEGIT_UPPER else f"legitimate upper bound {upper:.4f}"
        limit = {
            "gate": cls.GATE_BUDGET,
            "shadow": cls.SHADOW_BUDGET,
            "rollback": RuleBreaker.THRESHOLD,
        }[stage]
        return None if rate <= limit else f"{blocked} of {units} ({rate:.1%}) is over {limit:.1%}"


__all__ = ["Stages"]
