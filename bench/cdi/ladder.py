"""The process ladder of a detection change, and the merge check that refuses a change without its record.

Every change to what the scanner detects climbs three steps, each cheaper than the next, and is stopped at the first it fails:

    ceiling    a ceiling on rows: the change is run on a small fixed set of rows and must finish within a few minutes
    fast A/B   the change against the base on unseen development malware and a fixed set of 2,000 benign units (about an hour):
               it must lose none of what the base blocks, and gain at least three unseen units, or it is killed here
    full       the full-scale paired gate, once, at merge: the denominator is the whole development and calibration count

The record of a change holds the numbers of each step it reached. A merged detection change has a record with all three; a change
whose fast step is missing is refused by the merge check, and so is one whose paired-gate decision lost a malware unit. Changes that
touch no detection code need no record. Nothing here reads a unit: a record is counts, minutes and a digest of the change."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any, ClassVar, Final

CEILING_MINUTES: Final = 5
FIXED_BENIGN: Final = 2_000
MIN_UNSEEN_GAIN: Final = 3
DETECTION_PATHS: Final = (
    "src/cordon_scanner/detect/",
    "src/cordon_scanner/rules/",
    "src/cordon_scanner/decide/",
    "src/cordon_scanner/engine/pipeline/",
    "src/cordon_scanner/analysis/",
)


class LadderRefused(ValueError):
    """A change has no ladder record, or its record does not show the steps it must."""


class Ladder:
    STEPS: ClassVar[tuple[str, ...]] = ("ceiling", "fast", "full")

    @staticmethod
    def ceiling(record: Mapping[str, Any]) -> dict[str, Any]:
        rows, minutes = record.get("rows"), record.get("minutes")
        if not isinstance(rows, int) or rows <= 0 or not isinstance(minutes, (int, float)):
            return {
                "step": "ceiling",
                "passed": False,
                "reason": "the rows and the minutes are not stated",
            }
        within = minutes <= CEILING_MINUTES
        return {
            "step": "ceiling",
            "passed": within,
            "reason": "" if within else f"{minutes} minutes is over {CEILING_MINUTES}",
        }

    @staticmethod
    def fast(record: Mapping[str, Any]) -> dict[str, Any]:
        needed = ("unseen_gained", "unseen_lost", "benign_n", "benign_newly_blocked")
        if any(not isinstance(record.get(k), int) or record[k] < 0 for k in needed):
            return {
                "step": "fast",
                "passed": False,
                "reason": "the fast A/B numbers are not all stated",
            }
        if record["benign_n"] != FIXED_BENIGN:
            return {
                "step": "fast",
                "passed": False,
                "reason": f"the fixed benign set is {FIXED_BENIGN} units, not {record['benign_n']}",
            }
        if record["unseen_lost"] > 0:
            return {
                "step": "fast",
                "passed": False,
                "reason": f"it loses {record['unseen_lost']} unseen units the base blocks",
            }
        if record["unseen_gained"] < MIN_UNSEEN_GAIN:
            return {
                "step": "fast",
                "passed": False,
                "reason": f"under +{MIN_UNSEEN_GAIN} unseen: the change is killed here",
            }
        return {"step": "fast", "passed": True, "reason": ""}

    @staticmethod
    def full(record: Mapping[str, Any]) -> dict[str, Any]:
        needed = ("malware_lost", "denominator", "expected_denominator")
        if any(not isinstance(record.get(k), int) for k in needed):
            return {
                "step": "full",
                "passed": False,
                "reason": "the full-scale numbers are not all stated",
            }
        if record["denominator"] != record["expected_denominator"]:
            return {
                "step": "full",
                "passed": False,
                "reason": "the full-scale run did not count the whole development data",
            }
        if record["malware_lost"] > 0:
            return {
                "step": "full",
                "passed": False,
                "reason": f"it loses {record['malware_lost']} malware units at full scale",
            }
        return {"step": "full", "passed": True, "reason": ""}

    @classmethod
    def run(cls, record: Mapping[str, Any]) -> dict[str, Any]:
        """The steps of a record, in order, stopping at the first that fails (a step after it is `not reached`)."""
        steps: list[dict[str, Any]] = []
        stopped = False
        for name in cls.STEPS:
            if stopped:
                steps.append({"step": name, "passed": False, "reason": "not reached"})
                continue
            step = getattr(cls, name)(record.get(name) or {})
            steps.append(step)
            stopped = not step["passed"]
        return {
            "steps": steps,
            "complete": all(s["passed"] for s in steps),
            "killed_at": next((s["step"] for s in steps if not s["passed"]), None),
        }


class MergeCheck:
    @staticmethod
    def touches_detection(paths: Iterable[str]) -> bool:
        return any(str(p).startswith(DETECTION_PATHS) for p in paths)

    @classmethod
    def check(cls, commits: Sequence[Mapping[str, Any]]) -> list[str]:
        """The problems of a range of commits, one line each, empty when every detection change has its record.

        A commit is `{"sha", "paths", "record"}`; `record` is the ladder record or None."""
        problems: list[str] = []
        for commit in commits:
            if not cls.touches_detection(commit.get("paths", ())):
                continue
            sha = str(commit.get("sha", ""))[:12]
            record = commit.get("record")
            if not record:
                problems.append(f"{sha}: a detection change has no ladder record")
                continue
            if not record.get("fast"):
                problems.append(f"{sha}: no fast A/B record")
                continue
            if not (record.get("paired_gate") or {}).get("decision"):
                problems.append(f"{sha}: no paired-gate record")
                continue
            outcome = Ladder.run(record)
            if not outcome["complete"]:
                step = next(s for s in outcome["steps"] if not s["passed"])
                problems.append(f"{sha}: the {step['step']} step fails: {step['reason']}")
            elif (
                record["paired_gate"].get("lost", 0) > 0
                or record["paired_gate"]["decision"] != "pass"
            ):
                problems.append(f"{sha}: the paired gate did not pass with lose-0")
        return problems
