"""Every confirmed miss of a new batch gets its DetectionMiss record by itself: no person writes one.

`MissAnalysis.emit` turns confirmed misses into records when it is handed each miss's fields. This is the step before it, run
on every window: the census has classified the window's misses (`Census.run`), and from that verdict and the facts the batch
already holds (the miss's artifact, label, detectors that ran, the reproduction) the record is filled in here:

    absent_or_misweighted   the reading gaps the census found (what the scan could not read), or the class it put the miss in
    failure_mechanism       the census class, in words
    needed                  the kind of fix the class calls for (`NEEDED_BY_CLASS`)

and only a miss that is new (no record under its id yet), confirmed (a confirmed or corroborated label) and with a regression test
named is recorded. The others are counted by reason and returned by id for the loop's own store, never dropped silently: a confirmed
miss with no regression test is refused (`MissAnalysis`), and the batch says how many. A report built from the result holds counts
only; the ids stay in the loop's store."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any, ClassVar, Final

from bench.cdi.census import (
    DO_NOT_SEPARATE,
    FACTS_EXIST,
    NEW_CLASS,
    NO_SEPARATING_FACT,
    NOT_DETECTION,
    READING_GAP,
    Report,
    Verdict,
)
from bench.cdi.miss_job import CONFIRMED_LABELS, MissAnalysis

NEEDED_BY_CLASS: Final = {
    READING_GAP: "extractor",
    NO_SEPARATING_FACT: "capability",
    FACTS_EXIST: "rule",
    DO_NOT_SEPARATE: "composite",
    NEW_CLASS: "capability",
    NOT_DETECTION: "correction",
}
"""The kind of fix each census class calls for (`Miss` accepts these kinds)."""


class MissBatch:
    #: What a batch's item must carry beyond the census verdict: where the miss came from and how it was reproduced.
    FIELDS: ClassVar[tuple[str, ...]] = (
        "artifact_id",
        "artifact_digest",
        "label_ref",
        "label_state",
        "baseline",
        "reproduce",
        "detectors_ran",
    )

    @classmethod
    def item(cls, verdict: Verdict, facts: Mapping[str, Any]) -> dict[str, Any]:
        """One miss's fields, filled from the census verdict and the batch's own facts about the artifact."""
        absent = [{"what": rule, "why": f"left unread: {form}"} for rule, form in verdict.gaps] or [
            {"what": verdict.klass, "why": "the census found no reading gap"}
        ]
        return {
            "miss_id": verdict.key,
            **{name: facts[name] for name in cls.FIELDS},
            "absent_or_misweighted": absent,
            "failure_mechanism": f"census class {verdict.klass}"
            + (f": {verdict.cause}" if verdict.cause else ""),
            "needed": {"kind": NEEDED_BY_CLASS[verdict.klass], "note": f"route {verdict.route}"},
        }

    @classmethod
    def run(
        cls,
        report: Report,
        facts: Mapping[str, Mapping[str, Any]],
        recorded: Iterable[str],
        tests: Mapping[str, str],
    ) -> dict[str, Any]:
        """The records of a window's new confirmed misses, and what was left out and why.

        `facts` maps a miss id to its artifact facts (`FIELDS`); `recorded` are the miss ids that already have a record;
        `tests` maps a miss id to the regression test that keeps it from coming back."""
        known = set(recorded)
        items: list[dict[str, Any]] = []
        already = unconfirmed = 0
        without_test: list[str] = []
        for verdict in report.verdicts:
            if verdict.key in known:
                already += 1
                continue
            about = facts[verdict.key]
            if about.get("label_state") not in CONFIRMED_LABELS:
                unconfirmed += 1
                continue
            if not tests.get(verdict.key):
                without_test.append(verdict.key)
                continue
            items.append(cls.item(verdict, about))
        emitted = MissAnalysis.emit(items, tests)
        return {
            "records": emitted["records"],
            "already_recorded": already,
            "unconfirmed": unconfirmed,
            "no_regression_test": sorted(without_test),
            "counts": {
                "recorded": len(emitted["records"]),
                "already_recorded": already,
                "unconfirmed": unconfirmed,
                "no_regression_test": len(without_test),
            },
        }
