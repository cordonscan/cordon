"""The learning loop's run over one window's records: the leak guards and the strata are applied where the run is driven.

A record is one labelled release as the loop's store holds it:

    {"key", "label" ("mal" or "legit"), "tier", "ecosystem", "split", "digest", "content", "campaign", "age_days",
     "publisher_releases", "facts"}, and optionally "executed": the files the teacher saw run, each `{"file": <facts file key>,
     "mechanism": <start mechanism class>}` (`StartPaths`)

Before a distiller, a census or a factory sees anything, this driver

  * puts every malicious release in its family (`Families.keyed`: content and campaign fingerprints), so a release renamed
    after a sibling was sealed is in the sealed sibling's family (LL-63);
  * refuses every family with a member outside train and dev, whole (`FamilyLeakage`), whatever split the others are in;
  * puts every release in its stratum of ecosystem, age band and publisher history (`Strata`), so the distiller's worst-stratum
    bound reads age-matched controls and age is never a term (LL-66);
  * counts, for each stratum a malicious release is in, the legitimate controls of that same stratum, and names the strata
    that have fewer than the minimum: a candidate whose strata are not all judged is not promotable on this evidence.

The run's record carries counts and stratum labels only: no unit key, digest or family name."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any, ClassVar

from bench.cdi.age import Strata
from bench.cdi.candidate import CandidateFactory
from bench.cdi.census import FACTS_EXIST, Census, MissRow
from bench.cdi.distill import Distillation, Distiller, Unit
from bench.cdi.families import Families
from bench.cdi.leakage import FamilyLeakage
from bench.cdi.miss_batch import MissBatch
from bench.cdi.pretest import PreTest
from bench.cdi.start_path import StartPaths


class LoopRun:
    #: The legitimate releases a malicious release's stratum needs before the bound can judge it.
    MIN_CONTROLS: ClassVar[int] = 30

    @staticmethod
    def family_names(records: Sequence[Mapping[str, Any]]) -> dict[str, str]:
        """The family of each malicious release, by digest (the names `FamilyLeakage` refuses)."""
        malicious = [r for r in records if r.get("label") == "mal"]
        return {
            str(member["digest"]): family
            for family, members in Families.keyed(malicious).items()
            for member in members
        }

    @classmethod
    def refused(cls, records: Sequence[Mapping[str, Any]]) -> tuple[frozenset[str], frozenset[str]]:
        """(the refused families, the digests of every member of them), from the window's own split records."""
        malicious = [r for r in records if r.get("label") == "mal"]
        return FamilyLeakage.refused_families(malicious), FamilyLeakage.refused_digests(malicious)

    @classmethod
    def units(cls, records: Sequence[Mapping[str, Any]]) -> list[Unit]:
        """The distiller's units: each malicious release in the family the guard uses, each release in its stratum."""
        family_of = cls.family_names(records)
        return [
            Unit(
                str(r["key"]),
                str(r["label"]),
                family_of.get(str(r.get("digest")), "") if r["label"] == "mal" else "",
                str(r.get("ecosystem", "")),
                Strata.of_record(r),
                str(r["split"]),
                dict(r["facts"]),
                label_tier=str(r.get("tier", "confirmed")),
            )
            for r in records
        ]

    @classmethod
    def controls(
        cls, records: Sequence[Mapping[str, Any]], minimum: int | None = None
    ) -> tuple[dict[str, int], list[str]]:
        """For each stratum of a malicious release a generator may read, the legitimate releases of that stratum, and the
        strata with too few."""
        refused_families, _ = cls.refused(records)
        family_of = cls.family_names(records)
        malicious = [
            Strata.of_record(r)
            for r in records
            if r["label"] == "mal" and family_of.get(str(r.get("digest"))) not in refused_families
        ]
        legit = [Strata.of_record(r) for r in records if r["label"] == "legit"]
        return Strata.controls(malicious, legit, cls.MIN_CONTROLS if minimum is None else minimum)

    @classmethod
    def distill(
        cls,
        records: Sequence[Mapping[str, Any]],
        *,
        minimum_controls: int | None = None,
        **params: Any,
    ) -> tuple[Distillation, dict[str, Any]]:
        """The distiller over the window, with the refused families and the strata: the distillation and the run's record."""
        refused_families, refused_digests = cls.refused(records)
        run = Distiller(refused_families=refused_families, **params).distill(cls.units(records))
        have, short = cls.controls(records, minimum_controls)
        record = {
            "refused_families": len(refused_families),
            "refused_releases": len(refused_digests),
            "strata_controls": have,
            "strata_short": short,
            "promotable": run.candidate is not None and not short,
        }
        return run, record

    @classmethod
    def census(
        cls,
        window: str,
        records: Sequence[Mapping[str, Any]],
        legit: Iterable[Mapping[str, Any]],
        previously_blocked: Iterable[str] | None = None,
    ) -> Any:
        """The census of the window's malicious releases, with the refused families passed in. `previously_blocked`, the keys
        the previous window's record says were blocked, is what LOST is measured against; without it LOST is not measured."""
        refused_families, _ = cls.refused(records)
        family_of = cls.family_names(records)
        rows = [
            MissRow(
                str(r["key"]),
                family_of.get(str(r.get("digest")), ""),
                str(r.get("ecosystem", "")),
                str(r["split"]),
                str(r.get("tier", "confirmed")),
                r["facts"],
            )
            for r in records
            if r["label"] == "mal"
        ]
        report = Census.run(
            window,
            rows,
            legit,
            refused_families=refused_families,
            previously_blocked=previously_blocked,
        )
        executed = {
            str(r["key"]): r["executed"]
            for r in records
            if r["label"] == "mal" and r.get("executed")
        }
        report.verdicts = StartPaths.merged(report.verdicts, rows, executed)
        return report

    @classmethod
    def factory(
        cls,
        records: Sequence[Mapping[str, Any]],
        misses: list[dict[str, Any]],
        train_dataset_digest: str,
        manifests: Any,
    ) -> dict[str, Any]:
        """A file-exfil candidate from `misses`, refused when any of them is in a family the guard refuses."""
        _, refused_digests = cls.refused(records)
        return CandidateFactory.file_exfil_candidate(
            misses,
            train_dataset_digest=train_dataset_digest,
            manifests=manifests,
            refused_digests=refused_digests,
        )

    @classmethod
    def behavioural_digests(
        cls, records: Sequence[Mapping[str, Any]], legit: Iterable[Mapping[str, Any]]
    ) -> frozenset[str]:
        """The digests of the malicious releases the census finds a behavioural route for: facts exist that separate them
        from the established legitimate releases."""
        digest_of = {str(r["key"]): str(r.get("digest")) for r in records}
        report = cls.census("route", records, legit)
        return frozenset(digest_of[v.key] for v in report.verdicts if v.klass == FACTS_EXIST)

    @classmethod
    def make(
        cls,
        records: Sequence[Mapping[str, Any]],
        legit: Iterable[Mapping[str, Any]],
        misses: list[dict[str, Any]],
        **candidate: Any,
    ) -> dict[str, Any]:
        """A candidate from `misses` by the factory, with both guards: a miss of a refused family is refused, and a candidate
        that only names a sample is refused when the census finds a behavioural route for any of its misses."""
        _, refused_digests = cls.refused(records)
        behavioural = cls.behavioural_digests(records, legit)
        route = any(str(miss.get("artifact_digest")) in behavioural for miss in misses)
        return CandidateFactory.make_candidate(
            source_misses=misses,
            refused_digests=refused_digests,
            behavioural_route=route,
            **candidate,
        )

    @classmethod
    def advance(
        cls,
        candidate: str,
        ecosystem: str,
        *,
        families_caught: Sequence[str],
        own_family: str,
        legit_hits: int,
        legit_units: int,
        milliseconds: float,
        budget_ms: float,
        gate: Callable[[str], Mapping[str, Any]],
        shadow: Callable[[str], Mapping[str, Any]],
    ) -> dict[str, Any]:
        """A candidate through the stages in their order, each one only if the one before let it through: the pre-test
        (`PreTest.decide`), then `gate` (a candidate id in, a record with `decision` out), then `shadow` the same. The
        first stage that drops it ends the run: the record names it (`stopped_at`) and holds that stage's own record, and
        a stage after it is not called at all."""
        pretest = PreTest.decide(
            candidate,
            ecosystem,
            families_caught=families_caught,
            own_family=own_family,
            legit_hits=legit_hits,
            legit_units=legit_units,
            milliseconds=milliseconds,
            budget_ms=budget_ms,
        )
        record: dict[str, Any] = {
            "candidate": candidate,
            "ecosystem": ecosystem,
            "pretest": pretest,
        }
        if pretest["decision"] != "proceed":
            return {**record, "decision": "drop", "stopped_at": "pretest"}
        for stage, run in (("gate", gate), ("shadow", shadow)):
            record[stage] = dict(run(candidate))
            if record[stage].get("decision") != "proceed":
                return {**record, "decision": "drop", "stopped_at": stage}
        return {**record, "decision": "proceed", "stopped_at": None}

    @classmethod
    def misses(
        cls,
        window: str,
        records: Sequence[Mapping[str, Any]],
        legit: Iterable[Mapping[str, Any]],
        facts: Mapping[str, Mapping[str, Any]],
        recorded: Iterable[str],
        tests: Mapping[str, str],
    ) -> dict[str, Any]:
        """The window's census, and from it the DetectionMiss record of every new confirmed miss (`MissBatch`): the step the
        loop runs on every batch, with no one writing a record."""
        return MissBatch.run(cls.census(window, records, legit), facts, recorded, tests)


__all__ = ["LoopRun"]
