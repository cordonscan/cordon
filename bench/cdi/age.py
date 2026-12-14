"""Age-matched strata (learning loop row LL-66): where a release's age and its publisher's history are used, and where they are not.

Age and publisher history are never terms of a predicate (the term parser refuses the kinds `age` and `publisher`): a rule
that fires on "younger than 30 days" would block every new release of every legitimate package. They are used to STRATIFY: each
release is put in a stratum of its ecosystem, its age band and its publisher's history, the gate reads the worst stratum's
Wilson bound (`Unit.stratum` in the distiller), and a malicious release is matched with legitimate controls of its own stratum, so a
predicate that only fires on young releases is measured against young legitimate releases, never against the whole of the legit
set.

The age bands are the distiller's (`bench.cdi.distill.Strata`: under 30 days, 30 days to a year, one to three years, three
years and more, and an age nobody recorded in its own band, never rounded to old), so age has one definition. The publisher
bands are written down here, before any number is read: a publisher with no earlier release is FIRST, one with fewer than ten is
FEW, any other is ESTABLISHED, and an unrecorded history is its own band too. Facts only: nothing here reads a package."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Any, ClassVar, Final

from bench.cdi.distill import Strata as AgeBands

FEW_RELEASES: Final = 10
UNKNOWN: Final = "unknown"


class Strata:
    AGE_BANDS: ClassVar[tuple[str, ...]] = (
        *(name for _, name in AgeBands.EDGES),
        AgeBands.OLDEST,
        AgeBands.UNKNOWN,
    )
    PUBLISHER_BANDS: ClassVar[tuple[str, ...]] = ("first", "few", "established", UNKNOWN)

    @staticmethod
    def age_band(age_days: float | None) -> str:
        """The distiller's age band of a release `age_days` old (`AgeBands.EDGES`), or its unknown band when no age was
        recorded."""
        if age_days is None or age_days < 0:
            return AgeBands.UNKNOWN
        return next((name for edge, name in AgeBands.EDGES if age_days < edge), AgeBands.OLDEST)

    @staticmethod
    def publisher_band(earlier_releases: int | None) -> str:
        """first (no earlier release by the publisher), few (under ten), established, or unknown."""
        if earlier_releases is None or earlier_releases < 0:
            return UNKNOWN
        if earlier_releases == 0:
            return "first"
        return "few" if earlier_releases < FEW_RELEASES else "established"

    @classmethod
    def assign(cls, ecosystem: str, age_days: float | None, earlier_releases: int | None) -> str:
        """The stratum of a release: `ecosystem:age band:publisher band`."""
        return f"{ecosystem}:{cls.age_band(age_days)}:{cls.publisher_band(earlier_releases)}"

    @classmethod
    def of_record(cls, record: Mapping[str, Any]) -> str:
        """The stratum of a unit record that carries `ecosystem`, `age_days` and `publisher_releases` (either may be missing)."""
        age, earlier = record.get("age_days"), record.get("publisher_releases")
        return cls.assign(
            str(record.get("ecosystem", UNKNOWN)),
            float(age) if isinstance(age, (int, float)) else None,
            int(earlier) if isinstance(earlier, (int, float)) else None,
        )

    @staticmethod
    def counts(strata: Iterable[str]) -> Counter[str]:
        return Counter(strata)

    @staticmethod
    def controls(
        malware: Iterable[str], legit: Iterable[str], minimum: int = 1
    ) -> tuple[dict[str, int], list[str]]:
        """What the age-matched controls look like: for each stratum a malicious release is in, how many legitimate releases of
        the same stratum there are, and the strata (sorted) with fewer than `minimum`, which the worst-stratum bound cannot judge."""
        available = Counter(legit)
        wanted = sorted(set(malware))
        have = {stratum: available[stratum] for stratum in wanted}
        return have, [stratum for stratum in wanted if have[stratum] < minimum]
