"""The leakage gates (learning loop row LL-43; SI-Q8 and SI-Q9): what a generator or a retrain may read.

A release informs a generator only when its label tier is confirmed or corroborated AND its split is one a generator may use. Every
other release (silver labels, val, held, fresh, sealed, excluded) is refused, and the refusal names why, so a window's report can
say how many were kept out and for which reason instead of dropping them silently.

The split names are the dataset manifests' (`Schemas.FACTORY_SPLITS`: train, dev). The distiller carves its own `confirm` rows out of
the dev data to re-measure a chosen predicate, so a generator's list adds that one name (`GENERATOR_SPLITS`).

The tier gate is about labels of MALICIOUS releases: an established legit release has no tier to fail, but its split is checked the
same way, because a sealed legit set must not tune a legit rate either.

The benign gate is about LEGIT releases: a legit label is evidence only from an established package's own registry record
(`bench.model.established.Established`, the rule the verdict trainer reads). A fresh upload, a package whose first publication is not
recorded, and a label that came from an appeal alone or an allowlist are refused with their reason, never counted as benign."""

from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING, Any, Final

from bench.cdi.families import Families
from bench.cdi.schemas import FACTORY_SPLITS, FACTORY_TIERS
from bench.model.established import Established

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping
    from datetime import datetime

#: The splits a generator may read: the factory's, plus the distiller's own confirm carve-out of the dev rows.
GENERATOR_SPLITS: Final = FACTORY_SPLITS | {"confirm"}

#: Where a benign label may come from: an established package's own registry record, and nothing else.
BENIGN_FROM: Final = frozenset({"registry"})
#: The other sources a label is known to come from, each refused under its own name; anything else is `legit_from_unknown`.
NOT_BENIGN_FROM: Final = frozenset({"appeal", "allowlist", "upload"})


class LeakageRefused(ValueError):
    """A release that may not inform a generator was offered to one. `reasons` says why, in the report's own words."""

    def __init__(self, reasons: tuple[str, ...]) -> None:
        super().__init__("refused: " + ", ".join(reasons))
        self.reasons = reasons


class Leakage:
    @staticmethod
    def reasons(
        split: str,
        tier: str | None = None,
        splits: frozenset[str] = GENERATOR_SPLITS,
    ) -> tuple[str, ...]:
        """Why a release may not inform a generator (empty: it may). `tier` is None for a legit release."""
        out = []
        if tier is not None and tier not in FACTORY_TIERS:
            out.append(f"label_tier_{tier}")
        if split not in splits:
            out.append(f"split_{split}")
        return tuple(out)

    @staticmethod
    def benign_reasons(unit: Any, now: datetime | None = None) -> tuple[str, ...]:
        """Why a legit unit is not benign evidence (empty: it is). Its label must come from the registry, and its package must be
        established: first published at least `Established.MIN_DAYS` before `now`, or on a list the scanner ships."""
        source = str(getattr(unit, "benign_from", "") or "")
        if source not in BENIGN_FROM:
            return (f"legit_from_{source if source in NOT_BENIGN_FROM else 'unknown'}",)
        name = str(getattr(unit, "name", "") or "")
        if not Established.accepts(
            unit.ecosystem, name, getattr(unit, "first_published", None), now
        ):
            return ("legit_not_established",)
        return ()

    @staticmethod
    def require(
        split: str, tier: str | None = None, splits: frozenset[str] = GENERATOR_SPLITS
    ) -> None:
        """For a caller offered one release at a time: raise `LeakageRefused` rather than return."""
        reasons = Leakage.reasons(split, tier, splits)
        if reasons:
            raise LeakageRefused(reasons)

    @staticmethod
    def admit(
        units: Iterable[Any], splits: frozenset[str] = GENERATOR_SPLITS, now: datetime | None = None
    ) -> tuple[list[Any], Counter[str]]:
        """The units a generator may read, and the count of each reason for the rest. A unit has `split`, `label`
        (`mal` for a malicious release) and `label_tier`; a legit one also passes the benign gate (`benign_reasons`)."""
        kept: list[Any] = []
        refused: Counter[str] = Counter()
        for unit in units:
            tier = unit.label_tier if unit.label == "mal" else None
            reasons = Leakage.reasons(unit.split, tier, splits)
            if unit.label == "legit":
                reasons += Leakage.benign_reasons(unit, now)
            if reasons:
                refused.update(reasons)
            else:
                kept.append(unit)
        return kept, refused


class FamilyLeakage:
    """LL-63: a family with ANY member outside the splits a generator may read is refused whole.

    A family is the group `Families.keyed` makes from content and campaign fingerprints, so a release renamed after its
    sibling was sealed still shares the fingerprint and is refused with it, even though its own split is train or dev."""

    @staticmethod
    def refused_families(
        units: Iterable[Mapping[str, Any]], splits: frozenset[str] = GENERATOR_SPLITS
    ) -> frozenset[str]:
        """The names (`Families.keyed`) of the families that have a member in a split the generator may not read. A unit
        has `digest`, `split` and the fingerprints `content` and `campaign` (either may be empty)."""
        return frozenset(
            family
            for family, members in Families.keyed(list(units)).items()
            if any(member.get("split") not in splits for member in members)
        )

    @staticmethod
    def refused_digests(
        units: Iterable[Mapping[str, Any]], splits: frozenset[str] = GENERATOR_SPLITS
    ) -> frozenset[str]:
        """The digest of every member of every refused family, the held members and their train and dev siblings alike."""
        listed = list(units)
        refused = FamilyLeakage.refused_families(listed, splits)
        return frozenset(
            str(member["digest"])
            for family, members in Families.keyed(listed).items()
            if family in refused
            for member in members
        )
