"""G2, the distiller (learning loop rows LL-16 to LL-19, LL-63, LL-66, LL-90, LL-101): the smallest general predicate
over `facts/v1` records that separates labelled malicious releases the scanner misses from legitimate ones.

The teacher (the isolated analysis service) says what a release DID; the distiller finds what the static facts of the
same releases have in common that legitimate releases do not, so the offline scanner can catch the next one without
running anything. It reads facts only (`cordon_scanner.report.facts`), never a package's bytes.

    terms        from each record: a file-level term is (where, capabilities) -- where is any, unreached or one place,
                 and the capabilities one or two that the same file has; a package-level term is a package rule or a
                 lifecycle hook kind. Names, hosts, ages and publishers are never terms (LL-19, LL-66).
    support      a term is kept only when missed malicious units of at least `min_families` families have it
                 (LL-18), from the train split only; a family with any member in a sealed, held-out or fresh-1 set
                 is refused whole before anything is counted (LL-63).
    search       conjunctions of up to `max_size` kept terms, in a fixed order, bounded by `max_candidates`; the
                 search size is recorded and the legit bound is corrected for it (LL-17, LL-90).
    legit        the fire rate per stratum (age x publisher history x ecosystem), and the WORST stratum's Wilson
                 upper bound must be within `budget` (LL-66).
    confirm      the chosen predicate is re-measured on the confirm split, rows never used to choose it (LL-90);
                 only a predicate that holds there is a candidate.
    output       the canonical predicate and its digest (the tombstone key of LL-74), the counts, the search record;
                 never a unit key or a family key.

Bitsets keep the search fast: every term holds the set of units that have it as one integer, so a conjunction is an
AND and a count is `int.bit_count`."""

from __future__ import annotations

import hashlib
import itertools
import json
import math
import re
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from statistics import NormalDist
from typing import TYPE_CHECKING, Any, ClassVar, Final

from bench.cdi.families import RULE_VERSION
from bench.cdi.leakage import Leakage

from cordon_scanner.foundation.errors import ConfigError
from cordon_scanner.foundation.formats.restricted_yaml import RestrictedYamlParser
from cordon_scanner.rules.fact_terms import FactTerms

if TYPE_CHECKING:
    from collections.abc import Callable

REFUSED_KINDS: Final = FactTerms.REFUSED
"""Term kinds the distiller never uses: identities belong to intel (G1), ages and publishers only stratify."""
METADATA_KINDS: Final = frozenset({"hook"})
"""Package metadata rather than behaviour: such a term needs support in at least two ecosystems (LL-101)."""


@dataclass(frozen=True)
class Unit:
    """One labelled release: its facts record and what is known about it. `family` is empty for legit units."""

    key: str
    label: str
    family: str
    ecosystem: str
    stratum: str
    split: str
    facts: dict[str, Any]
    missed: bool = True
    label_tier: str = "confirmed"
    """The label's tier (`Schemas`: confirmed, corroborated, silver ...); only a malicious unit is gated on it (`bench/cdi/leakage.py`)."""
    scored: bool = True
    """False for a unit the reader or the scan could not score: it stays in the legit denominator, with facts that hold nothing it could fire on, and is counted as unscored."""
    name: str = ""
    """The package's name, read only to find it on a list the scanner ships (`bench.model.established.Established`); never a term."""
    first_published: str | None = None
    """When the package was first published on its registry (ISO 8601), for a legit unit; None when it is not recorded, which is
    never read as age: such a unit is not benign evidence (`Leakage.benign_reasons`)."""
    benign_from: str = "registry"
    """Where a legit unit's benign label came from: `registry` (an established package's own record), or `appeal`, `allowlist`
    or `upload`, which never make benign evidence."""
    publisher: str = ""
    """Who published a malicious unit, for counting independent families only (LL-62): families that share one publisher count as
    one actor (`bench.cdi.families.Families`). Never a term; empty when not recorded, which joins nothing."""


@dataclass
class Distillation:
    """What a run decided: the candidate (or None) and why every other choice was refused, as counts."""

    candidate: dict[str, Any] | None
    refused: dict[str, int] = field(default_factory=dict)
    search: dict[str, Any] = field(default_factory=dict)


class Strata:
    """A unit's stratum: its ecosystem and the age band of its first publication (LL-66). Age only stratifies, it is never a
    term (`FactTerms.REFUSED`): the gate's legit bound is taken per stratum, and missed malware is judged only against legit
    controls of its own age. An age that is not recorded is its own band, never read as old."""

    #: Upper edges of the age bands, in days, youngest first; past the last edge a package is in the oldest band.
    EDGES: ClassVar[tuple[tuple[int, str], ...]] = ((30, "under-30d"), (365, "30d-1y"), (3 * 365, "1y-3y"))
    OLDEST: ClassVar[str] = "3y-plus"
    UNKNOWN: ClassVar[str] = "age-unknown"

    @classmethod
    def age_band(cls, first_published: str | None, as_of: str) -> str:
        """The band of a package first published at `first_published` (ISO 8601), seen at `as_of`. A missing, unreadable or
        future date is `UNKNOWN`."""
        if not first_published:
            return cls.UNKNOWN
        try:
            days = (cls._when(as_of) - cls._when(first_published)).days
        except ValueError:
            return cls.UNKNOWN
        if days < 0:
            return cls.UNKNOWN
        return next((name for edge, name in cls.EDGES if days < edge), cls.OLDEST)

    @classmethod
    def of(cls, ecosystem: str, first_published: str | None, as_of: str) -> str:
        return f"{ecosystem}/{cls.age_band(first_published, as_of)}"

    @staticmethod
    def _when(value: str) -> datetime:
        when = datetime.fromisoformat(value.replace("Z", "+00:00"))
        # A date with no zone is read as UTC, so the band is the same on every host.
        return when if when.tzinfo else when.replace(tzinfo=UTC)


class Terms:
    """The terms of one facts record."""

    @staticmethod
    def of(facts: dict[str, Any]) -> set[tuple[str, ...]]:
        """The scanner's own reading of a facts record (`rules/fact_terms.py`): the terms learned here are
        exactly the terms a package-scope rule is evaluated on."""
        return FactTerms.of_facts(facts)

    @staticmethod
    def check(term: tuple[str, ...]) -> None:
        if term[0] in REFUSED_KINDS:
            raise ValueError(f"refused term kind: {term[0]}")
        if term[0] in FactTerms.NOT_COMPUTABLE:
            raise ValueError(
                f"term kind {term[0]} is not scanner-computable (it needs the previous release)"
            )

    @staticmethod
    def canonical(predicate: tuple[tuple[str, ...], ...]) -> str:
        return json.dumps(sorted(list(t) for t in predicate), separators=(",", ":"))

    @staticmethod
    def digest(predicate: tuple[tuple[str, ...], ...]) -> str:
        return hashlib.sha256(Terms.canonical(predicate).encode("utf-8")).hexdigest()


class Wilson:
    @staticmethod
    def upper(fires: int, n: int, z: float) -> float:
        if n == 0:
            return 1.0
        p = fires / n
        centre = p + z * z / (2 * n)
        spread = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
        return min(1.0, (centre + spread) / (1 + z * z / n))


class Distiller:
    """Run with `distill(units)`. Every threshold is a constructor argument, fixed before a run (LL-91)."""

    def __init__(
        self,
        *,
        min_families: int = 3,
        confirm_min_families: int = 1,
        budget: float = 0.005,
        max_size: int = 3,
        max_terms: int = 40,
        max_candidates: int = 20_000,
        alpha: float = 0.05,
        refused_families: frozenset[str] = frozenset(),
        terms_of: Callable[[dict[str, Any]], set[tuple[str, ...]]] | None = None,
        generator: str = "G2",
        metadata_kinds: frozenset[str] = METADATA_KINDS,
        max_unscored_share: float = 0.02,
        min_legit_for_bar: int = 740,
        lofo: bool = True,
    ) -> None:
        self.min_families = min_families
        self.confirm_min_families = confirm_min_families
        self.budget = budget
        self.max_size = max_size
        self.max_terms = max_terms
        self.max_candidates = max_candidates
        self.alpha = alpha
        self.refused_families = refused_families
        # What a unit's facts are read as: the scanner's own fact terms (G2), or the terms of a release pair (G6, `bench/cdi/pairs.py`).
        self.terms_of = terms_of or Terms.of
        self.generator = generator
        self.metadata_kinds = metadata_kinds
        # LL-51: leave each family out and see whether a predicate chosen without it still covers it. Off inside its own re-runs.
        self.lofo = lofo
        self.max_unscored_share = max_unscored_share
        self.min_legit_for_bar = min_legit_for_bar

    def distill(self, units: list[Unit]) -> Distillation:
        refused: dict[str, int] = {}
        # LL-43 (SI-Q8, SI-Q9): a held, fresh, sealed, val or excluded release, or a malicious one without a confirmed or corroborated
        # label, is refused with its reason before anything is counted; it is never dropped silently.
        allowed, leaked = Leakage.admit(units)
        refused.update(leaked)
        kept_units = []
        for u in allowed:
            if u.label == "mal" and u.family in self.refused_families:
                refused["unit_in_refused_family"] = refused.get("unit_in_refused_family", 0) + 1
                continue
            kept_units.append(u)
        versions = {str(u.facts.get("facts_version", "")) for u in kept_units}
        if len(versions) > 1:
            # A fact's meaning can change between versions (LL-104): one distillation reads one version.
            raise ValueError(
                f"facts of {len(versions)} versions in one distillation; rebuild the store at one head"
            )
        train = [u for u in kept_units if u.split == "train"]
        legit = [u for u in train if u.label == "legit"]
        unscored = sum(1 for u in legit if not u.scored)
        share = unscored / len(legit) if legit else 0.0
        clean = len(legit) - unscored
        # Too few clean legit units to show a bound this tight: a candidate is kept, held at shadow with the reason, and its measured bound is recorded.
        small = clean < self.min_legit_for_bar
        confirm = [u for u in kept_units if u.split == "confirm"]
        space = _Space(train, self.terms_of)
        terms = self._kept_terms(space, refused)
        candidates, searched = self._search(space, terms)
        z = NormalDist().inv_cdf(1 - self.alpha / max(1, searched))
        passing = []
        for predicate, mask in candidates:
            if share > self.max_unscored_share:
                refused["over_unscored_bound"] = refused.get("over_unscored_bound", 0) + 1
                continue
            families = space.families(mask)
            if families < self.min_families:
                refused["under_min_families"] = refused.get("under_min_families", 0) + 1
                continue
            upper, worst = space.legit_upper(predicate, z)
            if upper > self.budget and not small:
                refused["over_legit_budget"] = refused.get("over_legit_budget", 0) + 1
                continue
            passing.append(
                (len(predicate), -families, upper, Terms.canonical(predicate), predicate, worst)
            )
        passing.sort(key=lambda p: p[:4])
        search = {
            "terms": len(terms),
            "candidates": searched,
            "max_size": self.max_size,
            "max_terms": self.max_terms,
            "z": round(z, 4),
            "train_units": len(train),
            "confirm_units": len(confirm),
            "facts_version": next(iter(versions), ""),
            "params": self.params(),
            "unscored": {
                "units": unscored,
                "legit_units": len(legit),
                "share": round(share, 6),
                "bound": self.max_unscored_share,
            },
        }
        confirm_space = _Space(confirm, self.terms_of)
        z_confirm = NormalDist().inv_cdf(1 - self.alpha)
        for size, neg_families, upper, _canon, predicate, worst in passing:
            mask = confirm_space.mask_of(predicate)
            confirm_families = confirm_space.families(mask)
            confirm_upper, _w = confirm_space.legit_upper(predicate, z_confirm)
            if confirm_families < self.confirm_min_families or (
                confirm_upper > self.budget and not small
            ):
                refused["failed_confirm"] = refused.get("failed_confirm", 0) + 1
                continue
            candidate = {
                "generator": self.generator,
                "predicate": json.loads(Terms.canonical(predicate)),
                "predicate_digest": Terms.digest(predicate),
                "size": size,
                "train": {
                    "legit_units": space.legit_mask.bit_count(),
                    "legit_hits": space.legit_fires(space.mask_of(predicate)),
                    "families": -neg_families,
                    "legit_upper": round(upper, 6),
                    "worst_stratum_upper": worst,
                },
                "confirm": {
                    "families": confirm_families,
                    "legit_upper": round(confirm_upper, 6),
                    "legit_fires": confirm_space.legit_fires(mask),
                    "legit_n": confirm_space.legit_mask.bit_count(),
                },
            }
            if small:
                candidate["enforcement"] = "shadow"
                candidate["held"] = (
                    f"{clean} clean legit units, fewer than the {self.min_legit_for_bar} a {self.budget:.1%} bound needs"
                )
            else:
                candidate["enforcement"] = "block"
            if self.lofo:
                candidate["out_of_family"] = self._out_of_family(kept_units, space)
            return Distillation(candidate=candidate, refused=refused, search=search)
        return Distillation(candidate=None, refused=refused, search=search)

    def _out_of_family(self, units: list[Unit], space: _Space) -> dict[str, Any]:
        """Leave-one-family-out (LL-51, the dev-overfit loophole): for each family the predicate was chosen from, choose again
        WITHOUT it, under the same thresholds, and ask whether that predicate fires on at least half of the family's own units. The
        share of families it covers is the number a rule chosen on dev has to show before it is believed on a family it has not
        seen. With too few families to leave one out and still meet `min_families`, nothing is claimed (recall none)."""
        families = sorted(space.family_masks)
        if len(families) - 1 < self.min_families:
            return {"families": len(families), "covered": 0, "recall": None}
        inner = Distiller(
            min_families=self.min_families,
            confirm_min_families=self.confirm_min_families,
            budget=self.budget,
            max_size=self.max_size,
            max_terms=self.max_terms,
            max_candidates=self.max_candidates,
            alpha=self.alpha,
            refused_families=self.refused_families,
            terms_of=self.terms_of,
            generator=self.generator,
            metadata_kinds=self.metadata_kinds,
            lofo=False,
            max_unscored_share=self.max_unscored_share,
            min_legit_for_bar=self.min_legit_for_bar,
        )
        covered = 0
        for family in families:
            # What is left out is the whole independent family: every family that shares a publisher with it goes too.
            group = {u.family for u in units if space.actor_of.get(u.key) == family} or {family}
            own = [u for u in units if u.label == "mal" and u.family in group]
            rest = [u for u in units if not (u.label == "mal" and u.family in group)]
            chosen = inner.distill(rest).candidate
            if chosen is None:
                continue
            predicate = {tuple(term) for term in chosen["predicate"]}
            fires = sum(1 for u in own if predicate <= self.terms_of(u.facts))
            covered += 2 * fires >= len(own)
        return {
            "families": len(families),
            "covered": covered,
            "recall": round(covered / len(families), 6),
        }

    def params(self) -> dict[str, Any]:
        """Every threshold of this run, recorded with the candidate so the gate can replay it (LL-52). The refused families are
        counted and digested, never listed."""
        names = "\n".join(sorted(self.refused_families)).encode("utf-8")
        return {
            "generator": self.generator,
            "min_families": self.min_families,
            "confirm_min_families": self.confirm_min_families,
            "budget": self.budget,
            "alpha": self.alpha,
            "max_size": self.max_size,
            "max_terms": self.max_terms,
            "max_candidates": self.max_candidates,
            "lofo": self.lofo,
            "max_unscored_share": self.max_unscored_share,
            "min_legit_for_bar": self.min_legit_for_bar,
            "family_rule": RULE_VERSION,
            "refused_families": len(self.refused_families),
            "refused_families_digest": hashlib.sha256(names).hexdigest(),
        }

    def _kept_terms(self, space: _Space, refused: dict[str, int]) -> list[tuple[str, ...]]:
        kept = []
        for term, mask in space.term_masks.items():
            if term[0] in REFUSED_KINDS:
                refused["refused_kind"] = refused.get("refused_kind", 0) + 1
                continue
            if space.families(mask) < self.min_families:
                refused["single_or_few_families"] = refused.get("single_or_few_families", 0) + 1
                continue
            if term[0] in self.metadata_kinds and space.ecosystems(mask) < 2:
                refused["metadata_one_ecosystem"] = refused.get("metadata_one_ecosystem", 0) + 1
                continue
            kept.append(term)
        # Most families first, then the rarest among legit, then the term itself: a fixed order (LL-17).
        kept.sort(
            key=lambda t: (
                -space.families(space.term_masks[t]),
                space.legit_fires(space.term_masks[t]),
                t,
            )
        )
        return kept[: self.max_terms]

    def _search(
        self, space: _Space, terms: list[tuple[str, ...]]
    ) -> tuple[list[tuple[tuple[tuple[str, ...], ...], int]], int]:
        out: list[tuple[tuple[tuple[str, ...], ...], int]] = []
        searched = 0
        for size in range(1, self.max_size + 1):
            for predicate in itertools.combinations(terms, size):
                if searched >= self.max_candidates:
                    return out, searched
                searched += 1
                mask = space.mask_of(predicate)
                if mask & space.missed_mask:
                    out.append((predicate, mask))
        return out, searched


class _Space:
    """The units of one split as bit positions, and each term as the integer of the units that have it."""

    def __init__(
        self, units: list[Unit], terms_of: Callable[[dict[str, Any]], set[tuple[str, ...]]]
    ) -> None:
        self.term_masks: dict[tuple[str, ...], int] = {}
        self.family_masks: dict[str, int] = {}
        self.ecosystem_masks: dict[str, int] = {}
        self.strata: dict[str, int] = {}
        #: The strata the missed malicious units sit in (LL-66): each must have legit controls of the same age to be judged.
        self.mal_strata: dict[str, int] = {}
        self.missed_mask = 0
        self.legit_mask = 0
        actor_of = self.actor_of = self._actors(units)
        for i, u in enumerate(sorted(units, key=lambda u: u.key)):
            bit = 1 << i
            for term in terms_of(u.facts):
                self.term_masks[term] = self.term_masks.get(term, 0) | bit
            if u.label == "mal" and u.missed:
                self.missed_mask |= bit
                actor = actor_of[u.key]
                self.family_masks[actor] = self.family_masks.get(actor, 0) | bit
                self.ecosystem_masks[u.ecosystem] = self.ecosystem_masks.get(u.ecosystem, 0) | bit
                self.mal_strata[u.stratum] = self.mal_strata.get(u.stratum, 0) | bit
            elif u.label == "legit":
                self.legit_mask |= bit
                self.strata[u.stratum] = self.strata.get(u.stratum, 0) | bit

    @staticmethod
    def _actors(units: list[Unit]) -> dict[str, str]:
        """Each missed malicious unit's independent family (LL-62): its own family, merged with every family that shares a
        publisher, so three families behind one publisher count as one."""
        from bench.cdi.families import Families

        missed = [u for u in units if u.label == "mal" and u.missed]
        groups = Families.independent(
            [
                {"digest": u.key, "content": u.family, "campaign": "", "publisher": u.publisher}
                for u in missed
            ]
        )
        family_of = {u.key: u.family for u in missed}
        # Named by a family (the smallest in the group), because the leave-one-out check leaves families out by name.
        return {key: min(family_of[k] for k in group) for group in groups for key in group}

    def mask_of(self, predicate: tuple[tuple[str, ...], ...]) -> int:
        mask = -1
        for term in predicate:
            mask &= self.term_masks.get(term, 0)
        return mask if mask != -1 else 0

    def families(self, mask: int) -> int:
        return sum(1 for fm in self.family_masks.values() if mask & fm)

    def ecosystems(self, mask: int) -> int:
        return sum(1 for em in self.ecosystem_masks.values() if mask & em)

    def legit_fires(self, mask: int) -> int:
        return (mask & self.legit_mask).bit_count()

    def legit_upper(self, predicate: tuple[tuple[str, ...], ...], z: float) -> tuple[float, str]:
        """The worst stratum's Wilson upper bound of the predicate's legit fire rate, and that stratum's name. With
        no legit unit at all the bound is 1: no evidence is never a pass. Age-matched (LL-66): when the predicate fires
        on missed malware in a stratum (an age band) that holds no legit unit, its fire rate on packages of that age
        was never measured, so the bound is 1 there too and that stratum is named."""
        mask = self.mask_of(predicate)
        if not self.strata:
            return 1.0, ""
        unmatched = sorted(name for name, sm in self.mal_strata.items() if mask & sm and name not in self.strata)
        if unmatched:
            return 1.0, unmatched[0]
        return max(
            (
                (Wilson.upper((mask & sm).bit_count(), sm.bit_count(), z), name)
                for name, sm in self.strata.items()
            ),
            key=lambda x: (x[0], x[1]),
        )


#: How long a pack the loop emits stays valid, counted from the day it is signed. The pack header carries the end date as
#: `expires`; a scanner that requires an expiry refuses the pack after it, so a rule nobody renewed leaves the feed.
PACK_LIFETIME_DAYS: Final = 90


class PackExpiryMissing(ValueError):
    """A pack header names no valid `expires` date, or one that is not after the day the pack was signed."""


class PackRenderer:
    """A distilled candidate as a rule pack the scanner loads (LL-16b): one package-scope composite whose terms are
    the predicate's, in the `LEARNED.<AREA>.<NNN>` namespace (LL-4). The pack carries no sample and no text from any
    package: its terms are the scanner's own vocabulary, and its evidence is the counts the distiller measured."""

    RULE_ID: Final = re.compile(r"LEARNED\.[A-Z][A-Z0-9_]{0,23}\.[0-9]{1,6}")
    #: The window or batch a rule was learned in, as the scanner reads it.
    BATCH: Final = re.compile(r"[A-Za-z0-9._:-]{1,64}")

    @staticmethod
    def spec(term: list[str]) -> str:
        Terms.check(tuple(term))
        if term[0] == "file":
            caps = ", ".join(term[2:])
            return f"{{file: {{where: {term[1]}, capabilities: [{caps}]}}}}"
        return f"{{{term[0]}: {term[1]}}}"

    @staticmethod
    def render(
        candidate: dict[str, Any],
        rule_id: str,
        *,
        severity: str = "high",
        confidence: str = "medium",
        batch: str | None = None,
        signed_on: date,
    ) -> str:
        """The pack text. The rule explains itself with what the distiller measured (`learned`): the families it was learned
        from, the rate legitimate releases fire it on rows never used to choose it, that rate's upper bound, and the batch. A pack
        written without a `batch` carries no such block (a scanner that does not read it refuses the key). The header always
        carries `expires`: `signed_on` plus `PACK_LIFETIME_DAYS`."""
        if not PackRenderer.RULE_ID.fullmatch(rule_id):
            raise ValueError(f"a learned rule id is LEARNED.<AREA>.<n>, not {rule_id!r}")
        train, confirm = candidate["train"], candidate["confirm"]
        learned = ""
        if batch is not None:
            if not PackRenderer.BATCH.fullmatch(batch):
                raise ValueError(
                    f"a batch label is 1 to 64 of letters, digits and . _ : -, not {batch!r}"
                )
            if not confirm.get("legit_n"):
                raise ValueError(
                    "the candidate has no confirm legit count: its rate cannot be stated"
                )
            rate = confirm["legit_fires"] / confirm["legit_n"]
            high = max(float(confirm["legit_upper"]), rate)
            learned = (
                f"    learned: {{families: {int(train['families'])}, legit_rate: {round(rate, 6)!r}, "
                f"interval: [0.0, {round(high, 6)!r}], batch: {batch}, n: {int(confirm['legit_n'])}}}\n"
            )
        said = "; ".join(" ".join(t) for t in candidate["predicate"])
        message = (
            f"Machine-made detector (learning loop, distiller G2): this package has the shape {said}. Learned from "
            f"{train['families']} families; legitimate upper bound {train['legit_upper']:.4%} on the training store "
            f"and {confirm['legit_upper']:.4%} on rows never used to choose it."
        )
        terms = "\n".join(f"        - {PackRenderer.spec(t)}" for t in candidate["predicate"])
        digest = candidate["predicate_digest"]
        text = (
            f"pack: {{id: learned.{digest[:12]}, version: 1.0.0, license: Apache-2.0, source: cordon-learning-loop, "
            f"expires: {(signed_on + timedelta(days=PACK_LIFETIME_DAYS)).isoformat()}}}\n"
            "rules:\n"
            f"  - id: {rule_id}\n"
            "    category: suspicious\n"
            f"    severity: {severity}\n"
            f"    confidence: {confidence}\n"
            f"{learned}"
            f"    title: '{PackRenderer.quoted('Machine-made: ' + said)}'\n"
            f"    message: '{PackRenderer.quoted(message)}'\n"
            "    remediation: 'Read what the named file does and why nothing in the package starts it; report a false "
            "positive from the finding.'\n"
            "    match:\n"
            "      kind: composite\n"
            "      scope: package\n"
            "      all:\n"
            f"{terms}\n"
        )
        PackRenderer.check(text, signed_on)
        return text

    @staticmethod
    def quoted(text: str) -> str:
        return text.replace("'", "''")

    @staticmethod
    def check(text: str, signed_on: date | None = None) -> date:
        """The `expires` date of a pack's header, or `PackExpiryMissing`: a pack with none, or one that is not a date, or that is
        not after the day the pack was signed (when `signed_on` is given), is refused. The renderer checks its own output."""
        try:
            header = RestrictedYamlParser._load_yaml_subset(text, source="pack").get("pack")
        except (ConfigError, ValueError) as exc:
            raise PackExpiryMissing("the pack header names no valid `expires` date") from exc
        expires = header.get("expires") if isinstance(header, dict) else None
        if isinstance(expires, str):
            try:
                expires = date.fromisoformat(expires)
            except ValueError:
                expires = None
        if not isinstance(expires, date):
            raise PackExpiryMissing("the pack header names no valid `expires` date")
        if signed_on is not None and expires <= signed_on:
            raise PackExpiryMissing("the pack expires on or before the day it is signed")
        return expires


__all__ = [
    "METADATA_KINDS",
    "REFUSED_KINDS",
    "Distillation",
    "Distiller",
    "PackRenderer",
    "Terms",
    "Unit",
    "Wilson",
]
