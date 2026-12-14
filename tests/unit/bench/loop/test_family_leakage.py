"""A family with any member outside train and dev is refused whole: in the factory and in the census a sealed member plus a
later renamed sibling is refused, the sibling's own split being train or dev."""

from __future__ import annotations

import sys

import pytest
from test_census import Kit

from support import ROOT as REPO

sys.path.insert(0, str(REPO))

from bench.cdi.candidate import CandidateFactory, FactoryRejection
from bench.cdi.census import COUNTED_ONLY, FAMILY_HELD, Census, Signature
from bench.cdi.families import Families
from bench.cdi.leakage import FamilyLeakage
from bench.cdi.test_cdi_skeleton import Build

LEGIT = [Signature.of(facts) for facts in Kit.legit()]
SEALED = {"digest": "s1", "content": "C1", "campaign": "", "split": "sealed"}
RENAMED = {"digest": "r1", "content": "C1", "campaign": "", "split": "dev"}
OTHER = {"digest": "u1", "content": "C2", "campaign": "", "split": "dev"}
CAMPAIGN_SIBLING = {"digest": "c1", "content": "C3", "campaign": "K1", "split": "train"}
CAMPAIGN_HELD = {"digest": "c2", "content": "C4", "campaign": "K1", "split": "fresh"}


class TheFamiliesRefused:
    def names(self, units: list[dict]) -> frozenset[str]:
        return FamilyLeakage.refused_families(units)


class TestWhichFamiliesAreRefused(TheFamiliesRefused):
    def test_a_sealed_member_and_a_later_renamed_sibling_are_one_refused_family(self) -> None:
        refused = self.names([SEALED, RENAMED, OTHER])
        family = next(
            name
            for name, members in Families.keyed([SEALED, RENAMED, OTHER]).items()
            if len(members) == 2
        )
        assert refused == {family}

    def test_both_members_digests_are_refused_and_an_unrelated_release_is_not(self) -> None:
        assert FamilyLeakage.refused_digests([SEALED, RENAMED, OTHER]) == {"s1", "r1"}

    def test_a_campaign_fingerprint_joins_a_family_as_well_as_a_content_one(self) -> None:
        assert FamilyLeakage.refused_digests([CAMPAIGN_SIBLING, CAMPAIGN_HELD]) == {"c1", "c2"}

    @pytest.mark.parametrize("split", ["sealed", "held", "fresh", "fresh-1", "val", "excluded"])
    def test_a_member_in_any_split_a_generator_may_not_read_refuses_the_family(
        self, split: str
    ) -> None:
        assert FamilyLeakage.refused_digests([{**SEALED, "split": split}, RENAMED]) == {"s1", "r1"}

    def test_a_family_wholly_in_train_and_dev_is_not_refused(self) -> None:
        assert (
            FamilyLeakage.refused_digests([{**SEALED, "split": "train"}, RENAMED, OTHER])
            == frozenset()
        )

    def test_no_units_refuse_nothing(self) -> None:
        assert FamilyLeakage.refused_families([]) == frozenset()


class TestTheCensusRefusesTheRenamedSibling:
    def family(self) -> str:
        return next(iter(FamilyLeakage.refused_families([SEALED, RENAMED])))

    def test_the_sibling_is_eligible_when_nobody_says_its_family_has_a_held_member(self) -> None:
        row = Kit.row("sibling", Kit.separable(), split="dev", family=self.family())
        assert Census.one(row, LEGIT).eligible is True

    def test_it_is_counted_and_routed_nowhere_once_its_family_is_refused(self) -> None:
        row = Kit.row("sibling", Kit.separable(), split="dev", family=self.family())
        verdict = Census.one(row, LEGIT, refused_families=frozenset({self.family()}))
        assert (
            verdict.eligible is False
            and FAMILY_HELD in verdict.held
            and verdict.route == COUNTED_ONLY
        )

    def test_a_miss_of_another_family_is_untouched(self) -> None:
        row = Kit.row("other", Kit.separable(), split="dev", family="another")
        assert Census.one(row, LEGIT, refused_families=frozenset({self.family()})).eligible is True

    def test_a_window_run_passes_the_refused_families_to_every_miss(self) -> None:
        rows = [
            Kit.row("sibling", Kit.separable(), split="dev", family=self.family()),
            Kit.row("other", Kit.separable(), split="dev", family="another"),
        ]
        report = Census.run("w1", rows, Kit.legit(), refused_families=[self.family()])
        assert [v.key for v in report.for_generators()] == ["other"]


class TestTheFactoryRefusesThemToo:
    def test_a_miss_whose_family_is_refused_is_not_a_source_even_in_dev(self) -> None:
        with pytest.raises(FactoryRejection, match="its family has a member outside train and dev"):
            CandidateFactory.file_exfil_candidate(
                [Build.miss()],
                train_dataset_digest="sha256:aa",
                manifests=Build.manifests("dev"),
                refused_digests=frozenset({"abc123"}),
            )

    def test_the_same_miss_is_a_source_when_its_family_is_not_refused(self) -> None:
        assert CandidateFactory.file_exfil_candidate(
            [Build.miss()],
            train_dataset_digest="sha256:aa",
            manifests=Build.manifests("dev"),
            refused_digests=frozenset({"someone-else"}),
        )

    def test_with_no_refused_digests_nothing_changes(self) -> None:
        assert CandidateFactory.file_exfil_candidate(
            [Build.miss()], train_dataset_digest="sha256:aa", manifests=Build.manifests("dev")
        )
