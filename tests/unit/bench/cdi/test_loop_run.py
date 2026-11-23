"""The loop's run applies the leak guards and the strata where it is driven: a sealed member and its renamed dev sibling give no
candidate, a young malicious release is judged against young legitimate controls, and a stratum with too few controls is named.

On fact vectors only: no package and no sample is read; every record below is hand-made."""

from __future__ import annotations

import sys
from typing import Any

import pytest
from test_census import Kit as CensusKit
from test_distill import FactsKit

from support import ROOT as REPO

sys.path.insert(0, str(REPO))

from bench.cdi.candidate import FactoryRejection
from bench.cdi.census import COUNTED_ONLY, FAMILY_HELD
from bench.cdi.distill import Distiller
from bench.cdi.loop_run import LoopRun
from bench.cdi.test_cdi_skeleton import Build

PARAMS = {"min_families": 3, "budget": 0.5, "alpha": 0.5}
PLANTED = FactsKit.facts(
    [(True, ["install_entry"], ["read_file"]), (False, [], ["spawn", "egress"])]
)


class Window:
    @staticmethod
    def malicious(
        name: str,
        *,
        split: str = "train",
        content: str | None = None,
        age: float = 400,
        earlier: int = 50,
        digest: str | None = None,
        facts: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return {
            "key": name,
            "label": "mal",
            "tier": "confirmed",
            "ecosystem": "npm",
            "split": split,
            "digest": digest or f"d-{name}",
            "content": content if content is not None else f"c-{name}",
            "campaign": "",
            "age_days": age,
            "publisher_releases": earlier,
            "facts": facts or PLANTED,
        }

    @staticmethod
    def legit(
        n: int, *, split: str = "train", age: float = 400, earlier: int = 50
    ) -> list[dict[str, Any]]:
        ordinary = FactsKit.legit(n, split=split)
        return [
            {
                "key": f"{split}-legit-{age}-{earlier}-{i}",
                "label": "legit",
                "tier": None,
                "ecosystem": "npm",
                "split": split,
                "digest": f"dl-{split}-{age}-{i}",
                "content": "",
                "campaign": "",
                "age_days": age,
                "publisher_releases": earlier,
                "facts": ordinary[i].facts,
            }
            for i in range(n)
        ]

    @classmethod
    def confirming(cls) -> list[dict[str, Any]]:
        """The rows the distiller re-measures a chosen predicate on: more releases of an existing family and legitimate releases, split confirm."""
        return [
            *[cls.malicious(f"cf-{j}", split="confirm", content="c-a") for j in range(2)],
            *cls.legit(12, split="confirm"),
        ]

    @classmethod
    def two_clean_families(cls) -> list[dict[str, Any]]:
        return [cls.malicious(f"{f}-{j}", content=f"c-{f}") for f in ("a", "b") for j in range(2)]

    @classmethod
    def with_a_sealed_member_and_its_renamed_sibling(cls) -> list[dict[str, Any]]:
        """Two clean families, a third that exists in train only as a renamed copy of a sealed release, and the rest."""
        third = [
            cls.malicious("sealed-1", split="sealed", content="shared"),
            cls.malicious("renamed-1", split="train", content="shared"),
            cls.malicious("renamed-2", split="train", content="shared"),
        ]
        return [*cls.two_clean_families(), *third, *cls.legit(30), *cls.confirming()]


class TestASealedMemberAndItsRenamedSiblingGiveNoCandidate:
    def test_without_the_guard_the_renamed_sibling_would_make_the_third_family(self) -> None:
        records = Window.with_a_sealed_member_and_its_renamed_sibling()
        run = Distiller(**PARAMS).distill(LoopRun.units(records))
        assert run.candidate is not None, run.refused

    def test_the_loops_run_refuses_that_family_whole_and_makes_no_candidate(self) -> None:
        run, record = LoopRun.distill(
            Window.with_a_sealed_member_and_its_renamed_sibling(), **PARAMS
        )
        assert (
            run.candidate is None
            and record["refused_families"] == 1
            and record["refused_releases"] == 3
        )
        assert record["promotable"] is False

    def test_a_family_that_is_clean_throughout_still_makes_the_third_family(self) -> None:
        third = [Window.malicious(f"c-{j}", content="c-third") for j in range(2)]
        records = [*Window.two_clean_families(), *third, *Window.legit(30), *Window.confirming()]
        run, record = LoopRun.distill(records, minimum_controls=1, **PARAMS)
        assert run.candidate is not None and record["refused_families"] == 0

    def test_the_census_counts_the_renamed_sibling_and_routes_it_nowhere(self) -> None:
        facts = CensusKit.separable()
        records = [
            Window.malicious("sealed-1", split="sealed", content="shared", facts=facts),
            Window.malicious("renamed-1", content="shared", facts=facts),
            Window.malicious("a-0", facts=facts),
        ]
        report = LoopRun.census("w1", records, CensusKit.legit())
        by_key = {v.key: v for v in report.verdicts}
        assert FAMILY_HELD in by_key["renamed-1"].held and by_key["renamed-1"].route == COUNTED_ONLY
        assert by_key["a-0"].eligible is True

    def test_the_factory_refuses_a_miss_of_the_renamed_sibling(self) -> None:
        records = [
            Window.malicious("renamed-1", content="shared", digest="abc123"),
            Window.malicious("sealed-1", split="sealed", content="shared"),
        ]
        with pytest.raises(FactoryRejection, match="its family has a member outside train and dev"):
            LoopRun.factory(records, [Build.miss()], "sha256:aa", Build.manifests("dev"))

    def test_the_factory_takes_a_miss_whose_family_is_clean(self) -> None:
        records = [
            Window.malicious("clean-1", content="own", digest="abc123"),
            Window.malicious("other", content="elsewhere"),
        ]
        assert LoopRun.factory(records, [Build.miss()], "sha256:aa", Build.manifests("dev"))


class TestStrataAndTheirControls:
    def test_each_release_is_in_the_stratum_of_its_age_and_its_publishers_history(self) -> None:
        records = [
            Window.malicious("young", age=5, earlier=0),
            Window.malicious("old"),
            *Window.legit(2, age=5, earlier=0),
        ]
        by_key = {u.key: u.stratum for u in LoopRun.units(records)}
        assert by_key["young"] == "npm:new:first" and by_key["old"] == "npm:old:established"

    def test_a_young_malicious_release_is_matched_only_with_young_legitimate_controls(self) -> None:
        records = [
            Window.malicious("young", age=5, earlier=0),
            *Window.legit(4, age=5, earlier=0),
            *Window.legit(500, age=900, earlier=80),
        ]
        have, short = LoopRun.controls(records, minimum=3)
        assert have == {"npm:new:first": 4} and short == []

    def test_a_stratum_with_too_few_controls_is_named_in_the_runs_record_and_the_run_is_not_promotable(
        self,
    ) -> None:
        records = [
            *Window.two_clean_families(),
            Window.malicious("young", age=5, earlier=0),
            *Window.legit(40),
        ]
        for extra in range(2):
            records.append(Window.malicious(f"young-{extra}", age=5, earlier=0))
        _, record = LoopRun.distill(records, minimum_controls=10, **PARAMS)
        assert record["strata_short"] == ["npm:new:first"]
        assert record["strata_controls"]["npm:new:first"] == 0 and record["promotable"] is False

    def test_the_run_record_holds_counts_and_stratum_labels_only(self) -> None:
        _, record = LoopRun.distill(Window.with_a_sealed_member_and_its_renamed_sibling(), **PARAMS)
        text = str(record)
        assert "renamed" not in text and "sealed-1" not in text and "d-" not in text
        assert set(record) == {
            "refused_families",
            "refused_releases",
            "strata_controls",
            "strata_short",
            "promotable",
        }
