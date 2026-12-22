"""Age and publisher history stratify, and are never terms: a predicate on "younger than 30 days" is refused, and a release
is judged against legitimate releases of its own stratum."""

from __future__ import annotations

import sys

import pytest

from support import ROOT as REPO

sys.path.insert(0, str(REPO))

from bench.cdi.age import UNKNOWN, Strata
from bench.cdi.distill import Terms

from cordon_scanner.rules.fact_terms import FactTerms


class TestAgeIsNeverATerm:
    @pytest.mark.parametrize("kind", ["age", "publisher"])
    def test_a_predicate_on_age_or_publisher_is_refused_by_the_distiller(self, kind: str) -> None:
        with pytest.raises(ValueError, match="refused term kind"):
            Terms.check((kind, "younger-than-30-days"))

    def test_a_package_term_that_says_younger_than_30_days_is_refused_by_the_scanners_parser(
        self,
    ) -> None:
        with pytest.raises(ValueError, match="age and publisher only stratify"):
            FactTerms.of_spec({"age": "younger-than-30-days"})

    def test_the_strata_say_what_they_are_for_and_are_not_a_term_kind(self) -> None:
        assert {"age", "publisher"} <= FactTerms.REFUSED
        assert Strata.assign("npm", 3, 0).split(":")[0] == "npm"


class TestTheBands:
    @pytest.mark.parametrize(
        ("days", "band"),
        [
            (0, "under-30d"),
            (29.99, "under-30d"),
            (30, "30d-1y"),
            (364.9, "30d-1y"),
            (365, "1y-3y"),
            (4000, "3y-plus"),
        ],
    )
    def test_the_age_bands_change_exactly_at_thirty_days_and_a_year(
        self, days: float, band: str
    ) -> None:
        assert Strata.age_band(days) == band

    @pytest.mark.parametrize(
        ("earlier", "band"),
        [(0, "first"), (1, "few"), (9, "few"), (10, "established"), (500, "established")],
    )
    def test_the_publisher_bands_change_exactly_at_none_and_ten(
        self, earlier: int, band: str
    ) -> None:
        assert Strata.publisher_band(earlier) == band

    def test_an_age_or_history_nobody_recorded_is_its_own_band_never_old_or_established(
        self,
    ) -> None:
        assert Strata.age_band(None) == "age-unknown" and Strata.publisher_band(None) == UNKNOWN
        assert Strata.age_band(-1) == "age-unknown" and Strata.publisher_band(-3) == UNKNOWN

    def test_a_release_is_in_the_stratum_of_its_ecosystem_age_and_publisher(self) -> None:
        assert Strata.assign("pypi", 12, 0) == "pypi:under-30d:first"
        assert Strata.assign("npm", 800, 40) == "npm:1y-3y:established"
        assert Strata.assign("npm", None, None) == "npm:age-unknown:unknown"

    def test_a_record_with_missing_fields_still_gets_a_stratum(self) -> None:
        assert (
            Strata.of_record({"ecosystem": "npm", "age_days": 5, "publisher_releases": 2})
            == "npm:under-30d:few"
        )
        assert Strata.of_record({"ecosystem": "npm"}) == "npm:age-unknown:unknown"
        assert Strata.of_record({}) == "unknown:age-unknown:unknown"
        assert (
            Strata.of_record({"ecosystem": "npm", "age_days": "soon"}) == "npm:age-unknown:unknown"
        )


class TestAgeMatchedControls:
    def test_each_malicious_stratum_is_counted_against_the_legitimate_releases_of_that_stratum_only(
        self,
    ) -> None:
        malware = ["npm:new:first", "npm:new:first", "npm:old:established"]
        legit = ["npm:new:first"] * 3 + ["npm:old:established"] * 50 + ["pypi:new:first"] * 9
        have, short = Strata.controls(malware, legit)
        assert have == {"npm:new:first": 3, "npm:old:established": 50} and short == []

    def test_a_stratum_with_too_few_controls_is_named_short_so_the_worst_stratum_bound_is_not_vacuous(
        self,
    ) -> None:
        malware = ["npm:new:first", "npm:old:established"]
        legit = ["npm:new:first"] * 2 + ["npm:old:established"] * 700
        have, short = Strata.controls(malware, legit, minimum=100)
        assert have["npm:new:first"] == 2 and short == ["npm:new:first"]

    def test_a_malicious_stratum_with_no_legitimate_release_at_all_is_short(self) -> None:
        have, short = Strata.controls(["cargo:new:first"], ["npm:old:established"])
        assert have == {"cargo:new:first": 0} and short == ["cargo:new:first"]

    def test_a_young_malicious_release_is_never_matched_with_old_legitimate_ones(self) -> None:
        have, _ = Strata.controls(["npm:new:first"], ["npm:old:established"] * 5000)
        assert have["npm:new:first"] == 0
