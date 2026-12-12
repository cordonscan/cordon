"""Benign evidence only from established packages, on the learning loop's generator path (LL-11, SI-O2).

A legit release informs the distiller, the sibling search and the rescore only when its label came from an established package's own
registry record (`bench.model.established.Established`: first published at least 90 days before the run, or on a list the scanner
ships). A fresh upload offered as benign evidence is refused with the reason, and so are a package whose first publication is not
recorded, and a label that came from an appeal alone, an allowlist or an upload. Every refusal is counted under its reason; none is
dropped silently. Fact vectors only: no package and no sample is read."""

from __future__ import annotations

import sys
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from support import ROOT as REPO

sys.path.insert(0, str(REPO))

from bench.cdi.distill import Distiller, Unit
from bench.cdi.leakage import Leakage
from bench.model.established import Established

from cordon_scanner.intel.registries.popular import PackageIntel

NOW = datetime(2026, 12, 11, 12, 0, tzinfo=UTC)
OLD = "2020-01-01T00:00:00Z"
FACTS = {"files": [{"key": "0" * 16, "reached": True, "places": ["install_entry"], "capabilities": ["read_file"]}],
         "package": {"rules": {}, "hooks": []}}  # fmt: skip


class Kit:
    @staticmethod
    def legit(key: str = "l0", **kw) -> Unit:
        return replace(
            Unit(key, "legit", "", "npm", "s0", "train", FACTS, first_published=OLD), **kw
        )

    @staticmethod
    def iso(moment: datetime) -> str:
        return moment.isoformat().replace("+00:00", "Z")


class TestAFreshUploadIsNotBenignEvidence:
    def test_a_fresh_upload_offered_as_benign_evidence_is_refused_with_the_reason(self):
        fresh = Kit.legit("fresh", first_published=Kit.iso(NOW - timedelta(days=1)))
        kept, refused = Leakage.admit([Kit.legit("old"), fresh], now=NOW)
        assert [u.key for u in kept] == ["old"]
        assert refused == {"legit_not_established": 1}

    def test_the_distiller_counts_it_among_its_refusals_and_never_in_its_legit_side(self):
        fresh = [
            Kit.legit(f"fresh-{i}", first_published=Kit.iso(datetime.now(UTC))) for i in range(3)
        ]
        result = Distiller().distill([Kit.legit(f"old-{i}") for i in range(5)] + fresh)
        assert result.refused.get("legit_not_established") == 3

    def test_one_day_short_of_established_is_refused_and_the_day_it_is_established_is_kept(self):
        short = Kit.legit(first_published=Kit.iso(NOW - timedelta(days=Established.MIN_DAYS - 1)))
        just = Kit.legit(first_published=Kit.iso(NOW - timedelta(days=Established.MIN_DAYS)))
        assert Leakage.benign_reasons(short, NOW) == ("legit_not_established",)
        assert Leakage.benign_reasons(just, NOW) == ()

    def test_a_package_whose_first_publication_is_not_recorded_is_not_read_as_old(self):
        assert Leakage.benign_reasons(Kit.legit(first_published=None), NOW) == (
            "legit_not_established",
        )
        assert Leakage.benign_reasons(Kit.legit(first_published="not a date"), NOW) == (
            "legit_not_established",
        )

    def test_a_name_on_a_list_the_scanner_ships_is_established_without_a_date(self):
        popular = sorted(PackageIntel.POPULAR_PACKAGES["npm"])[0]
        assert Leakage.benign_reasons(Kit.legit(name=popular, first_published=None), NOW) == ()


class TestALabelFromAnywhereButTheRegistryIsNotBenignEvidence:
    @pytest.mark.parametrize("source", ["appeal", "allowlist", "upload"])
    def test_an_appeal_an_allowlist_or_an_upload_is_refused_under_its_own_name(self, source):
        unit = Kit.legit(benign_from=source)
        kept, refused = Leakage.admit([unit], now=NOW)
        assert kept == [] and refused == {f"legit_from_{source}": 1}

    def test_an_unknown_source_is_refused_without_repeating_what_it_said(self):
        kept, refused = Leakage.admit([Kit.legit(benign_from="trust me")], now=NOW)
        assert kept == [] and refused == {"legit_from_unknown": 1}

    def test_an_established_package_on_its_own_registry_record_is_kept(self):
        kept, refused = Leakage.admit([Kit.legit()], now=NOW)
        assert len(kept) == 1 and not refused


class TestOnlyLegitReleasesPassTheBenignGate:
    def test_a_malicious_release_is_gated_on_its_tier_and_split_not_on_its_age(self):
        mal = Unit("m0", "mal", "fam", "npm", "s0", "train", FACTS)
        kept, refused = Leakage.admit([mal], now=NOW)
        assert kept == [mal] and not refused

    def test_a_legit_release_in_a_sealed_split_is_refused_for_both_reasons(self):
        kept, refused = Leakage.admit([Kit.legit(split="sealed", benign_from="appeal")], now=NOW)
        assert kept == [] and refused == {"split_sealed": 1, "legit_from_appeal": 1}
