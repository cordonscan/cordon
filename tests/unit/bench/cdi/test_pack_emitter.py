"""A pack the loop emits explains itself with the numbers the distiller measured, under ids the scanner accepts."""

from __future__ import annotations

import re
import sys
from datetime import date, timedelta

import pytest

from support import ROOT as REPO

sys.path.insert(0, str(REPO))

from bench.cdi.distill import PACK_LIFETIME_DAYS, Distiller, PackExpiryMissing, PackRenderer
from test_pack_probing import Evasion

from cordon_scanner.foundation.formats.restricted_yaml import RestrictedYamlParser

SIGNED = date(2026, 11, 23)


class Emitted:
    @staticmethod
    def candidate() -> dict:
        found = Distiller().distill(Evasion.first_window()).candidate
        assert found is not None
        return found

    @classmethod
    def header(cls, signed_on: date, rule_id: str = "LEARNED.NPM.7") -> dict:
        text = PackRenderer.render(cls.candidate(), rule_id, signed_on=signed_on)
        return RestrictedYamlParser._load_yaml_subset(text, source="emitted pack")["pack"]

    @classmethod
    def rule(cls, batch: str | None = "batch-one", rule_id: str = "LEARNED.NPM.7") -> dict:
        return RestrictedYamlParser._load_yaml_subset(
            PackRenderer.render(cls.candidate(), rule_id, batch=batch, signed_on=SIGNED),
            source="emitted pack",
        )["rules"][0]


class TestTheLearnedBlock:
    def test_it_has_the_four_keys_the_scanner_requires_and_the_count_it_was_measured_on(
        self,
    ) -> None:
        assert set(Emitted.rule()["learned"]) == {
            "families",
            "legit_rate",
            "interval",
            "batch",
            "n",
        }
        assert Emitted.rule()["learned"]["n"] == Emitted.candidate()["confirm"]["legit_n"]

    def test_families_is_the_number_the_rule_was_learned_from(self) -> None:
        block = Emitted.rule()["learned"]
        assert block["families"] == Emitted.candidate()["train"]["families"] == 4 and isinstance(
            block["families"], int
        )

    def test_the_rate_lies_inside_its_interval_inside_zero_and_one(self) -> None:
        block = Emitted.rule()["learned"]
        low, high = block["interval"]
        assert 0 <= low <= block["legit_rate"] <= high <= 1 and low == 0

    def test_the_rate_is_the_observed_one_and_the_upper_bound_is_the_confirm_bound(self) -> None:
        confirm = Emitted.candidate()["confirm"]
        block = Emitted.rule()["learned"]
        assert block["legit_rate"] == round(confirm["legit_fires"] / confirm["legit_n"], 6)
        assert block["interval"][1] == max(confirm["legit_upper"], block["legit_rate"])

    def test_the_batch_is_the_label_given(self) -> None:
        assert Emitted.rule(batch="window:2026-w47")["learned"]["batch"] == "window:2026-w47"

    @pytest.mark.parametrize("batch", ["", "a b", "x" * 65, "ü", "a/b"])
    def test_a_batch_the_scanner_would_refuse_is_not_written(self, batch: str) -> None:
        with pytest.raises(ValueError, match="batch label"):
            PackRenderer.render(Emitted.candidate(), "LEARNED.NPM.7", batch=batch, signed_on=SIGNED)

    def test_without_a_batch_there_is_no_block(self) -> None:
        assert "learned" not in Emitted.rule(batch=None)

    def test_a_candidate_with_no_confirm_count_cannot_state_its_rate(self) -> None:
        candidate = Emitted.candidate()
        candidate["confirm"] = {"families": 1, "legit_upper": 0.001}
        with pytest.raises(ValueError, match="confirm legit count"):
            PackRenderer.render(candidate, "LEARNED.NPM.7", batch="b", signed_on=SIGNED)


class TestTheIds:
    @pytest.mark.parametrize(
        "rule_id", ["LEARNED.NPM.1", "LEARNED.MCP.123456", "LEARNED.SKILL_X.7"]
    )
    def test_an_area_and_a_number_are_accepted(self, rule_id: str) -> None:
        assert Emitted.rule(rule_id=rule_id)["id"] == rule_id

    @pytest.mark.parametrize(
        "rule_id",
        [
            "SUSPECT.NPM.1",
            "LEARNED.NPM",
            "LEARNED.npm.1",
            "LEARNED.NPM.INSTALL.001",
            "LEARNED.NPM.x",
        ],
    )
    def test_any_other_shape_is_refused(self, rule_id: str) -> None:
        with pytest.raises(ValueError, match="LEARNED"):
            PackRenderer.render(Emitted.candidate(), rule_id, signed_on=SIGNED)


class TestEveryPackCarriesItsExpiry:
    def test_the_header_names_the_day_the_pack_stops_being_valid_a_fixed_window_after_it_is_signed(
        self,
    ) -> None:
        header = Emitted.header(signed_on=SIGNED)
        assert (
            str(header["expires"]) == (SIGNED + timedelta(days=PACK_LIFETIME_DAYS)).isoformat()
            and PACK_LIFETIME_DAYS == 90
        )

    def test_the_window_is_counted_from_the_signing_day_not_from_today(self) -> None:
        later = date(2027, 3, 1)
        header = Emitted.header(signed_on=later)
        assert str(header["expires"]) == "2027-05-30"

    def test_the_renderer_refuses_to_emit_without_a_signing_day(self) -> None:
        with pytest.raises(TypeError):
            PackRenderer.render(Emitted.candidate(), "LEARNED.NPM.7")  # type: ignore[call-arg]

    def test_a_pack_with_an_expiry_passes_the_renderers_own_check(self) -> None:
        text = PackRenderer.render(Emitted.candidate(), "LEARNED.NPM.7", signed_on=SIGNED)
        assert PackRenderer.check(text, SIGNED) == SIGNED + timedelta(days=PACK_LIFETIME_DAYS)

    def test_a_pack_without_an_expiry_is_refused_by_the_renderers_own_check(self) -> None:
        text = re.sub(
            r", expires: [0-9-]+",
            "",
            PackRenderer.render(Emitted.candidate(), "LEARNED.NPM.7", signed_on=SIGNED),
        )
        with pytest.raises(PackExpiryMissing, match="no valid `expires` date"):
            PackRenderer.check(text)

    @pytest.mark.parametrize("value", ["soon", "2026-13-45", "''", "12", "null"])
    def test_an_expiry_that_is_not_a_date_is_refused(self, value: str) -> None:
        text = re.sub(
            r"expires: [0-9-]+",
            f"expires: {value}",
            PackRenderer.render(Emitted.candidate(), "LEARNED.NPM.7", signed_on=SIGNED),
        )
        with pytest.raises(PackExpiryMissing):
            PackRenderer.check(text)

    def test_an_expiry_on_or_before_the_signing_day_is_refused(self) -> None:
        text = PackRenderer.render(Emitted.candidate(), "LEARNED.NPM.7", signed_on=SIGNED)
        for day in (SIGNED, SIGNED - timedelta(days=1)):
            stale = re.sub(r"expires: [0-9-]+", f"expires: {day.isoformat()}", text)
            with pytest.raises(PackExpiryMissing, match="on or before"):
                PackRenderer.check(stale, SIGNED)

    def test_a_pack_with_no_header_is_refused(self) -> None:
        with pytest.raises(PackExpiryMissing):
            PackRenderer.check("rules: []\n")
