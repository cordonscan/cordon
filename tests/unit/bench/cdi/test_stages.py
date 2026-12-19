"""A candidate that would block 5% of legitimate packages is stopped at the first stage it reaches; a sound one passes them all."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import ClassVar

import pytest
from bench.cdi.stages import Stages


class Rates:
    SOUND: ClassVar[dict[str, tuple[int, int]]] = {
        "pretest": (0, 4000),
        "gate": (3, 4000),
        "shadow": (2, 1000),
        "rollback": (1, 1000),
    }

    @staticmethod
    def with_(stage: str, blocked: int, units: int) -> dict[str, tuple[int, int]]:
        return {**Rates.SOUND, stage: (blocked, units)}


class Drills:
    NOW: ClassVar[datetime] = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)

    @staticmethod
    def fresh(days_ago: int = 1, applied: float = 120.0) -> dict[str, object]:
        return {
            "at": (Drills.NOW - timedelta(days=days_ago)).isoformat(),
            "applied_seconds": applied,
        }


class TestTheFirstStageThatSeesIt:
    def test_a_candidate_that_blocks_five_percent_is_stopped_at_the_pretest(self) -> None:
        record = Stages.run(Rates.with_("pretest", 200, 4000))
        assert record["stopped_at"] == "pretest" and record["passed"] == []

    def test_a_clean_run_over_few_units_is_stopped_because_its_upper_bound_is_over_the_limit(
        self,
    ) -> None:
        record = Stages.run(Rates.with_("pretest", 0, 300))
        assert record["stopped_at"] == "pretest" and "upper bound" in record["reason"]

    def test_the_same_clean_run_over_many_units_passes_the_pretest(self) -> None:
        assert Stages.run(Rates.with_("pretest", 0, 4000))["passed"][:1] == ["pretest"]

    def test_even_if_every_later_stage_would_also_stop_it_the_first_one_is_named(self) -> None:
        worst = dict.fromkeys(Stages.ORDER, (50, 1000))
        assert Stages.run(worst)["stopped_at"] == "pretest"

    def test_a_candidate_the_pretest_cannot_see_is_stopped_at_the_gate(self) -> None:
        record = Stages.run({"gate": (50, 1000), "shadow": (50, 1000)})
        assert (record["stopped_at"], record["passed"]) == ("gate", [])

    def test_a_candidate_that_passes_to_the_shadow_run_is_stopped_there(self) -> None:
        record = Stages.run(Rates.with_("shadow", 50, 1000))
        assert (record["stopped_at"], record["passed"]) == ("shadow", ["pretest", "gate"])

    def test_the_devices_rollback_is_the_last_stage_that_measures_a_rate(self) -> None:
        record = Stages.run(Rates.with_("rollback", 30, 1000), Drills.fresh(), Drills.NOW)
        assert (record["stopped_at"], record["passed"]) == (
            "rollback",
            ["pretest", "gate", "shadow"],
        )

    def test_a_sound_candidate_with_a_fresh_fast_drill_passes_every_stage(self) -> None:
        assert Stages.run(Rates.SOUND, Drills.fresh(), Drills.NOW) == {
            "stopped_at": None,
            "passed": list(Stages.ORDER),
            "reason": "",
        }

    @pytest.mark.parametrize("stage", [s for s in Stages.ORDER if s != "drill"])
    def test_a_stage_with_no_units_is_no_evidence_and_stops_the_candidate(self, stage: str) -> None:
        assert Stages.run({stage: (0, 0)}, Drills.fresh(), Drills.NOW)["stopped_at"] == stage


class TestTheDrillIsAStageInThePath:
    def test_the_drill_is_the_last_stage(self) -> None:
        assert Stages.ORDER[-1] == "drill"

    def test_a_candidate_with_no_drill_on_record_is_stopped_at_the_drill(self) -> None:
        record = Stages.run(Rates.SOUND, None, Drills.NOW)
        assert (record["stopped_at"], record["passed"]) == (
            "drill",
            ["pretest", "gate", "shadow", "rollback"],
        )
        assert "no kill-switch drill" in record["reason"]

    def test_a_drill_older_than_the_limit_stops_it(self) -> None:
        old = Drills.fresh(days_ago=Stages.DRILL_MAX_AGE.days + 1)
        record = Stages.run(Rates.SOUND, old, Drills.NOW)
        assert record["stopped_at"] == "drill" and "days old" in record["reason"]

    def test_a_drill_applied_slower_than_the_limit_stops_it(self) -> None:
        slow = Drills.fresh(applied=Stages.DRILL_MAX_APPLY.total_seconds() + 1)
        record = Stages.run(Rates.SOUND, slow, Drills.NOW)
        assert record["stopped_at"] == "drill" and "took" in record["reason"]

    def test_a_drill_exactly_at_both_limits_passes(self) -> None:
        edge = Drills.fresh(
            days_ago=Stages.DRILL_MAX_AGE.days, applied=Stages.DRILL_MAX_APPLY.total_seconds()
        )
        assert Stages.run(Rates.SOUND, edge, Drills.NOW)["stopped_at"] is None

    @pytest.mark.parametrize(
        "record",
        [{}, {"at": "yesterday", "applied_seconds": 5}, {"at": "2026-12-01T00:00:00+00:00"}],
    )
    def test_a_drill_record_that_cannot_be_read_stops_it(self, record: dict) -> None:
        assert Stages.run(Rates.SOUND, record, Drills.NOW)["stopped_at"] == "drill"

    def test_an_earlier_stage_that_stops_it_is_named_first_even_with_no_drill(self) -> None:
        record = Stages.run(Rates.with_("gate", 50, 1000), None, Drills.NOW)
        assert record["stopped_at"] == "gate"
