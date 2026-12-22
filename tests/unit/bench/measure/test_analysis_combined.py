"""The measurement service's dry run: static scan outcomes combined with stub analysis verdicts on invented units."""

from __future__ import annotations

import sys

import pytest

from support import ROOT as REPO

sys.path.insert(0, str(REPO))

from bench.tools.analysis_combined import CombinedRun, Unit, VerdictSource


class Scaffold:
    """Ten invented malicious units and ten invented legitimate ones, with the static scan's outcome for each."""

    @staticmethod
    def units() -> list[Unit]:
        malicious = [
            Unit(f"mal-{i}", "malicious", static_blocked=i < 6, content_blocked=i < 4)
            for i in range(10)
        ]
        legit = [
            Unit(f"leg-{i}", "legit", static_blocked=i == 0, content_blocked=i == 0)
            for i in range(10)
        ]
        return malicious + legit

    @staticmethod
    def stub() -> VerdictSource:
        return VerdictSource(
            {
                "mal-6": "malicious",  # a static miss the analysis catches
                "mal-7": "suspicious",  # held for review, never a block
                "mal-8": "incomplete",  # changes nothing
                "mal-0": "incomplete",  # never clears a static block
                "leg-3": "malicious",  # a legitimate release the analysis would block: counted against it
                "leg-4": "suspicious",
            }
        )

    @staticmethod
    def report() -> dict:
        return CombinedRun.report(
            CombinedRun.with_verdicts(Scaffold.units(), Scaffold.stub()), name="dry-run"
        )


class TestTheDryRun:
    def test_each_side_is_counted_on_the_malicious_units(self) -> None:
        mal = Scaffold.report()["malicious"]
        assert mal["n"] == 10
        assert (mal["content"]["k"], mal["static"]["k"], mal["combined"]["k"]) == (4, 6, 7)
        assert (
            mal["added_by_analysis"] == 1
            and mal["held_for_review"] == 1
            and mal["with_a_verdict"] == 4
        )

    def test_the_legitimate_side_counts_what_analysis_would_block(self) -> None:
        legit = Scaffold.report()["legit"]
        assert (legit["static"]["k"], legit["combined"]["k"]) == (1, 2)
        assert legit["added_by_analysis"] == 1 and legit["held_for_review"] == 1

    def test_rates_carry_their_wilson_interval(self) -> None:
        combined = Scaffold.report()["malicious"]["combined"]
        assert combined["rate"] == 0.7
        low, high = combined["interval"]
        assert low < 0.7 < high and (low, high) == CombinedRun.interval(7, 10)

    def test_the_report_names_no_unit(self) -> None:
        text = repr(Scaffold.report())
        assert "mal-" not in text and "leg-" not in text
        assert len(Scaffold.report()["list_sha256"]) == 64


class TestAVerdictOnlyAdds:
    def test_an_incomplete_verdict_never_clears_a_static_block(self) -> None:
        unit = Unit(
            "x", "malicious", static_blocked=True, content_blocked=True, analysis="incomplete"
        )
        assert CombinedRun.outcome(unit)["combined"] is True

    def test_a_suspicious_verdict_holds_and_does_not_block(self) -> None:
        unit = Unit(
            "x", "malicious", static_blocked=False, content_blocked=False, analysis="suspicious"
        )
        assert CombinedRun.outcome(unit) == {
            "content": False,
            "static": False,
            "combined": False,
            "held": True,
        }

    def test_there_is_no_clean_verdict(self) -> None:
        with pytest.raises(ValueError):
            CombinedRun.outcome(Unit("x", "malicious", False, False, analysis="clean"))


class TestTheSetIsChecked:
    def test_a_unit_twice_is_refused(self) -> None:
        unit = Unit("x", "legit", False, False)
        with pytest.raises(ValueError):
            CombinedRun.report([unit, unit], name="dup")

    def test_a_content_block_must_be_a_static_block(self) -> None:
        with pytest.raises(ValueError):
            CombinedRun.outcome(Unit("x", "legit", static_blocked=False, content_blocked=True))


class TestTheIntervalNeverClaimsMoreThanTheData:
    @staticmethod
    def exact(k: int, n: int) -> tuple[float, float]:
        p, z = k / n, CombinedRun.Z
        centre = p + z * z / (2 * n)
        spread = z * ((p * (1 - p) + z * z / (4 * n)) / n) ** 0.5
        denominator = 1 + z * z / n
        return (centre - spread) / denominator, (centre + spread) / denominator

    def test_an_empty_side_is_the_whole_range_not_a_certain_zero(self):
        assert CombinedRun.interval(0, 0) == (0.0, 1.0)

    @pytest.mark.parametrize(
        "k, n", [(0, 1000), (1, 1000), (5, 997), (3, 600), (499, 500), (17, 4321)]
    )
    def test_each_bound_is_rounded_outward(self, k, n):
        low, high = CombinedRun.interval(k, n)
        exact_low, exact_high = self.exact(k, n)
        assert low <= exact_low and high >= exact_high
        assert exact_low - low < 1e-4 and high - exact_high < 1e-4
