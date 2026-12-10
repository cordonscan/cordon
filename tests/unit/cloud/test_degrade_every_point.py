"""What the degrade table does at EVERY enforcement point, not three kinds of them: an expired bundle, stale intelligence and an
incomplete analysis.

Each case asks `LocalRuntime` (the device's decision function over its held bundle) at each of the seven points, in production, CI and a
developer's machine. Production blocks with the exact reasons the shortfall and the policy's default give; CI and developers apply the
degrade table's warn and allow. The same cases at the three kinds of point are in test_degrade_modes.py."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest

from cordon_scanner.decide.decision.evidence import EvidenceSet, GapFact
from cordon_scanner.decide.points import PointRuntime
from kits.bundle_kit import T0, Things
from unit.cloud.test_degrade_modes import World

POINTS = PointRuntime.POINTS
ENVIRONMENTS = {"production": "BLOCK", "ci": "ALLOW", "dev": "ALLOW"}


class TestAnExpiredBundleAtEveryPoint:
    @pytest.mark.parametrize("point", POINTS)
    @pytest.mark.parametrize(("environment", "state"), ENVIRONMENTS.items())
    def test_production_blocks_with_r202_and_the_default_and_ci_and_dev_warn(
        self, tmp_path: Path, point: str, environment: str, state: str
    ) -> None:
        runtime = World.runtime(tmp_path, lifetime=timedelta(hours=2))
        answer = World.ask(
            runtime, (point, environment), Things.artifacts(1)[0], T0 + timedelta(hours=3)
        )
        assert answer.decision.state == state, (point, environment)
        assert answer.decision.reason_codes == ("R202", "R903"), (point, environment)
        assert bool(answer.decision.relaxations) == (environment != "production")

    @pytest.mark.parametrize("point", POINTS)
    def test_a_bundle_still_valid_is_not_r202(self, tmp_path: Path, point: str) -> None:
        runtime = World.runtime(tmp_path, lifetime=timedelta(hours=2))
        answer = World.ask(
            runtime, (point, "production"), Things.artifacts(1)[0], T0 + timedelta(hours=1)
        )
        assert "R202" not in answer.decision.reason_codes


class TestStaleIntelligenceAtEveryPoint:
    @pytest.mark.parametrize("point", POINTS)
    @pytest.mark.parametrize(("environment", "state"), ENVIRONMENTS.items())
    def test_a_new_digest_blocks_in_production_and_warns_elsewhere(
        self, tmp_path: Path, point: str, environment: str, state: str
    ) -> None:
        runtime = World.runtime(tmp_path, max_intel_age=3600)
        answer = World.ask(
            runtime, (point, environment), Things.artifacts(1)[0], T0 + timedelta(hours=3)
        )
        assert answer.decision.state == state, (point, environment)
        assert answer.decision.reason_codes == ("R201", "R903"), (point, environment)

    @pytest.mark.parametrize("point", POINTS)
    def test_fresh_intelligence_is_not_r201(self, tmp_path: Path, point: str) -> None:
        runtime = World.runtime(tmp_path, max_intel_age=3600)
        answer = World.ask(
            runtime, (point, "production"), Things.artifacts(1)[0], T0 + timedelta(minutes=10)
        )
        assert "R201" not in answer.decision.reason_codes


class TestAnIncompleteScanAtEveryPoint:
    GAP = GapFact(rule_id="SUSPECT.PACKAGE.UNPARSEABLE.001", path="lib/index.js")

    @pytest.mark.parametrize("point", POINTS)
    def test_it_blocks_and_names_the_part_that_was_not_read(
        self, tmp_path: Path, point: str
    ) -> None:
        runtime = World.runtime(tmp_path)
        answer = World.ask(
            runtime,
            (point, "production"),
            Things.artifacts(1)[0],
            T0 + timedelta(minutes=5),
            EvidenceSet(gaps=(self.GAP,)),
        )
        assert answer.decision.state == "BLOCK" and "R204" in answer.decision.reason_codes, point
        text = " ".join(reason.text for reason in answer.decision.explanation.reasons)
        assert "SUSPECT.PACKAGE.UNPARSEABLE.001" in text and "lib/index.js" in text, point

    @pytest.mark.parametrize("point", POINTS)
    def test_a_scan_that_did_not_complete_blocks_with_r204(
        self, tmp_path: Path, point: str
    ) -> None:
        runtime = World.runtime(tmp_path)
        answer = World.ask(
            runtime,
            (point, "production"),
            Things.artifacts(1)[0],
            T0 + timedelta(minutes=5),
            EvidenceSet(complete=False),
        )
        assert answer.decision.state == "BLOCK" and "R204" in answer.decision.reason_codes, point

    @pytest.mark.parametrize("point", POINTS)
    def test_a_complete_scan_with_no_gap_is_not_r204(self, tmp_path: Path, point: str) -> None:
        runtime = World.runtime(tmp_path)
        answer = World.ask(
            runtime, (point, "production"), Things.artifacts(1)[0], T0 + timedelta(minutes=5)
        )
        assert "R204" not in answer.decision.reason_codes
