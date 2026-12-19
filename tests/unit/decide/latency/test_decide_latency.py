"""`decide()` on evidence already in hand: p95 under 5 ms locally (BP-18-2).

The 2,000 golden cases (every state, many reasons, every policy kind) are each decided from their JSON inputs and serialised to the canonical
bytes, which is more than a caller pays: a library caller holds typed objects and skips the parse and the serialisation. The time of every call is kept; the
95th percentile of the 2,000 is the number. The ceiling is the design's 5 ms; the measured figure on a quiet machine is far under it, so a
slow host does not fail the test but a change that makes a decision cost milliseconds does."""

from __future__ import annotations

import json
import time
from typing import Any

import pytest

from cordon_scanner.decide.decision.decider import Decider
from cordon_scanner.decide.decision.evidence import ArtifactRef, Context, EvidenceSet
from cordon_scanner.decide.decision.records import Instants
from kits.decision_goldens import CASES_FILE, DecisionGoldens
from support import ROOT

GOLDEN = ROOT / "tests" / "unit" / "decide" / "decision" / "golden"


class Timed:
    """Helpers for this file."""

    CEILING_SECONDS = 0.005

    @staticmethod
    def inputs() -> dict[str, Any]:
        loaded: dict[str, Any] = json.loads((GOLDEN / CASES_FILE).read_bytes())
        return loaded

    @staticmethod
    def percentile(values: list[float], fraction: float) -> float:
        ordered = sorted(values)
        return ordered[min(len(ordered) - 1, int(len(ordered) * fraction))]

    @classmethod
    def with_parsing(cls, inputs: dict[str, Any], policies: list[Any]) -> list[float]:
        spent = []
        for case in inputs["cases"]:
            started = time.perf_counter()
            DecisionGoldens.envelope(inputs, case, policies[case[0]])
            spent.append(time.perf_counter() - started)
        return spent

    @classmethod
    def decision_only(cls, inputs: dict[str, Any], policies: list[Any]) -> list[float]:
        ready = [
            (
                ArtifactRef.from_json(inputs["artifacts"][case[2]]),
                Context.from_json(inputs["contexts"][case[3]]),
                policies[case[0]],
                EvidenceSet.from_json(inputs["evidence"][case[1]]),
                Instants.parse(inputs["clocks"][case[4]]),
            )
            for case in inputs["cases"]
        ]
        spent = []
        for artifact, context, policy, evidence, clock in ready:
            started = time.perf_counter()
            Decider.decide(artifact, context, policy, evidence, clock)
            spent.append(time.perf_counter() - started)
        return spent


class TestDecideIsFast:
    @pytest.fixture(scope="class")
    @classmethod
    def measured(cls) -> dict[str, list[float]]:
        inputs = Timed.inputs()
        policies = [DecisionGoldens.compile(item["chain"]) for item in inputs["policies"]]
        Timed.with_parsing(inputs, policies)  # warm the caches once, as a long-lived caller is
        return {
            "decide": Timed.decision_only(inputs, policies),
            "decide_with_parse_and_bytes": Timed.with_parsing(inputs, policies),
        }

    def test_two_thousand_decisions_were_timed(self, measured) -> None:
        assert all(len(times) == 2000 for times in measured.values())

    def test_the_95th_percentile_of_a_decision_is_under_five_milliseconds(self, measured) -> None:
        assert Timed.percentile(measured["decide"], 0.95) < Timed.CEILING_SECONDS

    def test_so_is_the_95th_percentile_with_the_parse_and_the_canonical_bytes_included(
        self, measured
    ) -> None:
        assert (
            Timed.percentile(measured["decide_with_parse_and_bytes"], 0.95) < Timed.CEILING_SECONDS
        )

    def test_the_number_is_printed_for_the_record(self, measured, capsys) -> None:
        for name, times in measured.items():
            p50, p95, worst = (Timed.percentile(times, f) for f in (0.5, 0.95, 0.9999))
            with capsys.disabled():
                print(
                    f"\n{name}: p50 {p50 * 1000:.3f} ms, p95 {p95 * 1000:.3f} ms, max {worst * 1000:.3f} ms"
                )
