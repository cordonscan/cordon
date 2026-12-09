"""BP-18-2, local half: a decision on a digest the device already holds evidence for costs under 5 ms at the 95th percentile.

The whole runtime run (resolve, gather with the scan kept by digest, decide, keep, queue) is timed over 1,000 questions. The same questions
must also give the same state every time and never repeat the scan, so a fast wrong answer fails.
The API half (2,000 requests a second at p95 under 50 ms) is a load test of the backend and is not this file's."""

from __future__ import annotations

import time
from pathlib import Path

from unit.cloud.test_cordon_runtime import Calls, World

BUDGET_MS = 5.0
QUESTIONS = 1000


class Timing:
    @staticmethod
    def p95(samples: list[float]) -> float:
        return sorted(samples)[int(len(samples) * 0.95) - 1]


class TestAKnownDigestIsDecidedFast:
    def test_the_runtime_run_with_the_scan_kept_is_under_budget(self, tmp_path: Path) -> None:
        calls = Calls()
        runtime = World.build(tmp_path, calls)
        first = World.run(runtime)
        states, samples = {first.decision.state}, []
        for n in range(QUESTIONS):
            started = time.perf_counter()
            outcome = World.run(runtime, minutes=6 + n % 30)
            samples.append((time.perf_counter() - started) * 1000)
            states.add(outcome.decision.state)
        assert calls.asked.count("scan") == 1, "the scan was repeated"
        assert len(states) == 1, states
        assert Timing.p95(samples) < BUDGET_MS, f"p95 {Timing.p95(samples):.2f} ms"
