"""The fixed, hashed corpus the scan budget is measured on (`tests/perf/test_prepush_performance.py`) is the recorded one.

The corpus (`tests/kits/perf_corpus.py`) is generated from a fixed seed and its content hash is held here, so changing
the generator changes the hash and fails the first test. The p99 package scan time (read in units of a fixed pure-Python
workload, so it holds on any machine) and the traced peak memory are held to the budgets of `tests/unit/data/perf/baseline.json`,
which sit about 1.5 times above the worst of the measured runs: a regression of either fails the prepush run.
"""

from __future__ import annotations

import json

from kits.perf_corpus import PerfCorpus
from support import ROOT

BASELINE = json.loads(
    (ROOT / "tests" / "unit" / "data" / "perf" / "baseline.json").read_text(encoding="utf-8")
)


class TestTheCorpusIsFixed:
    def test_its_content_hash_is_the_recorded_one(self) -> None:
        assert PerfCorpus.digest() == BASELINE["corpus_sha256"]

    def test_it_holds_the_shapes_that_cost_most(self) -> None:
        names = list(PerfCorpus.files())
        assert len(names) > 250
        assert any(n.endswith("min.js") for n in names) and any(
            n.endswith("nest.js") for n in names
        )
