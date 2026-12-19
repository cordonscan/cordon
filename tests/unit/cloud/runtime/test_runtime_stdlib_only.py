"""BP-8-10: the local runtime decides a fixture end to end with no third-party import.

The run is a fresh interpreter, so what was imported is only what the run needed: a runtime that takes a signed bundle, decides,
queues and drains, then every module it loaded is the standard library, Cordon's own, or the test kit's."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from support import ROOT

SCRIPT = """
import json, sys
from pathlib import Path
from datetime import timedelta
from cordon_scanner.decide.decision.evidence import EvidenceSet
from kits.bundle_kit import T0, Kit, Platform, Things, Upstream
from cordon_scanner.cloud.local_store import LocalStore
import tempfile
platform = Platform()
with tempfile.TemporaryDirectory() as folder:
    store = LocalStore(Path(folder))
    runtime = Kit.runtime(platform, store)
    runtime.accept([Kit.first(platform, default="review")], T0)
    answer = Kit.ask(runtime, T0 + timedelta(minutes=5))
    drained = runtime.drain(Upstream())
loaded = sorted({name.split(".")[0] for name in sys.modules})
print(json.dumps({"state": answer.state, "sent": drained.sent, "left": drained.left, "loaded": loaded}))
"""


class Runs:
    ALLOWED_EXTRA = frozenset({"cordon_scanner", "kits", "__main__", "__future__", "compression"})

    @classmethod
    def once(cls) -> dict:
        done = subprocess.run(
            [
                sys.executable,
                "-I",
                "-c",
                "import sys; sys.path[:0] = [sys.argv[1], sys.argv[2]]\n" + SCRIPT,
                str(ROOT / "src"),
                str(ROOT / "tests"),
            ],
            capture_output=True,
            text=True,
            check=False,
            cwd=str(ROOT),
        )
        assert done.returncode == 0, done.stderr[-800:]
        return json.loads(done.stdout.strip().splitlines()[-1])

    #: The measuring tool's own names. Under coverage the fresh interpreter starts the tracer too (a `.pth` file or the
    #: `COVERAGE_PROCESS_START` hook loads `coverage`, and its entry in `sys.modules` is `$coverage`): that is the job that
    #: measures the run, not the runtime importing a third party.
    MEASURING = frozenset({"coverage", "$coverage"})
    MEASURING_ENV = (
        "COVERAGE_PROCESS_START",
        "COV_CORE_SOURCE",
        "COV_CORE_CONFIG",
        "COV_CORE_DATAFILE",
    )

    @classmethod
    def measured(cls) -> bool:
        """Whether this run is under coverage measurement: the tool is loaded here or the job set its hook."""
        return "coverage" in sys.modules or any(name in os.environ for name in cls.MEASURING_ENV)

    @classmethod
    def foreign(cls, loaded: list[str], measured: bool | None = None) -> list[str]:
        excused = (
            cls.MEASURING if (cls.measured() if measured is None else measured) else frozenset()
        )
        return [
            name
            for name in loaded
            if name not in sys.stdlib_module_names
            and name not in cls.ALLOWED_EXTRA
            and name not in excused
            and not name.startswith("_")
        ]


class TestTheRuntimeNeedsNothingFromOutside:
    def test_a_fixture_is_decided_queued_and_drained_with_only_the_standard_library(
        self,
    ) -> None:
        found = Runs.once()
        assert found["state"] == "REVIEW" and found["sent"] >= 1 and found["left"] == 0
        assert Runs.foreign(found["loaded"]) == []

    def test_the_audit_names_a_module_that_is_not_the_standard_library(self) -> None:
        assert Runs.foreign(["json", "cordon_scanner", "requests", "yaml"]) == ["requests", "yaml"]

    def test_under_coverage_the_measuring_tool_is_not_a_finding_and_anything_else_still_is(
        self,
    ) -> None:
        loaded = ["json", "cordon_scanner", "coverage", "$coverage", "requests"]
        assert Runs.foreign(loaded, measured=True) == ["requests"]

    def test_without_coverage_the_measuring_tools_names_are_findings_too(self) -> None:
        assert Runs.foreign(["coverage", "$coverage"], measured=False) == ["coverage", "$coverage"]

    def test_the_run_is_measured_when_the_tool_is_loaded_or_the_job_set_its_hook(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delitem(sys.modules, "coverage", raising=False)
        for name in Runs.MEASURING_ENV:
            monkeypatch.delenv(name, raising=False)
        assert Runs.measured() is False
        monkeypatch.setenv("COVERAGE_PROCESS_START", "x")
        assert Runs.measured() is True
