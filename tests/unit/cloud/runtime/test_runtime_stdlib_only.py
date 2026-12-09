"""BP-8-10: the local runtime decides a fixture end to end with no third-party import.

The run is a fresh interpreter, so what was imported is only what the run needed: a runtime that takes a signed bundle, decides,
queues and drains, then every module it loaded is the standard library, Cordon's own, or the test kit's."""

from __future__ import annotations

import json
import subprocess
import sys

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

    @classmethod
    def foreign(cls, loaded: list[str]) -> list[str]:
        return [
            name
            for name in loaded
            if name not in sys.stdlib_module_names
            and name not in cls.ALLOWED_EXTRA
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
