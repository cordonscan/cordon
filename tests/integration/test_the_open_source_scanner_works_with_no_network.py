"""BP-V-72: the open-source scanner does its whole job on one machine with no network: it scans a project locally, finds
the install-script dropper by its own detection, writes the standard reports (JSON and SARIF), lets a local policy decide
the exit status without hiding a finding, sets up a CI job when asked, and no scan, report or setup reaches a network.

Every process runs with an audit hook that records each attempt to reach a network; the test is meant to run in a
`--network none` container, where the record shows the scanner did not even try. The project holds one inert install
script that names a reserved documentation address, so nothing is fetched whatever the machine allows."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from support import ROOT

#: The demo package: its install script is the dropper the scan must find, kept as data where the self-scan does not read.
DEMO_PACKAGE = ROOT / "tests" / "unit" / "data" / "offline_scan" / "package.json"

#: Runs the scanner's own entry point after installing a hook that logs every way of reaching a network.
RECORDER = """
import os, runpy, sys
_log = os.environ["CORDON_NET_LOG"]
def _hook(event, args):
    if event in ("socket.connect", "socket.getaddrinfo", "socket.gethostbyname", "socket.sendto", "socket.bind"):
        with open(_log, "a") as handle:
            handle.write(event + "\\n")
sys.addaudithook(_hook)
"""

LAUNCHER = (
    RECORDER
    + """
sys.argv = ["cordon-scanner", *sys.argv[1:]]
runpy.run_module("cordon_scanner", run_name="__main__", alter_sys=True)
"""
)

DROPPER = "MALWARE.DROPPER.001"


class Offline:
    """One scanner process at a time, its network attempts counted."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.log = directory / "net.log"
        self.project = directory / "project"
        self.project.mkdir()
        # The package with its install-script dropper is rule data: the shape lives in a data file under the unit tests'
        # data folder, which the self-scan leaves out, not as a literal in this scanned file.
        shutil.copy(DEMO_PACKAGE, self.project / "package.json")
        (self.project / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")

    def run(self, *args: str, code: str = "") -> subprocess.CompletedProcess[str]:
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(self.directory),
            "PYTHONPATH": str(ROOT / "src"),
            "CORDON_NET_LOG": str(self.log),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        if sys.platform == "win32":
            env.update(
                {k: os.environ[k] for k in ("SYSTEMROOT", "COMSPEC", "PATHEXT") if k in os.environ}
            )
            # Windows' home is USERPROFILE, not HOME: without it `Path.home()` cannot answer and the
            # scan stops before it writes a report.
            env["USERPROFILE"] = str(self.directory)
        return subprocess.run(
            [sys.executable, "-s", "-c", code or LAUNCHER, *args],
            capture_output=True,
            text=True,
            check=False,
            env=env,
            cwd=self.directory,
        )

    def attempts(self) -> list[str]:
        return self.log.read_text(encoding="utf-8").splitlines() if self.log.is_file() else []

    def scan(self, *options: str) -> subprocess.CompletedProcess[str]:
        return self.run("scan", str(self.project), "--offline", "--no-cache", *options)


class TestTheScannerAloneOnOneMachine:
    @pytest.fixture
    def offline(self, tmp_path: Path) -> Offline:
        return Offline(tmp_path)

    def test_the_recorder_does_see_an_attempt_to_resolve_a_name(self, offline: Offline) -> None:
        offline.run(
            code=RECORDER
            + "import socket\ntry:\n    socket.getaddrinfo('example.invalid', 80)\nexcept OSError:\n    pass\n"
        )
        assert "socket.getaddrinfo" in offline.attempts()

    def test_the_install_script_dropper_is_found_in_the_json_report_and_fails_the_default_policy(
        self, offline: Offline, tmp_path: Path
    ) -> None:
        report = tmp_path / "result.json"
        done = offline.scan("--format", f"json:{report}")
        assert report.is_file(), done.stdout[-300:] + done.stderr[-600:]
        found = json.loads(report.read_text(encoding="utf-8"))["findings"]
        assert done.returncode == 1, done.stdout[-300:] + done.stderr[-300:]
        assert any(f["explanation"]["matched_rule"] == DROPPER for f in found)
        assert offline.attempts() == []

    def test_the_sarif_report_names_the_same_rule_in_the_standard_shape(
        self, offline: Offline, tmp_path: Path
    ) -> None:
        report = tmp_path / "result.sarif"
        done = offline.scan("--format", f"sarif:{report}")
        assert report.is_file(), done.stdout[-300:] + done.stderr[-600:]
        document = json.loads(report.read_text(encoding="utf-8"))
        results = document["runs"][0]["results"]
        assert document["version"] == "2.1.0"
        assert any(result.get("ruleId") == DROPPER for result in results)
        assert offline.attempts() == []

    def test_a_local_policy_changes_the_exit_status_and_hides_no_finding(
        self, offline: Offline, tmp_path: Path
    ) -> None:
        policy = tmp_path / "policy.yaml"
        policy.write_text(
            "policy:\n  fail_on: [{category: vulnerable}]\n  fail_on_incomplete: false\n",
            encoding="utf-8",
        )
        report = tmp_path / "result.json"
        done = offline.scan("--config", str(policy), "--format", f"json:{report}")
        found = json.loads(report.read_text(encoding="utf-8"))["findings"]
        assert done.returncode == 0, done.stdout[-300:] + done.stderr[-300:]
        assert any(f["explanation"]["matched_rule"] == DROPPER for f in found)
        assert offline.attempts() == []

    def test_a_saved_result_is_rendered_again_offline(
        self, offline: Offline, tmp_path: Path
    ) -> None:
        saved = tmp_path / "saved.json"
        offline.scan("--format", f"json:{saved}")
        done = offline.run("report", "convert", str(saved), "--format", "sarif")
        assert done.returncode in (0, 1), done.stdout[-300:] + done.stderr[-300:]
        assert DROPPER in done.stdout
        assert offline.attempts() == []

    def test_a_ci_job_is_set_up_for_the_project_without_writing_or_sending_anything_until_asked(
        self, offline: Offline
    ) -> None:
        shown = offline.run(
            "integrate", "ci", "github", "--path", str(offline.project), "--no-network"
        )
        assert shown.returncode == 0, shown.stdout[-300:] + shown.stderr[-300:]
        assert not (offline.project / ".github").exists()
        written = offline.run(
            "integrate", "ci", "github", "--path", str(offline.project), "--no-network", "--write"
        )
        assert written.returncode == 0, written.stdout[-300:] + written.stderr[-300:]
        workflows = list((offline.project / ".github" / "workflows").glob("*.yml"))
        assert workflows and "cordon" in workflows[0].read_text(encoding="utf-8").lower()
        assert offline.attempts() == []
