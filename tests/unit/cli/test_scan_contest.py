"""BP-5-23, CLI part: a blocked `scan` says how to contest it.

With a platform configured (https), the four ways each carry a link made from its base, the subject and the decision's digest; with none,
only the page that explains the reason code. An allowed scan prints neither."""

from __future__ import annotations

from pathlib import Path

import pytest

from cordon_scanner.cli.main import CommandLine
from unit.cli.test_cli_decides_like_decide import FIXTURES, HOSTILE, Fixture

BASE = "https://platform.example.test"
LABELS = (
    "Use an allowed version",
    "Request an exception",
    "Report a false positive",
    "Appeal as the maintainer",
)


class Scan:
    @staticmethod
    def run(
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        body: str,
        base: str | None,
    ) -> tuple[int, str]:
        root = Fixture.package(tmp_path / "pkg", body)
        monkeypatch.chdir(tmp_path)
        if base is None:
            monkeypatch.delenv("CORDON_CLOUD_URL", raising=False)
        else:
            monkeypatch.setenv("CORDON_CLOUD_URL", base)
        code = CommandLine.main(["scan", str(root), "--offline", "--no-color"])
        return code, capsys.readouterr().err


class TestTheBlockSaysHowToContestIt:
    def test_with_a_platform_each_of_the_four_ways_has_a_link_to_this_decision(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        code, err = Scan.run(tmp_path, monkeypatch, capsys, HOSTILE, BASE)
        assert code != 0
        lines = [line for line in err.splitlines() if line.strip().startswith(LABELS)]
        assert [line.strip().split(":")[0] for line in lines] == list(LABELS)
        for line in lines:
            assert (
                f"{BASE}/" in line
                and "subject=pkg" in line
                and "decision=sha256" in line.replace("%3A", ":")
            )

    def test_with_no_platform_only_the_reasons_page_is_named(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        code, err = Scan.run(tmp_path, monkeypatch, capsys, HOSTILE, None)
        assert code != 0
        assert "https://www.cordonscan.com/reasons#R" in err
        assert not any(label in err for label in LABELS)

    def test_a_platform_that_is_not_https_is_not_linked_to(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        code, err = Scan.run(tmp_path, monkeypatch, capsys, HOSTILE, "http://platform.example.test")
        assert code != 0 and not any(label in err for label in LABELS)
        assert "cordonscan.com/reasons#R" in err

    def test_an_allowed_scan_prints_nothing_about_contesting(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        code, err = Scan.run(tmp_path, monkeypatch, capsys, FIXTURES["clean"], BASE)
        assert code == 0
        assert "contest" not in err and "reasons#" not in err

    def test_a_decision_that_is_not_a_block_has_nothing_to_contest(self) -> None:
        from types import SimpleNamespace

        from cordon_scanner.cli.commands.scan.contest import ContestWays

        allowed = SimpleNamespace(blocked=False, reason_codes=("R900",))
        assert ContestWays.render(allowed, "pkg") == "" and ContestWays.render(None, "pkg") == ""
