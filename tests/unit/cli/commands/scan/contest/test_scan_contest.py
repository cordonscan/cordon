"""A blocked `scan` says how to contest it, with the platform's own links or the page that explains the reason code.

Links come only from the platform's explanation of the decision (its `console_url` values); a scan made here has none, so it prints the
reasons page whatever `CORDON_CLOUD_URL` says. An allowed scan prints neither."""

from __future__ import annotations

from pathlib import Path

import pytest

from cordon_scanner.cli.main import CommandLine
from unit.cli.test_cli_decides_like_decide import FIXTURES, HOSTILE, Fixture
from unit.cloud.agent.explain.platform_actions.test_platform_actions import CONSOLE, Recorded

BASE = "https://platform.example.test"
LABELS = ("Request an exception", "Report a false positive", "Use an allowed version")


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
    def test_a_recorded_block_prints_the_three_actions_with_the_platforms_urls(self) -> None:
        from types import SimpleNamespace

        from cordon_scanner.cli.commands.scan.contest import ContestWays

        blocked = SimpleNamespace(blocked=True, reason_codes=("R400",))
        out = ContestWays.render(blocked, Recorded.block())
        assert out.splitlines() == [
            "To contest this:",
            f"  Request an exception: {CONSOLE}/exceptions?ask=1",
            f"  Report a false positive: {CONSOLE}/findings/f_1",
            f"  Use an allowed version: {CONSOLE}/findings/f_1",
        ]

    def test_a_hard_stop_prints_the_why_line_for_the_exception_and_no_link_for_it(self) -> None:
        from types import SimpleNamespace

        from cordon_scanner.cli.commands.scan.contest import ContestWays

        blocked = SimpleNamespace(blocked=True, reason_codes=("R102",))
        lines = ContestWays.render(blocked, Recorded.hard_stop()).splitlines()
        assert lines[1] == "  Request an exception: R102 is a hard stop that no exception lifts."

    def test_a_scan_made_here_names_the_reasons_page_and_builds_no_url_from_the_platform_setting(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        code, err = Scan.run(tmp_path, monkeypatch, capsys, HOSTILE, BASE)
        assert code != 0
        assert "https://www.cordonscan.com/reasons#R" in err
        assert BASE not in err and not any(label in err for label in LABELS)

    def test_offline_it_names_the_reasons_page(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        code, err = Scan.run(tmp_path, monkeypatch, capsys, HOSTILE, None)
        assert code != 0 and "https://www.cordonscan.com/reasons#R" in err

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
        assert ContestWays.render(allowed, Recorded.block()) == ""
        assert ContestWays.render(None) == ""
