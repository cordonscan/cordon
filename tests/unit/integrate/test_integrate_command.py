"""`cordon-scanner integrate` end to end on a monorepo: plan, write, rerun, hand edit, remove."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from cordon_scanner.cli.main import CommandLine
from cordon_scanner.integrate.pin import ScannerPin

if TYPE_CHECKING:
    from pathlib import Path

GITLAB_BEFORE = "stages: [build, test]\nbuild:\n  stage: build\n  script: make"  # no final newline


class HelperMonorepo:
    @staticmethod
    def monorepo(tmp_path: Path) -> Path:
        (tmp_path / "web").mkdir()
        (tmp_path / "web" / "package.json").write_text('{"name": "web"}\n', encoding="utf-8")
        (tmp_path / "web" / "package-lock.json").write_text(
            '{"lockfileVersion": 3}\n', encoding="utf-8"
        )
        (tmp_path / "api").mkdir()
        (tmp_path / "api" / "pyproject.toml").write_text(
            '[project]\nname = "api"\n', encoding="utf-8"
        )
        (tmp_path / "api" / "uv.lock").write_text("version = 1\n", encoding="utf-8")
        (tmp_path / "svc").mkdir()
        (tmp_path / "svc" / "pom.xml").write_text("<project/>\n", encoding="utf-8")
        (tmp_path / "app").mkdir()
        (tmp_path / "app" / "build.gradle").write_text("plugins {}\n", encoding="utf-8")
        (tmp_path / "web" / "node_modules" / "left-pad").mkdir(parents=True)
        (tmp_path / "web" / "node_modules" / "left-pad" / "package.json").write_text(
            "{}\n", encoding="utf-8"
        )
        (tmp_path / ".gitlab-ci.yml").write_text(GITLAB_BEFORE, encoding="utf-8")
        return tmp_path


monorepo = pytest.fixture(HelperMonorepo.monorepo)


class HelperRun:
    @staticmethod
    def run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str]:
        code = CommandLine.run(["integrate", *argv])
        return code, capsys.readouterr().out


run = HelperRun.run


class HelperPlan:
    @staticmethod
    def plan(capsys: pytest.CaptureFixture[str], root: Path, *argv: str) -> dict[str, object]:
        code, out = run(capsys, "--path", str(root), "--format", "json", *argv)
        assert code == 0, out
        return json.loads(out)


plan = HelperPlan.plan


@pytest.mark.usefixtures("current_release")
class TestThePlan:
    def test_it_finds_every_ecosystem_and_skips_installed_copies(
        self, monorepo: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        found = plan(capsys, monorepo)["found"]
        assert found["npm"] == ["web"]
        assert found["pypi"] == ["api"]
        assert found["maven"] == ["svc"]
        assert found["gradle"] == ["app"]

    def test_it_writes_nothing_without_write(
        self, monorepo: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        result = plan(capsys, monorepo)
        assert result["written"] is False
        assert not (monorepo / "INTEGRATION.md").exists()
        assert (monorepo / ".gitlab-ci.yml").read_text(encoding="utf-8") == GITLAB_BEFORE

    def test_one_install_step_per_lockfile_and_a_reason_for_the_rest(
        self, monorepo: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        result = plan(capsys, monorepo)
        commands = {s["directory"]: s["command"] for s in result["install_steps"]}  # type: ignore[union-attr]
        assert commands == {
            "web": "cordon-scanner npm ci",
            "api": "cordon-scanner uv sync --frozen",
            "svc": "cordon-scanner mvn --batch-mode dependency:resolve",
        }
        reasons = {s["directory"] for s in result["no_install_step"]}  # type: ignore[union-attr]
        assert reasons == {"app"}

    def test_a_named_language_limits_the_install_steps(
        self, monorepo: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        result = plan(capsys, monorepo, "javascript")
        assert [s["command"] for s in result["install_steps"]] == ["cordon-scanner npm ci"]  # type: ignore[union-attr]

    def test_an_unknown_target_is_refused_with_the_choices(
        self, monorepo: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        code = CommandLine.run(["integrate", "--path", str(monorepo), "cobol"])
        assert code == 3
        assert "javascript" in capsys.readouterr().err

    def test_no_ci_found_and_none_named_is_refused(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        (tmp_path / "package.json").write_text("{}\n", encoding="utf-8")
        assert CommandLine.run(["integrate", "--path", str(tmp_path)]) == 3
        assert "integrate ci" in capsys.readouterr().err

    def test_explain_prints_every_lines_purpose_and_writes_nothing(
        self, monorepo: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        code, out = run(capsys, "--path", str(monorepo), "ci", "github", "--explain")
        assert code == 0
        assert "--require-hashes" in out and "pip refuses any file" in out
        assert not (monorepo / ".github").exists()


@pytest.mark.usefixtures("current_release")
class TestWritingAndUndoing:
    def test_write_rerun_edit_and_remove(
        self, monorepo: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        before = {p: p.read_bytes() for p in monorepo.rglob("*") if p.is_file()}
        argv = ("--path", str(monorepo), "ci", "github", "ci", "gitlab", "--write")
        assert run(capsys, *argv)[0] == 0
        workflow = monorepo / ".github" / "workflows" / "cordon.yml"
        assert workflow.is_file()
        assert (
            (monorepo / ".gitlab-ci.yml")
            .read_text(encoding="utf-8")
            .startswith(GITLAB_BEFORE + "\n")
        )
        pin = ScannerPin.parse(
            (monorepo / ".cordon" / "scanner-pin.txt").read_text(encoding="utf-8")
        )
        assert pin == ScannerPin.packaged()
        assert "## How strict it is" in (monorepo / "INTEGRATION.md").read_text(encoding="utf-8")

        rerun = plan(capsys, monorepo, "ci", "github", "ci", "gitlab")
        assert {c["change"] for c in rerun["changes"]} == {"unchanged"}  # type: ignore[union-attr]

        edited = workflow.read_text(encoding="utf-8").replace(
            "timeout-minutes: 30", "timeout-minutes: 300"
        )
        workflow.write_text(edited, encoding="utf-8")
        code, out = run(capsys, *argv)
        assert code == 3 or "edited by hand" in out
        assert workflow.read_text(encoding="utf-8") == edited
        workflow.write_text(
            edited.replace("timeout-minutes: 300", "timeout-minutes: 30"), encoding="utf-8"
        )

        assert run(capsys, "remove", "--path", str(monorepo), "--write")[0] == 0
        after = {p: p.read_bytes() for p in monorepo.rglob("*") if p.is_file()}
        assert after == before

    def test_mode_block_changes_only_the_block(
        self, monorepo: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        run(capsys, "--path", str(monorepo), "ci", "gitlab", "--write")
        result = plan(capsys, monorepo, "ci", "gitlab", "--mode", "block", "--write")
        changes = {c["path"]: c["change"] for c in result["changes"]}  # type: ignore[union-attr]
        assert changes[".gitlab-ci.yml"] == "update"
        text = (monorepo / ".gitlab-ci.yml").read_text(encoding="utf-8")
        assert text.startswith(GITLAB_BEFORE + "\n") and "--fail-on high" in text

    def test_a_single_file_ci_that_exists_gets_a_snippet_and_a_manual_step(
        self, monorepo: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        (monorepo / "bitbucket-pipelines.yml").write_text("pipelines: {}\n", encoding="utf-8")
        result = plan(capsys, monorepo, "ci", "bitbucket", "--write")
        assert (monorepo / ".cordon" / "ci" / "bitbucket-step.yml").is_file()
        assert (monorepo / "bitbucket-pipelines.yml").read_text(
            encoding="utf-8"
        ) == "pipelines: {}\n"
        assert result["by_hand"]

    def test_upload_from_a_ci_that_cannot_prove_its_organisation_needs_it_named(
        self, monorepo: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        code = CommandLine.run(["integrate", "--path", str(monorepo), "ci", "circleci", "--upload"])
        assert code == 3
        assert "--organization" in capsys.readouterr().err


class TestThePin:
    def test_the_packaged_pin_names_a_release_and_its_hashes(self) -> None:
        pin = ScannerPin.packaged()
        assert pin.version and pin.hashes
        assert all(len(h) == 64 for h in pin.hashes)
        assert ScannerPin.parse(pin.requirements()) == pin

    def test_a_pin_file_without_hashes_is_refused(self, tmp_path: Path) -> None:
        from cordon_scanner.foundation.errors import ConfigError

        path = tmp_path / "pin.txt"
        path.write_text("cordon-scanner==9.9.9\n", encoding="utf-8")
        with pytest.raises(ConfigError, match="hash"):
            ScannerPin.from_file(path)


class TestThePinnedReleaseDecidesWhatIsWritten:
    def test_an_older_pin_writes_no_install_step_and_says_why(
        self, monorepo: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        old = monorepo / "old-pin.txt"
        old.write_text(
            "cordon-scanner==0.7.0 \\\n    --hash=sha256:" + "c" * 64 + "\n", encoding="utf-8"
        )
        result = plan(capsys, monorepo, "--pin-file", str(old))
        assert result["install_steps"] == []
        reasons = " ".join(s["reason"] for s in result["no_install_step"])  # type: ignore[union-attr]
        assert "needs cordon-scanner 0.8 or later" in reasons

    def test_the_pin_for_this_release_is_read_from_pypi_when_the_packaged_one_is_older(
        self, monorepo: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import cordon_scanner.version

        monkeypatch.setattr(cordon_scanner.version, "__version__", "0.9.0")
        fetched = ScannerPin("0.9.0", ("d" * 64,))
        monkeypatch.setattr(ScannerPin, "from_pypi", classmethod(lambda cls, version: fetched))
        result = plan(capsys, monorepo)
        assert result["scanner"] == "0.9.0"
        assert any("read from pypi.org" in note for note in result["notes"])  # type: ignore[union-attr]

    def test_no_network_keeps_the_packaged_pin(
        self, monorepo: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import cordon_scanner.version

        monkeypatch.setattr(cordon_scanner.version, "__version__", "0.9.0")

        def refuse(cls: object, version: str) -> ScannerPin:
            raise AssertionError("the network was used")

        monkeypatch.setattr(ScannerPin, "from_pypi", classmethod(refuse))
        result = plan(capsys, monorepo, "--no-network")
        assert result["scanner"] == ScannerPin.packaged().version
