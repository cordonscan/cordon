"""The cases real repositories bring: links, a file of the same name, other pipelines, other tools."""

from __future__ import annotations

import io
import json
import urllib.error
from email.message import Message
from typing import TYPE_CHECKING, Any

import pytest

from cordon_scanner.cli.main import CommandLine
from cordon_scanner.foundation.errors import ConfigError
from cordon_scanner.integrate.codehost import CodeHost, Remote
from cordon_scanner.integrate.installers import Installers, InstallStep, NoStep
from cordon_scanner.integrate.managed import Change, ManagedBlock
from cordon_scanner.integrate.plan import Files
from cordon_scanner.integrate.project import Directory, ProjectFacts

if TYPE_CHECKING:
    from pathlib import Path

pytestmark = pytest.mark.usefixtures("current_release")


class HelperRun:
    @staticmethod
    def run(
        capsys: pytest.CaptureFixture[str], root: Path, *argv: str
    ) -> tuple[int, dict[str, Any]]:
        code = CommandLine.run(["integrate", "--path", str(root), "--format", "json", *argv])
        out = capsys.readouterr().out
        return code, (json.loads(out) if code == 0 and out.strip().startswith("{") else {})


run = HelperRun.run


class TestLinksAreNeverWrittenThrough:
    def test_a_linked_npmrc_pointing_outside_is_refused(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        home = tmp_path / "home"
        home.mkdir()
        (home / ".npmrc").write_text("//registry.npmjs.org/:_authToken=mine\n", encoding="utf-8")
        repo = tmp_path / "repo"
        (repo / ".github" / "workflows").mkdir(parents=True)
        (repo / "package.json").write_text("{}\n", encoding="utf-8")
        (repo / ".npmrc").symlink_to(home / ".npmrc")
        code = CommandLine.run(
            [
                "integrate",
                "--path",
                str(repo),
                "firewall",
                "--firewall-url",
                "https://fw.example",
                "--write",
            ]
        )
        assert code == 3
        assert "symbolic link" in capsys.readouterr().err
        assert (home / ".npmrc").read_text(
            encoding="utf-8"
        ) == "//registry.npmjs.org/:_authToken=mine\n"

    def test_a_linked_folder_on_the_way_is_refused(self, tmp_path: Path) -> None:
        outside = tmp_path / "outside"
        outside.mkdir()
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".cordon").symlink_to(outside, target_is_directory=True)
        with pytest.raises(ConfigError, match="symbolic link"):
            Files.write(repo / ".cordon" / "scanner-pin.txt", "x\n", repo)
        assert not (outside / "scanner-pin.txt").exists()

    def test_a_path_out_of_the_repository_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(ConfigError, match="outside"):
            Files.contained(tmp_path / "repo" / ".." / "elsewhere", tmp_path / "repo")


class TestTheProjectsOwnFiles:
    def test_a_workflow_of_the_same_name_is_never_merged_into(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        workflows = tmp_path / ".github" / "workflows"
        workflows.mkdir(parents=True)
        (workflows / "cordon.yml").write_text("name: ours\non: push\n", encoding="utf-8")
        code, result = run(capsys, tmp_path, "ci", "github", "--write")
        assert code == 0
        assert (workflows / "cordon.yml").read_text(encoding="utf-8") == "name: ours\non: push\n"
        assert (workflows / "cordon-supply-chain.yml").is_file()
        assert any("project's own file" in m for m in result["by_hand"])

    def test_a_gitlab_pipeline_without_a_test_stage_gets_a_stage_it_has(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        (tmp_path / ".gitlab-ci.yml").write_text(
            "stages: [build, deploy]\nbuild:\n  stage: build\n  script: make\n", encoding="utf-8"
        )
        assert run(capsys, tmp_path, "ci", "gitlab", "--write")[0] == 0
        assert "  stage: .pre\n" in (tmp_path / ".gitlab-ci.yml").read_text(encoding="utf-8")

    def test_a_gitlab_pipeline_with_a_test_stage_uses_it(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        (tmp_path / ".gitlab-ci.yml").write_text("stages:\n  - build\n  - test\n", encoding="utf-8")
        assert run(capsys, tmp_path, "ci", "gitlab", "--write")[0] == 0
        assert "  stage: test\n" in (tmp_path / ".gitlab-ci.yml").read_text(encoding="utf-8")

    def test_windows_line_endings_are_kept_and_removal_is_exact(self) -> None:
        original = "stages: [build]\r\nbuild:\r\n  script: make\r\n"
        block = ManagedBlock("#")
        written = block.apply(original, "cordon:scan: {}\n", "0.8.0").text
        assert written is not None and "\n" not in written.replace("\r\n", "")
        assert block.apply(written, "cordon:scan: {}\n", "0.8.0").change is Change.UNCHANGED
        assert block.remove(written).text == original

    def test_windows_line_endings_without_a_final_newline(self) -> None:
        original = "a: 1\r\nb: 2"
        block = ManagedBlock("#")
        written = block.apply(original, "c: 3\n", "0.8.0").text
        assert block.remove(written).text == original


class TestDefaultBranch:
    def test_master_when_the_repository_has_master_and_no_main(self, tmp_path: Path) -> None:
        heads = tmp_path / ".git" / "refs" / "heads"
        heads.mkdir(parents=True)
        (heads / "master").write_text("0" * 40 + "\n", encoding="utf-8")
        assert ProjectFacts.read(tmp_path).default_branch == "master"

    def test_the_remotes_recorded_default_wins(self, tmp_path: Path) -> None:
        remote = tmp_path / ".git" / "refs" / "remotes" / "origin"
        remote.mkdir(parents=True)
        (remote / "HEAD").write_text("ref: refs/remotes/origin/trunk\n", encoding="utf-8")
        assert ProjectFacts.read(tmp_path).default_branch == "trunk"


class TestInstallCommands:
    def test_a_directory_with_a_space_is_quoted(self) -> None:
        from cordon_scanner.integrate.ci import CiJobs

        step = InstallStep("web app", "npm", ("ci",), "x")
        assert CiJobs._cd(step) == 'cd "web app" && cordon-scanner npm ci'

    @pytest.mark.parametrize("name", ["a;rm -rf ~", "$(id)", "a`b`", 'a"b', "a\nb"])
    def test_a_directory_name_that_could_change_the_command_gets_no_step(self, name: str) -> None:
        step = Installers.step("npm", Directory(name, ("package.json",), ("package-lock.json",)))
        assert isinstance(step, NoStep) and "shell command" in step.reason

    def test_yarn_2_uses_immutable(self, tmp_path: Path) -> None:
        (tmp_path / ".yarnrc.yml").write_text("nodeLinker: pnp\n", encoding="utf-8")
        step = Installers.step("npm", Directory(".", ("package.json",), ("yarn.lock",)), tmp_path)
        assert isinstance(step, InstallStep) and step.args == ("install", "--immutable")

    def test_yarn_1_keeps_frozen_lockfile(self, tmp_path: Path) -> None:
        step = Installers.step("npm", Directory(".", ("package.json",), ("yarn.lock",)), tmp_path)
        assert isinstance(step, InstallStep) and step.args == ("install", "--frozen-lockfile")

    def test_requirements_without_hashes_install_without_requiring_them(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "requirements.txt").write_text("requests==2.32.3\n", encoding="utf-8")
        step = Installers.step("pypi", Directory(".", (), ("requirements.txt",)), tmp_path)
        assert isinstance(step, InstallStep) and "--require-hashes" not in step.args
        assert "--generate-hashes" in step.why

    def test_requirements_with_hashes_require_them(self, tmp_path: Path) -> None:
        (tmp_path / "requirements.txt").write_text(
            "requests==2.32.3 --hash=sha256:" + "a" * 64 + "\n", encoding="utf-8"
        )
        step = Installers.step("pypi", Directory(".", (), ("requirements.txt",)), tmp_path)
        assert isinstance(step, InstallStep) and "--require-hashes" in step.args

    def test_workspace_members_under_a_root_lockfile_need_no_note(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        (tmp_path / ".github" / "workflows").mkdir(parents=True)
        (tmp_path / "package.json").write_text('{"workspaces": ["packages/*"]}\n', encoding="utf-8")
        (tmp_path / "package-lock.json").write_text("{}\n", encoding="utf-8")
        for member in ("a", "b"):
            (tmp_path / "packages" / member).mkdir(parents=True)
            (tmp_path / "packages" / member / "package.json").write_text("{}\n", encoding="utf-8")
        code, result = run(capsys, tmp_path, "ci", "github")
        assert code == 0
        assert [s["directory"] for s in result["install_steps"]] == ["."]
        assert not [s for s in result["no_install_step"] if s["directory"].startswith("packages/")]


class HelperHttpError:
    @staticmethod
    def http_error(code: int, headers: dict[str, str]) -> urllib.error.HTTPError:
        message = Message()
        for key, value in headers.items():
            message[key] = value
        return urllib.error.HTTPError(
            "https://api.github.com/x", code, "x", message, io.BytesIO(b"{}")
        )


http_error = HelperHttpError.http_error


class TestTheCodeHost:
    def test_a_rate_limit_is_waited_out_then_retried(self, monkeypatch: pytest.MonkeyPatch) -> None:
        host = CodeHost(Remote("github", "github.com", "a/b"), "t")
        answers: list[Any] = [
            http_error(403, {"x-ratelimit-remaining": "0", "retry-after": "2"}),
            http_error(429, {"retry-after": "1"}),
        ]
        waited: list[float] = []

        def fake_urlopen(req: Any, timeout: float) -> Any:
            if answers:
                raise answers.pop(0)

            class Response(io.BytesIO):
                def __enter__(self) -> Response:
                    return self

                def __exit__(self, *exc: object) -> None:
                    return None

            return Response(b'{"ok": true}')

        monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
        monkeypatch.setattr("time.sleep", waited.append)
        assert host.request("GET", "user") == {"ok": True}
        assert waited == [2.0, 1.0]

    def test_an_open_pull_request_from_the_branch_is_returned(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.integrate.codehost import HostRefused

        host = CodeHost(Remote("github", "github.com", "acme/app"), "t")

        def request(method: str, path: str, body: Any = None) -> Any:
            if method == "POST":
                raise HostRefused(422, "A pull request already exists")
            assert "head=acme:cordon/integrate" in path
            return [{"html_url": "https://github.com/acme/app/pull/7"}]

        monkeypatch.setattr(host, "request", request)
        assert (
            host.open_change("cordon/integrate", "main", "t", "b")
            == "https://github.com/acme/app/pull/7"
        )

    def test_forks_archives_and_empty_repositories_are_left_out(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        host = CodeHost(Remote("github", "github.com", "-"), "t")
        batch = [
            {"full_name": "acme/keep", "size": 10},
            {"full_name": "acme/fork", "fork": True},
            {"full_name": "acme/old", "archived": True},
            {"full_name": "acme/empty", "size": 0},
        ]
        monkeypatch.setattr(host, "request", lambda method, path, body=None: batch)
        assert host.repositories("acme") == ["acme/keep"]


class TestRolloutState:
    def test_the_state_file_is_written_atomically(self, tmp_path: Path) -> None:
        from cordon_scanner.integrate.rollout import Rollout

        state = tmp_path / "state.json"
        rollout = Rollout(lambda root: None, state)  # type: ignore[arg-type, return-value]
        rollout._save_state({"acme/a": {"result": "opened", "detail": "x"}})
        assert json.loads(state.read_text(encoding="utf-8"))["acme/a"]["result"] == "opened"
        assert not [p for p in tmp_path.iterdir() if p.name.startswith(".cordon-")]
