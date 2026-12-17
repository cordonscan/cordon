"""`ci-run`: the files a pipeline run built and used are hashed here and only their names and hashes are sent."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud import CloudError
from cordon_scanner.cloud.auth import Credentials
from cordon_scanner.cloud.ci.ci_run import CiRunReport

MARKER = b"CUSTOMER_FILE_CONTENT_9d2e7a"


class Wire:
    """A transport that records what it was sent and answers as told."""

    def __init__(self, status: int = 201, answer: dict[str, Any] | None = None) -> None:
        self.status = status
        self.answer = answer if answer is not None else {"data": {"recorded": True}}
        self.sent: list[tuple[str, str, dict[str, str], bytes | None]] = []

    def __call__(self, method: str, url: str, *, body: bytes | None, headers: dict[str, str]):
        self.sent.append((method, url, headers, body))
        return self.status, json.dumps(self.answer).encode()


class Fixtures:
    """The cloud credentials and the two files every test here sends."""

    @pytest.fixture
    def credentials(self) -> Credentials:
        return Credentials(
            url="https://api.cordon.test",
            org="acme",
            access_token="at-1",
            refresh_token="rt-1",
            expires_at=2e9,
            subject="ci",
            policy_keys={},
        )

    @pytest.fixture
    def files(self, tmp_path: Path) -> dict[str, Path]:
        made = {"wheel": tmp_path / "pkg.whl", "lock": tmp_path / "lock.txt"}
        made["wheel"].write_bytes(b"wheel-bytes" + MARKER)
        made["lock"].write_bytes(b"lock-bytes")
        return made


class TestTheFilesAreHashedHere(Fixtures):
    def test_a_named_file_is_its_name_and_the_sha256_of_its_bytes(self, files):
        got = CiRunReport.artifact(f"app.whl={files['wheel']}")
        assert got == {
            "name": "app.whl",
            "sha256": "sha256:" + hashlib.sha256(b"wheel-bytes" + MARKER).hexdigest(),
        }

    def test_a_bare_path_is_named_by_its_file_name(self, files):
        assert CiRunReport.artifact(str(files["lock"]))["name"] == "lock.txt"

    @pytest.mark.parametrize("spec", ["", "=x", "name=/no/such/file", "/no/such/file"])
    def test_a_spec_that_is_not_a_file_is_refused(self, spec):
        with pytest.raises(CloudError, match="not NAME=PATH of a file"):
            CiRunReport.artifact(spec)

    def test_more_than_a_thousand_files_are_refused_before_any_is_read(self):
        with pytest.raises(CloudError, match="at most 1000"):
            CiRunReport.body("p", "r", ["a=/x"] * 1001, [])


class TestWhatIsSent(Fixtures):
    def test_the_body_has_the_names_and_hashes_and_none_of_the_content(self, files, credentials):
        wire = Wire()
        body = CiRunReport.body(
            "release", "run-1", [f"w={files['wheel']}"], [f"l={files['lock']}"], "c0ffee1"
        )
        CiRunReport.send(credentials, body, transport=wire)
        method, url, headers, raw = wire.sent[0]
        assert (method, url) == ("POST", "https://api.cordon.test/v1/ci/runs")
        assert headers["Authorization"] == "Bearer at-1"
        sent = json.loads(raw or b"")
        assert (sent["pipeline"], sent["run"], sent["revision"]) == ("release", "run-1", "c0ffee1")
        assert [a["name"] for a in sent["built"]] == ["w"] and [
            a["name"] for a in sent["used"]
        ] == ["l"]
        assert MARKER not in (raw or b"")

    def test_no_revision_is_left_out_not_sent_empty(self):
        assert "revision" not in CiRunReport.body("p", "r", [], [])

    def test_a_refusal_is_raised_with_the_cloud_reason(self, credentials):
        wire = Wire(409, {"error": "conflict", "detail": "recorded with other contents"})
        with pytest.raises(CloudError, match="the run was refused: conflict"):
            CiRunReport.send(credentials, {"pipeline": "p", "run": "r"}, transport=wire)

    def test_the_answer_is_the_data_the_cloud_returned(self, credentials):
        wire = Wire(200, {"data": {"recorded": False}})
        assert CiRunReport.send(credentials, {}, transport=wire) == {"recorded": False}


class TestTheStepThatUsedTheFiles(Fixtures):
    def test_a_step_is_sent_on_every_used_file_and_never_on_a_built_one(self, files):
        body = CiRunReport.body(
            "p",
            "r",
            [f"w={files['wheel']}"],
            [f"l={files['lock']}", f"x={files['wheel']}"],
            "",
            "Install",
        )
        assert [a.get("step") for a in body["used"]] == ["Install", "Install"]
        assert "step" not in body["built"][0]

    def test_a_run_that_names_no_step_sends_none(self, files):
        body = CiRunReport.body("p", "r", [], [f"l={files['lock']}"])
        assert "step" not in body["used"][0]

    def test_the_longest_step_is_taken(self, files):
        body = CiRunReport.body("p", "r", [], [f"l={files['lock']}"], "", "s" * 120)
        assert body["used"][0]["step"] == "s" * 120

    @pytest.mark.parametrize(
        "step", ["", "s" * 121, "a\nb", "a\tb", "bell\x07", "nul\x00", " padded", "padded "]
    )
    def test_a_step_the_cloud_would_refuse_is_refused_here_before_any_file_is_read(self, step):
        with pytest.raises(CloudError, match="a step is 1 to 120 characters"):
            CiRunReport.body("p", "r", [], ["/no/such/file"], "", step)

    def test_a_step_with_no_used_files_is_refused(self, files):
        with pytest.raises(CloudError, match="give the files with --used"):
            CiRunReport.body("p", "r", [f"w={files['wheel']}"], [], "", "Install")

    def test_the_step_travels_in_the_upload_and_the_content_does_not(self, files, credentials):
        wire = Wire()
        body = CiRunReport.body("p", "r", [], [f"l={files['lock']}"], "", "Install")
        CiRunReport.send(credentials, body, transport=wire)
        raw = wire.sent[0][3] or b""
        assert json.loads(raw)["used"][0]["step"] == "Install" and MARKER not in raw


class TestTheCommandTakesTheStep(Fixtures):
    def test_the_step_flag_reaches_the_upload(self, files, credentials, monkeypatch, capsys):
        import argparse

        from cordon_scanner.cli.commands.account.ci_run import CiRunCommand
        from cordon_scanner.cloud import auth

        sent: list[dict[str, Any]] = []
        monkeypatch.setattr(auth.CloudAuth, "current", staticmethod(lambda url: credentials))
        monkeypatch.setattr(
            CiRunReport,
            "send",
            staticmethod(lambda creds, body, **kw: sent.append(body) or {"recorded": True}),
        )
        parser = argparse.ArgumentParser()
        CiRunCommand.add_parser(parser.add_subparsers())
        args = parser.parse_args(
            [
                "ci-run",
                "--pipeline",
                "p",
                "--run",
                "r",
                "--used",
                f"l={files['lock']}",
                "--step",
                "Install",
            ]
        )
        assert CiRunCommand.run(args) == 0
        assert sent[0]["used"][0]["step"] == "Install"
        capsys.readouterr()

    def test_a_bad_step_exits_with_the_config_error_and_sends_nothing(
        self, files, credentials, monkeypatch, capsys
    ):
        import argparse

        from cordon_scanner.cli.commands.account.ci_run import CiRunCommand

        parser = argparse.ArgumentParser()
        CiRunCommand.add_parser(parser.add_subparsers())
        args = parser.parse_args(
            [
                "ci-run",
                "--pipeline",
                "p",
                "--run",
                "r",
                "--used",
                f"l={files['lock']}",
                "--step",
                "a\nb",
            ]
        )
        assert CiRunCommand.run(args) != 0
        assert "a step is 1 to 120 characters" in capsys.readouterr().out
