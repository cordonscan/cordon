"""The small branches of the integrate package that no other test reached: the guide's upload text, installers for tools
Cordon does not wrap, the managed block with no newline or no end marker, and the reachability probe's three answers."""

from __future__ import annotations

import io
import urllib.error
from email.message import Message
from typing import Any

import pytest

from cordon_scanner.integrate.ci import JobSettings
from cordon_scanner.integrate.guide import Guide
from cordon_scanner.integrate.installers import Installers, NoStep
from cordon_scanner.integrate.managed import Change, ManagedBlock
from cordon_scanner.integrate.reachability import Reachability


class TestTheGuidesCloudText:
    def test_an_uploading_job_says_it_holds_no_secret_and_sends_only_an_upload_token(self) -> None:
        lines = Guide._results_and_cloud(JobSettings(upload=True), ["github"])  # noqa: SLF001
        text = "\n".join(lines)
        assert "No Cordon secret is stored" in text
        assert "can only upload" in text
        assert "CORDON_ID_TOKEN" not in text

    def test_an_uploading_azure_job_is_told_how_to_pass_its_identity_token(self) -> None:
        text = "\n".join(Guide._results_and_cloud(JobSettings(upload=True), ["azure"]))  # noqa: SLF001
        assert "CORDON_ID_TOKEN" in text
        assert "addSpnToEnvironment" in text

    def test_a_job_that_does_not_upload_says_how_to_start(self) -> None:
        text = "\n".join(Guide._results_and_cloud(JobSettings(upload=False), ["github"]))  # noqa: SLF001
        assert "Results stay in the pipeline" in text
        assert "No Cordon secret" not in text


class TestToolsCordonDoesNotWrap:
    @pytest.mark.parametrize("lockfile", ["bun.lock", "bun.lockb"])
    def test_bun_is_recorded_as_not_wrapped_with_its_reason(self, lockfile: str) -> None:
        step = Installers._npm("web", {lockfile})  # noqa: SLF001
        assert isinstance(step, NoStep)
        assert "Bun is not wrapped" in step.reason

    def test_pipenv_is_recorded_as_not_wrapped_and_a_directory_with_neither_gets_nothing(self) -> None:
        step = Installers._pypi("api", {"Pipfile.lock"})  # noqa: SLF001
        assert isinstance(step, NoStep)
        assert "Pipenv is not wrapped" in step.reason
        assert Installers._pypi("api", set()) is None  # noqa: SLF001
        assert Installers._npm("web", set()) is None  # noqa: SLF001


class TestTheManagedBlockAtItsEdges:
    def test_a_body_with_no_final_newline_is_wrapped_with_one_and_the_digest_covers_it(self) -> None:
        block = ManagedBlock("#")
        wrapped = block.wrap("job: 1", "0.8.0")
        assert "job: 1\n# cordon:end\n" in wrapped
        found = block.find(wrapped)
        assert found is not None
        assert found.body == "job: 1\n"
        assert found.digest == block.digest("job: 1\n")

    def test_a_begin_marker_with_no_end_marker_is_not_a_block(self) -> None:
        text = "a: 1\n# cordon:begin version=0.8.0 sha256=abc\nb: 2\n"
        assert ManagedBlock("#").find(text) is None

    def test_apply_adds_the_missing_newline_to_the_body_before_writing(self) -> None:
        outcome = ManagedBlock("#").apply("a: 1\n", "job: 1", "0.8.0")
        assert outcome.change is Change.ADD
        assert outcome.text is not None
        assert "job: 1\n# cordon:end\n" in outcome.text

    def test_splitting_text_that_holds_no_block_returns_it_whole(self) -> None:
        assert ManagedBlock("#")._split("a: 1\n") == ("a: 1\n", "", "")  # noqa: SLF001

    def test_removing_from_a_file_that_does_not_exist_is_absent_and_writes_nothing(self) -> None:
        outcome = ManagedBlock("#").remove(None)
        assert outcome.change is Change.ABSENT
        assert outcome.text is None


class _Response:
    status = 204

    def __enter__(self) -> _Response:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class TestTheReachabilityProbe:
    def test_a_host_that_answers_is_reported_with_its_status(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("urllib.request.urlopen", lambda url, timeout: _Response())
        assert Reachability.status("example.test") == (True, "answering (HTTP 204)")

    def test_a_host_that_answers_with_an_error_status_still_answered_and_its_error_is_closed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        body = io.BytesIO(b"no")
        error = urllib.error.HTTPError("https://example.test/", 404, "x", Message(), body)

        def refuse(url: str, timeout: float) -> Any:
            raise error

        monkeypatch.setattr("urllib.request.urlopen", refuse)
        assert Reachability.status("example.test") == (True, "answering (HTTP 404)")
        assert body.closed

    @pytest.mark.parametrize("failure", [urllib.error.URLError("no route"), OSError("down"), TimeoutError("slow")])
    def test_a_host_that_cannot_be_reached_is_reported_as_not_reachable(
        self, monkeypatch: pytest.MonkeyPatch, failure: Exception
    ) -> None:
        def fail(url: str, timeout: float) -> Any:
            raise failure

        monkeypatch.setattr("urllib.request.urlopen", fail)
        answered, what = Reachability.status("example.test")
        assert answered is False
        assert what.startswith("not reachable: ")
