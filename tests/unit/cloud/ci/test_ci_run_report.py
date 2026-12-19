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
