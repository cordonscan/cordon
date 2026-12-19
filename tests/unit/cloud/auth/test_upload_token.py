"""AUTH-6: a pipeline that cannot present its own identity uploads with an upload token (`CORDON_UPLOAD_TOKEN`).

The token is read from the environment only, and only for the upload, after the CI identity and the stored sign-in: a
pipeline with either uses it and the token is not read. It goes only to the configured API (https, or loopback for a
local server), never on a redirect, and never into anything printed, logged or written: the scan's report file, the
terminal, a log line, an error, a credential's repr. A token the cloud refuses, or one that has ended, fails the upload
with a plain sentence naming where to make a new one; it is never skipped in silence. The organisation it uploads to is
`CORDON_ORGANIZATION`, the organisation's name in Cordon, which the cloud checks against the token's own."""

from __future__ import annotations

import json
import logging
from typing import TYPE_CHECKING

import pytest

from cordon_scanner.cli.main import CommandLine
from cordon_scanner.cloud import CloudError, auth

if TYPE_CHECKING:
    from pathlib import Path

API = "https://api.cordon.test"
NOW = 1_800_000_000.0
TOKEN = "cdn_up_" + "5f3a9c" * 8
REFUSED = "the upload token was refused or has ended; make a new one in Tokens and keys"


class FakeCloud:
    """The two endpoints these tests reach: the CI token exchange and the upload. Records every request."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, str, dict[str, str], bytes | None]] = []
        self.scans: list[dict[str, object]] = []
        self.token_response = {
            "access_token": "at-1",
            "token_type": "Bearer",
            "expires_in": 900,
            "refresh_token": "rt-1",
            "org": "acme",
            "subject": "dev@acme.test",
            "policy_keys": {},
        }

    def __call__(
        self, method: str, url: str, *, body: bytes | None, headers: dict[str, str]
    ) -> tuple[int, bytes]:
        self.requests.append((method, url, headers, body))
        path = url.removeprefix(API)
        if path == "/v1/auth/token":
            if b"subject_token=ci-jwt" not in (body or b""):
                return 400, json.dumps({"error": "invalid_grant"}).encode()
            return 200, json.dumps(self.token_response).encode()
        if path == "/v1/scans":
            self.scans.append(json.loads(body or b"{}"))
            return 201, json.dumps(
                {"scan_id": "scn_1", "url": "https://cordon.test/scans/scn_1"}
            ).encode()
        return 404, b"{}"


class CloudFixtures:
    @pytest.fixture(autouse=True)
    def isolated(self, tmp_path, monkeypatch):
        monkeypatch.setenv("CORDON_CONFIG_DIR", str(tmp_path / "config"))
        monkeypatch.setenv("CORDON_CACHE_DIR", str(tmp_path / "cache"))
        monkeypatch.setenv("CORDON_CREDENTIAL_STORE", "file")
        for name in (
            "CORDON_ID_TOKEN",
            "BITBUCKET_STEP_OIDC_TOKEN",
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
            "CORDON_CLOUD_URL",
            "CORDON_UPLOAD_TOKEN",
            "CORDON_ORGANIZATION",
        ):
            monkeypatch.delenv(name, raising=False)

    @pytest.fixture
    def cloud(self, monkeypatch) -> FakeCloud:
        fake = FakeCloud()
        monkeypatch.setattr("cordon_scanner.cloud.transport.CloudTransport._urllib", fake)
        return fake


class CloudHelpers:
    @staticmethod
    def signed_in(cloud: FakeCloud) -> auth.Credentials:
        credentials = auth.CloudAuth._credentials_from(API, cloud.token_response, NOW)
        auth.CloudAuth.save(credentials)
        return credentials


class Pipeline:
    """A pipeline's environment and its scan."""

    @staticmethod
    def environment(monkeypatch: pytest.MonkeyPatch, *, org: str | None = "acme") -> None:
        monkeypatch.setenv("CORDON_UPLOAD_TOKEN", TOKEN)
        if org is None:
            monkeypatch.delenv("CORDON_ORGANIZATION", raising=False)
        else:
            monkeypatch.setenv("CORDON_ORGANIZATION", org)
        monkeypatch.setattr("time.time", lambda: NOW)

    @staticmethod
    def project(tmp_path: Path) -> Path:
        project = tmp_path / "p"
        project.mkdir()
        (project / "a.py").write_text("x = 1\n", encoding="utf-8")
        return project

    @staticmethod
    def scan(project: Path, *extra: str) -> int:
        return CommandLine.main(["scan", str(project), "--upload", "--cloud-url", API, *extra])

    @staticmethod
    def bearers(cloud: FakeCloud) -> list[str]:
        return [
            headers.get("Authorization", "") or headers.get("authorization", "")
            for _, _, headers, _ in cloud.requests
        ]


class RefusingCloud(FakeCloud):
    def __init__(self, status: int) -> None:
        super().__init__()
        self.status = status

    def __call__(self, method, url, *, body, headers):  # type: ignore[no-untyped-def]
        if url == f"{API}/v1/scans":
            self.requests.append((method, url, headers, body))
            return self.status, json.dumps({"error": "invalid_token"}).encode()
        return super().__call__(method, url, body=body, headers=headers)


class TestAPipelineWithNoIdentityUploadsWithTheToken(CloudFixtures):
    def test_the_upload_carries_the_token_to_the_configured_api_and_names_the_organisation(
        self, cloud, tmp_path, monkeypatch
    ) -> None:
        Pipeline.environment(monkeypatch)
        assert Pipeline.scan(Pipeline.project(tmp_path), "--quiet") == 0
        ((method, url, _headers, body),) = cloud.requests
        assert (method, url) == ("POST", f"{API}/v1/scans")
        assert Pipeline.bearers(cloud) == [f"Bearer {TOKEN}"]
        assert json.loads(body or b"{}")["org"] == "acme"

    def test_the_credential_is_for_the_upload_only_and_its_repr_hides_the_token(
        self, monkeypatch
    ) -> None:
        Pipeline.environment(monkeypatch)
        credentials = auth.CloudAuth.for_upload(API)
        assert (
            credentials.upload_only
            and credentials.access_token == TOKEN
            and credentials.org == "acme"
        )
        assert TOKEN not in repr(credentials) and TOKEN not in str(credentials)

    def test_no_other_call_reads_the_token(self, monkeypatch) -> None:
        Pipeline.environment(monkeypatch)
        with pytest.raises(CloudError, match="not signed in"):
            auth.CloudAuth.current(API)

    def test_without_the_organisation_nothing_is_sent_and_the_error_names_the_variable(
        self, cloud, monkeypatch
    ) -> None:
        Pipeline.environment(monkeypatch, org=None)
        with pytest.raises(CloudError, match="CORDON_ORGANIZATION") as refused:
            auth.CloudAuth.for_upload(API)
        assert TOKEN not in str(refused.value)
        assert cloud.requests == []

    @pytest.mark.parametrize("org", ["acme/../x", "-acme", "a" * 64, "acme corp"])
    def test_an_organisation_that_is_not_a_name_is_refused(self, monkeypatch, org: str) -> None:
        Pipeline.environment(monkeypatch, org=org)
        with pytest.raises(CloudError, match="CORDON_ORGANIZATION"):
            auth.CloudAuth.for_upload(API)

    def test_a_blank_token_is_no_token(self, monkeypatch) -> None:
        Pipeline.environment(monkeypatch)
        monkeypatch.setenv("CORDON_UPLOAD_TOKEN", "   ")
        with pytest.raises(CloudError, match="not signed in"):
            auth.CloudAuth.for_upload(API)


class TestTheIdentityAndTheSignInComeFirst(CloudFixtures):
    def test_a_stored_sign_in_is_used_and_the_token_is_not_read(
        self, cloud, tmp_path, monkeypatch
    ) -> None:
        Pipeline.environment(monkeypatch)
        CloudHelpers.signed_in(cloud)
        assert Pipeline.scan(Pipeline.project(tmp_path), "--quiet") == 0
        assert Pipeline.bearers(cloud) == ["Bearer at-1"]

    def test_the_ci_identity_is_used_and_the_token_is_not_read(self, cloud, monkeypatch) -> None:
        Pipeline.environment(monkeypatch)
        monkeypatch.setenv("CORDON_ID_TOKEN", "ci-jwt")
        credentials = auth.CloudAuth.for_upload(API, clock=lambda: NOW)
        assert credentials.access_token == "at-1" and not credentials.upload_only
        assert all(TOKEN not in bearer for bearer in Pipeline.bearers(cloud))


class TestTheTokenGoesNowhereElse(CloudFixtures):
    def test_an_api_that_is_not_https_is_refused_before_anything_is_sent(
        self, cloud, monkeypatch
    ) -> None:
        Pipeline.environment(monkeypatch)
        with pytest.raises(CloudError, match="https"):
            auth.CloudAuth.for_upload("http://api.cordon.test")
        assert cloud.requests == []

    def test_a_redirect_is_not_followed(self, tmp_path, monkeypatch, capsys) -> None:
        Pipeline.environment(monkeypatch)
        moved = RefusingCloud(302)
        monkeypatch.setattr("cordon_scanner.cloud.transport.CloudTransport._urllib", moved)
        assert Pipeline.scan(Pipeline.project(tmp_path), "--quiet") == 0
        assert [url for _, url, _, _ in moved.requests] == [f"{API}/v1/scans"]
        assert "redirect" in capsys.readouterr().err

    def test_the_token_is_in_no_output_no_log_and_no_report_file(
        self, cloud, tmp_path, monkeypatch, capsys, caplog
    ) -> None:
        Pipeline.environment(monkeypatch)
        report = tmp_path / "report.json"
        with caplog.at_level(logging.DEBUG):
            assert (
                Pipeline.scan(
                    Pipeline.project(tmp_path), "--format", "json", "--output", str(report)
                )
                == 0
            )
        printed = capsys.readouterr()
        assert TOKEN not in printed.out + printed.err
        assert TOKEN not in caplog.text
        assert report.exists() and TOKEN not in report.read_text(encoding="utf-8")
        assert TOKEN not in json.dumps(cloud.scans)


class TestARefusedTokenFailsTheUploadInPlainWords(CloudFixtures):
    @pytest.mark.parametrize("status", [401, 403])
    def test_the_upload_fails_with_where_to_make_a_new_one(
        self, tmp_path, monkeypatch, capsys, status
    ) -> None:
        Pipeline.environment(monkeypatch)
        monkeypatch.setattr(
            "cordon_scanner.cloud.transport.CloudTransport._urllib", RefusingCloud(status)
        )
        assert Pipeline.scan(Pipeline.project(tmp_path), "--quiet") == 0
        err = capsys.readouterr().err
        assert f"upload failed: {REFUSED}" in err
        assert TOKEN not in err

    def test_a_refused_sign_in_keeps_its_own_message(self, tmp_path, monkeypatch, capsys) -> None:
        """The plain sentence is about the upload token: a person's refused sign-in is not told to make a token."""
        monkeypatch.setattr("time.time", lambda: NOW)
        refusing = RefusingCloud(401)
        monkeypatch.setattr("cordon_scanner.cloud.transport.CloudTransport._urllib", refusing)
        CloudHelpers.signed_in(refusing)
        assert Pipeline.scan(Pipeline.project(tmp_path), "--quiet") == 0
        err = capsys.readouterr().err
        assert "upload failed" in err and REFUSED not in err
