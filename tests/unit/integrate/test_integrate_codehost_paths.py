"""The code host's own paths: reading a remote, the tokens and addresses each host takes, the request (refused unless https, the
rate limit waited out or given up on, the host's refusal named), and the calls a rollout makes (default branch, pull or merge
request, the repositories of an organisation or group)."""

from __future__ import annotations

import io
import urllib.error
from email.message import Message
from typing import Any

import pytest

from cordon_scanner.foundation.errors import ConfigError
from cordon_scanner.integrate.codehost import CodeHost, HostRefused, Remote

GITHUB = Remote("github", "github.com", "acme/app")
GITLAB = Remote("gitlab", "gitlab.com", "acme/app")


class Net:
    """`urlopen` replaced by a queue of answers: bytes are a 200 reply, an exception is raised."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, *answers: Any) -> None:
        self.answers = list(answers)
        self.seen: list[Any] = []
        self.slept: list[float] = []
        monkeypatch.setattr("urllib.request.urlopen", self.urlopen)
        monkeypatch.setattr("time.sleep", self.slept.append)

    def urlopen(self, req: Any, timeout: float) -> Any:
        self.seen.append(req)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return Net.Reply(answer)

    class Reply(io.BytesIO):
        def __enter__(self) -> Net.Reply:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

    @staticmethod
    def error(code: int, body: bytes = b"{}", **headers: str) -> urllib.error.HTTPError:
        message = Message()
        for key, value in headers.items():
            message[key.replace("_", "-")] = value
        return urllib.error.HTTPError(
            "https://api.github.com/x", code, "x", message, io.BytesIO(body)
        )


class TestTheRemote:
    @pytest.mark.parametrize(
        ("url", "kind", "host", "path"),
        [
            ("https://github.com/acme/app.git", "github", "github.com", "acme/app"),
            (
                "git@gitlab.example.com:team/sub/app.git",
                "gitlab",
                "gitlab.example.com",
                "team/sub/app",
            ),
            ("https://user@GitHub.com/acme/app/", "github", "github.com", "acme/app"),
        ],
    )
    def test_a_remote_is_read_into_its_host_and_path(
        self, url: str, kind: str, host: str, path: str
    ) -> None:
        remote = Remote.parse(url)
        assert (remote.kind, remote.host, remote.path) == (kind, host, path)
        assert remote.clone_url == f"https://{host}/{path}.git"

    def test_a_remote_that_is_no_address_is_refused(self) -> None:
        with pytest.raises(ConfigError, match="cannot read the code host"):
            Remote.parse("/a/local/folder")


class TestTheTokens:
    def test_a_host_with_no_token_is_refused_and_names_the_variable(self) -> None:
        with pytest.raises(ConfigError, match="needs a token"):
            CodeHost(GITHUB, "")

    def test_gitlab_takes_its_own_token_and_github_either_of_two(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for name in ("GITLAB_TOKEN", "GITHUB_TOKEN", "GH_TOKEN"):
            monkeypatch.delenv(name, raising=False)
        monkeypatch.setenv("GITLAB_TOKEN", "lab")
        assert CodeHost.for_remote(GITLAB).token == "lab"
        monkeypatch.setenv("GH_TOKEN", "gh")
        assert CodeHost.for_remote(GITHUB).token == "gh"
        monkeypatch.setenv("GITHUB_TOKEN", "hub")
        assert CodeHost.for_remote(GITHUB).token == "hub"

    def test_git_gets_the_token_as_a_header_for_that_host_only(self) -> None:
        github = CodeHost(GITHUB, "t").git_auth()
        gitlab = CodeHost(GITLAB, "t").git_auth()
        assert github["GIT_CONFIG_KEY_0"] == "http.https://github.com/.extraheader"
        assert github["GIT_CONFIG_VALUE_0"] != gitlab["GIT_CONFIG_VALUE_0"]
        assert gitlab["GIT_CONFIG_KEY_0"] == "http.https://gitlab.com/.extraheader"


class TestTheAddress:
    def test_each_host_has_its_api_and_the_environment_may_name_another(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for name in ("CI_API_V4_URL", "GITHUB_API_URL"):
            monkeypatch.delenv(name, raising=False)
        assert CodeHost(GITHUB, "t").api == "https://api.github.com"
        assert CodeHost(GITLAB, "t").api == "https://gitlab.com/api/v4"
        assert (
            CodeHost(Remote("github", "ghe.example.com", "a/b"), "t").api
            == "https://ghe.example.com/api/v3"
        )
        monkeypatch.setenv("GITHUB_API_URL", "https://ghe.example.com/api/v3")
        monkeypatch.setenv("CI_API_V4_URL", "https://lab.example.com/api/v4")
        assert CodeHost(GITHUB, "t").api == "https://ghe.example.com/api/v3"
        assert (
            CodeHost(Remote("github", "other.example.com", "a/b"), "t").api
            == "https://ghe.example.com/api/v3"
        )
        assert CodeHost(GITLAB, "t").api == "https://lab.example.com/api/v4"

    def test_a_token_is_never_sent_over_plain_http(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("GITHUB_API_URL", "http://api.example.com")
        with pytest.raises(ConfigError, match="not https"):
            CodeHost(GITHUB, "t").request("GET", "user")


class TestTheRequest:
    def test_gitlab_is_asked_with_its_header_and_an_empty_answer_is_none(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        net = Net(monkeypatch, b"")
        assert CodeHost(GITLAB, "secret").request("POST", "x", {"a": 1}) is None
        sent = net.seen[0]
        assert sent.get_header("Private-token") == "secret"
        assert sent.data == b'{"a": 1}'

    def test_a_host_that_keeps_limiting_is_given_up_on_after_the_retries(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        net = Net(
            monkeypatch, *[Net.error(429, retry_after="1") for _ in range(CodeHost.RETRIES + 1)]
        )
        with pytest.raises(ConfigError, match="rate-limiting this token"):
            CodeHost(GITHUB, "t").request("GET", "user")
        assert net.slept == [1.0] * CodeHost.RETRIES

    def test_a_refusal_is_named_with_the_status_and_what_the_host_said(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Net(monkeypatch, Net.error(404, b"no such repo"))
        with pytest.raises(
            HostRefused, match="answered 404 to GET /repos/a/b: no such repo"
        ) as caught:
            CodeHost(GITHUB, "t").request("GET", "repos/a/b")
        assert caught.value.status == 404

    def test_a_forbidden_with_no_sign_of_a_limit_is_a_refusal_not_a_wait(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Net(monkeypatch, Net.error(403, b"forbidden"))
        with pytest.raises(HostRefused):
            CodeHost(GITHUB, "t").request("GET", "user")

    @pytest.mark.parametrize("failure", [urllib.error.URLError("no route"), OSError("down")])
    def test_a_host_that_cannot_be_reached_is_named(
        self, monkeypatch: pytest.MonkeyPatch, failure: Exception
    ) -> None:
        Net(monkeypatch, failure)
        with pytest.raises(ConfigError, match=r"cannot reach https://api\.github\.com"):
            CodeHost(GITHUB, "t").request("GET", "user")

    def test_the_wait_is_the_hosts_retry_after_else_its_reset_else_ten_seconds(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("time.time", lambda: 1000.0)
        cases = [
            ({"retry_after": "7"}, 7.0),
            ({"x_ratelimit_reset": "1030"}, 30.0),
            ({"x_ratelimit_reset": "900"}, 1.0),
            ({"retry_after": "soon"}, 10.0),
            ({}, 10.0),
        ]
        for headers, expected in cases:
            error = Net.error(429, **headers)
            try:
                assert CodeHost._wait(error) == expected
            finally:
                error.close()  # an unclosed error body is a ResourceWarning, which the suite turns into a failure on newer Pythons


class TestTheCalls:
    def test_the_default_branch_is_read_from_either_host_and_main_when_unnamed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        net = Net(monkeypatch, b'{"default_branch": "trunk"}', b"{}")
        assert CodeHost(GITHUB, "t").default_branch() == "trunk"
        assert CodeHost(GITLAB, "t").default_branch() == "main"
        assert net.seen[1].full_url.endswith("/projects/acme%2Fapp")

    def test_a_merge_request_is_opened_on_gitlab_and_its_address_returned(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        net = Net(monkeypatch, b'{"web_url": "https://gitlab.com/acme/app/-/merge_requests/3"}')
        assert (
            CodeHost(GITLAB, "t").open_change("h", "main", "T", "B")
            == "https://gitlab.com/acme/app/-/merge_requests/3"
        )
        assert net.seen[0].full_url.endswith("/projects/acme%2Fapp/merge_requests")

    def test_a_pull_request_is_opened_on_github(self, monkeypatch: pytest.MonkeyPatch) -> None:
        Net(monkeypatch, b'{"html_url": "https://github.com/acme/app/pull/1"}')
        assert (
            CodeHost(GITHUB, "t").open_change("h", "main", "T", "B")
            == "https://github.com/acme/app/pull/1"
        )

    def test_a_refusal_other_than_already_open_is_raised_and_so_is_one_with_no_open_request(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Net(monkeypatch, Net.error(500, b"oops"))
        with pytest.raises(HostRefused, match="500"):
            CodeHost(GITHUB, "t").open_change("h", "main", "T", "B")
        Net(monkeypatch, Net.error(422, b"exists"), b"[]")
        with pytest.raises(HostRefused, match="422"):
            CodeHost(GITHUB, "t").open_change("h", "main", "T", "B")

    def test_a_groups_projects_are_listed_without_archived_empty_or_forked_ones_and_across_pages(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        first = b"[" + b",".join(b'{"path_with_namespace": "g/p%d"}' for i in range(100)) + b"]"
        second = (
            b'[{"path_with_namespace": "g/keep"}, {"path_with_namespace": "g/old", "archived": true},'
            b' {"path_with_namespace": "g/empty", "empty_repo": true},'
            b' {"path_with_namespace": "g/fork", "forked_from_project": {"id": 1}}]'
        )
        net = Net(monkeypatch, first, second)
        found = CodeHost(GITLAB, "t").repositories("g")
        assert len(found) == 101
        assert found[-1] == "g/keep"
        assert "page=2" in net.seen[1].full_url
