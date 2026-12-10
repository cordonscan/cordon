"""`explain-blocks` asks the platform once for the explanations of a gate's blocked artifacts, and the action hands them to `pr-comment`.

A recorded action run: with a platform that answers a BLOCK the comment carries the platform's actions with its console links; with no
platform (or no token) the reasons line; an answer that does not hold together shows no actions. The token travels in the environment
only and never reaches the step's output."""

from __future__ import annotations

import argparse
import base64
import io
import json
from pathlib import Path
from typing import Any, ClassVar

import pytest

from cordon_scanner.cli.commands.decision.explain_blocks import ExplainBlocksCommand
from cordon_scanner.cli.commands.decision.pr_comment import PrCommentCommand
from cordon_scanner.cloud.transport import CloudTransport
from cordon_scanner.decide.decision.outcome import Decision, Explanation, PolicyRef, Reason
from support import ROOT
from unit.cloud.agent.explain.platform_actions.test_platform_actions import CONSOLE, Recorded

TOKEN = "cdn_ci_s3cr3t-token-value"
DIGEST = "sha256:" + "1" * 64
OTHER = "sha256:" + "2" * 64


class Platform:
    """The recorded platform: its answers to POST /v1/decide, and what it was asked."""

    def __init__(self) -> None:
        self.sent: list[dict[str, Any]] = []
        self.answer: tuple[int, dict[str, Any]] = (200, {})

    def transport(
        self, method: str, url: str, *, body: bytes | None, headers: dict[str, str]
    ) -> Any:
        self.sent.append(
            {
                "method": method,
                "url": url,
                "body": json.loads(body or b"{}"),
                "auth": headers.get("Authorization"),
            }
        )
        status, document = self.answer
        return status, json.dumps(document).encode()

    @staticmethod
    def envelope(digest: str, state: str) -> dict[str, Any]:
        algorithm, _, value = digest.partition(":")
        statement = {
            "subject": [{"name": "pkg:npm/left-pad", "digest": {algorithm: value}}],
            "predicate": {"state": state},
        }
        return {
            "payload": base64.b64encode(json.dumps(statement).encode()).decode(),
            "signatures": [],
        }

    @classmethod
    def entry(
        cls,
        digest: str = DIGEST,
        state: str = "BLOCK",
        explanation: Any = None,
        signed: str | None = None,
    ) -> dict[str, Any]:
        return {
            "index": 0,
            "subject": "pkg:npm/left-pad",
            "digest": digest,
            "state": state,
            "reasons": ["R201"],
            "decision_id": "d_01HZZZZZZZZZZZZZZZZZZZZZZZ",
            "explanation": Recorded.block() if explanation is None else explanation,
            "envelope": cls.envelope(signed or digest, state),
        }


class Run:
    QUESTION: ClassVar[dict[str, Any]] = {
        "context": {"environment": "ci"},
        "artifacts": [
            {
                "kind": "package",
                "subject_id": "pkg:npm/left-pad",
                "version": "1.3.0",
                "digest": DIGEST,
            }
        ],
    }

    @classmethod
    def explain(
        cls,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        platform: Platform | None,
        *,
        url: bool = True,
        token: bool = True,
    ) -> tuple[dict[str, Any], str]:
        for name in ("CORDON_CLOUD_URL", "CORDON_TOKEN"):
            monkeypatch.delenv(name, raising=False)
        if url:
            monkeypatch.setenv("CORDON_CLOUD_URL", "https://api.northwind.example")
        if token:
            monkeypatch.setenv("CORDON_TOKEN", TOKEN)
        if platform is not None:
            original = CloudTransport.request

            def request(method: str, url: str, **kwargs: Any) -> Any:
                return original(method, url, **{**kwargs, "transport": platform.transport})

            monkeypatch.setattr(CloudTransport, "request", staticmethod(request))
        out, err = tmp_path / "cordon-explanation.json", io.StringIO()
        args = argparse.Namespace(out=str(out))
        assert ExplainBlocksCommand.run(args, io.StringIO(json.dumps(cls.QUESTION)), err) == 0
        return json.loads(out.read_text(encoding="utf-8")), err.getvalue()

    @staticmethod
    def comment(tmp_path: Path, explanations: dict[str, Any]) -> str:
        decision = Decision(
            state="BLOCK",
            reason_codes=("R201",),
            explanation=Explanation("Blocked.", (Reason("R201", "a finding"),)),
            obligations=(),
            inputs_digest="sha256:" + "b" * 64,
            policy=PolicyRef("default", 1, "sha256:" + "c" * 64),
        )
        document = {
            "state": "BLOCK",
            "passes": False,
            "decisions": [
                {"subject": "pkg:npm/left-pad", "digest": DIGEST, "decision": decision.to_json()}
            ],
        }
        shown = tmp_path / "explanations.json"
        shown.write_text(json.dumps(explanations), encoding="utf-8")
        out = io.StringIO()
        args = argparse.Namespace(
            explanation=str(shown), owner=None, pr="a/b#1", notification_out=None
        )
        assert PrCommentCommand.run(args, io.StringIO(json.dumps(document)), out) == 0
        return out.getvalue()


class TestThePlatformAnswersABlock:
    def test_the_comment_carries_the_platforms_actions_with_its_console_links(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        platform = Platform()
        platform.answer = (200, {"decisions": [Platform.entry()], "incomplete": []})
        found, _ = Run.explain(tmp_path, monkeypatch, platform)
        assert list(found) == [DIGEST]
        body = Run.comment(tmp_path, found)
        assert f"[Request an exception]({CONSOLE}/exceptions?ask=1)" in body
        assert f"[Report a false positive]({CONSOLE}/findings/f_1)" in body

    def test_the_question_is_the_one_the_gate_read_and_the_token_is_a_bearer(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        platform = Platform()
        platform.answer = (200, {"decisions": [Platform.entry()], "incomplete": []})
        Run.explain(tmp_path, monkeypatch, platform)
        (sent,) = platform.sent
        assert sent["url"] == "https://api.northwind.example/v1/decide"
        assert sent["auth"] == f"Bearer {TOKEN}"
        assert sent["body"]["artifacts"] == [
            {"subject": "pkg:npm/left-pad", "version": "1.3.0", "digest": DIGEST}
        ]
        assert sent["body"]["context"]["environment"] == "ci"

    def test_the_token_never_appears_in_the_steps_output_or_the_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        platform = Platform()
        platform.answer = (200, {"decisions": [Platform.entry()], "incomplete": []})
        found, err = Run.explain(tmp_path, monkeypatch, platform)
        assert TOKEN not in err and TOKEN not in json.dumps(found)
        platform.answer = (500, {"error": TOKEN})
        found, err = Run.explain(tmp_path, monkeypatch, platform)
        assert TOKEN not in err and found == {}


class TestWithoutAPlatformTheCommentKeepsTheReasonsLine:
    @pytest.mark.parametrize(("url", "token"), [(False, True), (True, False), (False, False)])
    def test_no_platform_or_no_token_asks_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, url: bool, token: bool
    ) -> None:
        platform = Platform()
        found, _ = Run.explain(tmp_path, monkeypatch, platform, url=url, token=token)
        assert found == {} and not platform.sent
        body = Run.comment(tmp_path, found)
        assert "reasons#R201" in body and "](" not in body


class TestAnAnswerThatDoesNotHoldTogetherShowsNoActions:
    @pytest.mark.parametrize(
        "entry",
        [
            Platform.entry(digest=OTHER),
            Platform.entry(state="ALLOW"),
            Platform.entry(signed=OTHER),
            {**Platform.entry(), "envelope": {"payload": "not-base64!"}},
            {**Platform.entry(), "envelope": None},
            Platform.entry(explanation={"actions": None}) | {"explanation": None},
        ],
        ids=[
            "other-digest",
            "not-a-block",
            "envelope-about-another-digest",
            "bad-envelope",
            "no-envelope",
            "no-explanation",
        ],
    )
    def test_it_is_not_kept(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, entry: dict[str, Any]
    ) -> None:
        platform = Platform()
        platform.answer = (200, {"decisions": [entry], "incomplete": []})
        found, _ = Run.explain(tmp_path, monkeypatch, platform)
        assert found == {}
        assert CONSOLE not in Run.comment(tmp_path, found)

    def test_a_refusal_or_an_unreachable_platform_is_no_answer(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        platform = Platform()
        platform.answer = (401, {"error": "no"})
        assert Run.explain(tmp_path, monkeypatch, platform)[0] == {}


class TestTheActionStep:
    text = (ROOT / "action" / "action.yml").read_text(encoding="utf-8")
    step = text.split("Ask the platform why each artifact was blocked", 1)[1].split(
        "\n    - name:", 1
    )[0]

    def test_the_token_is_masked_and_travels_in_the_environment_only(self) -> None:
        assert "CORDON_TOKEN: ${{ inputs.token }}" in self.step
        assert "::add-mask::$CORDON_TOKEN" in self.step
        assert "${{ inputs.token }}" not in self.step.split("run: |", 1)[1]
        assert "--token" not in self.step

    def test_the_step_is_skipped_without_a_platform_or_a_token(self) -> None:
        assert '[ -n "$CORDON_CLOUD_URL" ] && [ -n "$CORDON_TOKEN" ]' in self.step

    def test_the_comment_step_passes_the_explanations_to_pr_comment(self) -> None:
        comment = self.text.split("Comment the decisions on the pull request", 1)[1].split(
            "\n    - name:", 1
        )[0]
        assert "--explanation cordon-explanation.json" in comment


class TestTheAnnotationStep:
    text = (ROOT / "action" / "action.yml").read_text(encoding="utf-8")
    step = text.split("Annotate each decision with its id", 1)[1].split("\n    - name:", 1)[0]

    def test_it_runs_in_decide_mode_always_and_prints_the_commands_to_the_log(self) -> None:
        assert "always() && inputs.mode == 'decide'" in self.step
        assert "--annotations-out cordon-annotations.txt" in self.step
        assert "cat cordon-annotations.txt" in self.step

    def test_the_command_writes_one_annotation_per_blocked_decision_with_its_id(
        self, tmp_path: Path
    ) -> None:
        decision = Decision(
            state="BLOCK",
            reason_codes=("R201",),
            explanation=Explanation("Blocked.", (Reason("R201", "a finding"),)),
            obligations=(),
            inputs_digest="sha256:" + "b" * 64,
            policy=PolicyRef("default", 1, "sha256:" + "c" * 64),
        )
        document = {
            "state": "BLOCK",
            "passes": False,
            "decisions": [
                {"subject": "pkg:npm/left-pad", "digest": DIGEST, "decision": decision.to_json()}
            ],
        }
        out = tmp_path / "cordon-annotations.txt"
        args = argparse.Namespace(
            explanation=None,
            owner=None,
            pr="a/b#0",
            notification_out=None,
            annotations_out=str(out),
        )
        PrCommentCommand.run(args, io.StringIO(json.dumps(document)), io.StringIO())
        (line,) = out.read_text(encoding="utf-8").splitlines()
        assert (
            line.startswith("::error title=Cordon BLOCK R201::pkg:npm/left-pad")
            and "[decision sha256:" + "b" * 64 in line
        )
