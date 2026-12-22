"""BP-2-3-CODEX: `agent hook --format codex` reads Codex's PreToolUse input and answers in the only form Codex enforces.

Codex runs the tool when a hook errors, times out, or answers with a field it does not support (`ask`, `approve`, `continue`,
`stopReason`, `suppressOutput`). So the answer is a deny with exactly its three fields or nothing at all; a call that needs
approval is a deny; a call that cannot be read exits 2 with its reason on stderr.
"""

from __future__ import annotations

import argparse
import io
import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cli.commands.decision.agent_hook import AgentHookCommand, HookFormats

DENY_FIELDS = {"hookEventName", "permissionDecision", "permissionDecisionReason"}


class Hook:
    @staticmethod
    def call(payload: object, tmp_path: Path, raw: str | None = None) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        code = AgentHookCommand.run(
            argparse.Namespace(format="codex"),
            stdin=io.StringIO(raw if raw is not None else json.dumps(payload)),
            stdout=out,
            stderr=err,
            store_dir=tmp_path / "no-store",
            cloud=False,
        )
        return code, out.getvalue(), err.getvalue()

    @staticmethod
    def bash(command: str) -> dict[str, Any]:
        return {
            "session_id": "s",
            "cwd": "/work",
            "hook_event_name": "PreToolUse",
            "model": "m",
            "permission_mode": "default",
            "turn_id": "t",
            "tool_use_id": "u",
            "tool_name": "Bash",
            "tool_input": {"command": command},
        }


class TestTheAnswerIsOnlyWhatCodexEnforces:
    def test_a_gated_call_with_no_decision_runtime_is_a_deny_with_exactly_its_three_fields(
        self, tmp_path: Path
    ) -> None:
        code, out, _ = Hook.call(Hook.bash("npm install left-pad"), tmp_path)
        assert code == 0
        body = json.loads(out)
        assert set(body) == {"hookSpecificOutput"}
        assert set(body["hookSpecificOutput"]) == DENY_FIELDS
        assert body["hookSpecificOutput"]["hookEventName"] == "PreToolUse"
        assert body["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert body["hookSpecificOutput"]["permissionDecisionReason"] == AgentHookCommand.NO_RUNTIME

    def test_a_call_cordon_does_not_gate_prints_nothing_and_exits_0(self, tmp_path: Path) -> None:
        payload = {**Hook.bash("ls"), "tool_name": "Read", "tool_input": {"path": "a"}}
        assert Hook.call(payload, tmp_path) == (0, "", "")

    def test_an_apply_patch_call_is_not_decided_here(self, tmp_path: Path) -> None:
        payload = {**Hook.bash("*** Begin Patch"), "tool_name": "apply_patch"}
        assert Hook.call(payload, tmp_path) == (0, "", "")

    @pytest.mark.parametrize("decision", ["ask", "block", "approve", "", None, "ALLOW", "defer"])
    def test_anything_that_is_not_an_allow_is_a_deny_never_an_ask(self, decision: object) -> None:
        answer = {
            "hookSpecificOutput": {
                "permissionDecision": decision,
                "permissionDecisionReason": "needs approval",
            }
        }
        translated = HookFormats.from_claude("codex", answer)
        assert translated["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert translated["hookSpecificOutput"]["permissionDecisionReason"] == "needs approval"

    def test_a_deny_without_a_reason_still_says_why(self) -> None:
        answer = {"hookSpecificOutput": {"permissionDecision": "deny"}}
        assert HookFormats.from_claude("codex", answer)["hookSpecificOutput"][
            "permissionDecisionReason"
        ]

    @pytest.mark.parametrize(
        "extra",
        [
            {"continue": False},
            {"stopReason": "x"},
            {"suppressOutput": True},
            {"decision": "approve"},
            {"systemMessage": "x"},
            {"updatedInput": {"command": "x"}},
        ],
    )
    def test_no_field_codex_does_not_support_is_ever_emitted(self, extra: dict[str, Any]) -> None:
        answer = {
            **extra,
            "hookSpecificOutput": {
                "permissionDecision": "deny",
                "permissionDecisionReason": "no",
                "additionalContext": "c",
            },
        }
        translated = HookFormats.from_claude("codex", answer)
        assert set(translated) == {"hookSpecificOutput"}
        assert set(translated["hookSpecificOutput"]) == DENY_FIELDS

    def test_an_allow_is_no_output_at_all_not_an_empty_object(self) -> None:
        allowed = {
            "hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow"}
        }
        assert HookFormats.from_claude("codex", allowed) == {}
        assert HookFormats.render("codex", allowed) == ""

    def test_a_session_start_answer_is_never_sent_to_codex(self) -> None:
        answer = {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": "x"}}
        assert HookFormats.render("codex", answer) == ""

    def test_a_deny_is_one_json_line(self) -> None:
        denied = {
            "hookSpecificOutput": {"permissionDecision": "deny", "permissionDecisionReason": "no"}
        }
        rendered = HookFormats.render("codex", denied)
        assert rendered.endswith("\n") and rendered.count("\n") == 1

    def test_the_other_agents_still_answer_an_allow_in_their_own_form(self) -> None:
        allowed = {"hookSpecificOutput": {"permissionDecision": "allow"}}
        assert json.loads(HookFormats.render("gemini-cli", allowed)) == {"decision": "allow"}
        assert json.loads(HookFormats.render("cursor", allowed))["permission"] == "allow"


class TestACallThatCannotBeReadOrDecidedExitsTwo:
    @pytest.mark.parametrize(
        "raw",
        [
            "not json",
            "[1, 2]",
            json.dumps({"hook_event_name": "PreToolUse"}),
            json.dumps({"tool_name": 7}),
            json.dumps({"tool_name": ""}),
        ],
    )
    def test_unreadable_input_exits_2_with_the_reason_on_stderr_and_a_deny_on_stdout(
        self, raw: str, tmp_path: Path
    ) -> None:
        code, out, err = Hook.call(None, tmp_path, raw=raw)
        assert code == 2
        assert "call refused" in err
        assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"

    def test_a_decision_that_could_not_be_made_exits_2_and_denies(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def broken(*_: object, **__: object) -> None:
            raise RuntimeError("the store is unreadable")

        monkeypatch.setattr(AgentHookCommand, "_device", broken)
        code, out, err = Hook.call(Hook.bash("npm install x"), tmp_path)
        assert code == 2 and "no decision could be made" in err
        body = json.loads(out)["hookSpecificOutput"]
        assert body["permissionDecision"] == "deny" and set(body) == DENY_FIELDS


class TestTheFormatIsOffered:
    def test_the_command_line_accepts_the_format(self) -> None:
        from cordon_scanner.cli.parser import CommandParser

        args = CommandParser.build().parse_args(["agent", "hook", "--format", "codex"])
        assert args.format == "codex"

    def test_the_command_line_accepts_codex_and_the_hook_input_is_read_as_claude_shaped(
        self,
    ) -> None:
        assert HookFormats.to_claude("codex", Hook.bash("ls")) == {
            "tool_name": "Bash",
            "tool_input": {"command": "ls"},
        }

    def test_an_mcp_tool_keeps_its_arguments(self) -> None:
        payload = {"tool_name": "mcp__files__read", "tool_input": {"path": "a"}}
        assert HookFormats.to_claude("codex", payload) == payload

    def test_a_tool_input_that_is_not_an_object_is_an_empty_one(self) -> None:
        assert (
            HookFormats.to_claude("codex", {"tool_name": "x", "tool_input": "s"})["tool_input"]
            == {}
        )
