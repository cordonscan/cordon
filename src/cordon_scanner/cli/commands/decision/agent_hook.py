"""`agent hook`: the pre-tool hook an agent runs, asking the decision runtime.

The agent gives its `PreToolUse` input as JSON on standard input; the answer is printed in the agent's own form (`allow`, or
`deny` with the reason the agent shows its user). A call that is not one of the four gated calls is allowed without a question.
It fails closed: input that is not a JSON object is refused (exit 2, which the agent reads as a block), and a gated call on a
device with no decision runtime is denied with the way to get one, never allowed for want of an answer.
"""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from cordon_scanner.foundation.errors import ExitCode

if TYPE_CHECKING:
    import argparse
    from pathlib import Path
    from typing import TextIO

    from cordon_scanner.cloud.local_store import LocalStore
    from cordon_scanner.cloud.runtime import CordonRuntime


class HookFormats:
    """Each agent's hook format, read into and answered from Claude Code's `PreToolUse` form,
    which the decision runtime speaks.

    - Cursor (`.cursor/hooks.json`, `beforeShellExecution`): `{"command": ...}` in;
      `{"permission": "allow"|"deny", "user_message", "agent_message"}` out. Cursor blocks on output
      it cannot read, and exit code 2 denies.
    - Gemini CLI (`.gemini/settings.json`, `BeforeTool`): `{"tool_name": "run_shell_command",
      "tool_input": {"command": ...}}` in; `{"decision": "allow"|"deny", "reason"}` out.
    - Codex (`hooks.json` or `[[hooks.PreToolUse]]` in `config.toml`): the input is already Claude Code's shape
      (`tool_name`, `tool_input`, `tool_input.command` for `Bash`); the answer is a PreToolUse deny, or no output at all
      for an allow. Codex runs the tool when a hook fails, times out or answers with a field it does not support
      (`ask`, `approve`, `continue`, `stopReason`, `suppressOutput`), so the answer carries only the deny's three
      fields, anything that is not an allow is a deny (a call that needs approval has no working `ask` there), and
      a call that cannot be read exits 2 with its reason on stderr. A call to `apply_patch` or to a tool Cordon does not
      gate is not decided here: Codex calls its hooks a guardrail, not a complete enforcement boundary.
    """

    @staticmethod
    def to_claude(agent: str, hook_input: dict[str, Any]) -> dict[str, Any]:
        if agent == "cursor":
            command = hook_input.get("command")
            if not isinstance(command, str):
                raise ValueError("a Cursor shell hook input carries `command`")
            return {"tool_name": "Bash", "tool_input": {"command": command}}
        if agent == "codex":
            tool, arguments = hook_input.get("tool_name"), hook_input.get("tool_input")
            if not isinstance(tool, str) or not tool:
                raise ValueError("a Codex hook input carries `tool_name`")
            return {
                "tool_name": tool,
                "tool_input": arguments if isinstance(arguments, dict) else {},
            }
        if agent == "gemini-cli":
            tool, arguments = hook_input.get("tool_name"), hook_input.get("tool_input")
            if tool == "run_shell_command" and isinstance(arguments, dict):
                return {"tool_name": "Bash", "tool_input": {"command": arguments.get("command")}}
            return {
                "tool_name": str(tool),
                "tool_input": arguments if isinstance(arguments, dict) else {},
            }
        return hook_input

    @staticmethod
    def from_claude(agent: str, answer: dict[str, Any]) -> dict[str, Any]:
        body = answer.get("hookSpecificOutput") or {}
        permission = "allow" if body.get("permissionDecision") == "allow" else "deny"
        reason = str(body.get("permissionDecisionReason") or "")
        if agent == "codex":
            if permission == "allow" or body.get("hookEventName", "PreToolUse") != "PreToolUse":
                return {}
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason or "Cordon refused this call.",
                }
            }
        if agent == "cursor":
            out: dict[str, Any] = {"continue": True, "permission": permission}
            if reason:
                out["user_message"] = out["agent_message"] = reason
            return out
        if agent == "gemini-cli":
            gemini: dict[str, Any] = {"decision": permission}
            if permission == "deny":
                gemini["reason"] = reason or "Cordon refused this call."
            return gemini
        return answer

    @classmethod
    def render(cls, agent: str, answer: dict[str, Any]) -> str:
        """What the hook writes on standard output: the agent's JSON line, or nothing for a Codex allow (Codex continues
        the tool on exit 0 with no output, and a field it does not know makes it mark the hook failed and continue)."""
        translated = cls.from_claude(agent, answer)
        if agent == "codex" and not translated:
            return ""
        return json.dumps(translated, sort_keys=True) + "\n"


class AgentHookCommand:
    ENVIRONMENT = "workstation"
    NO_RUNTIME = (
        "Cordon has no decision runtime on this device, so it cannot clear this call: "
        "run `cordon-scanner policy pull` to fetch the policy bundle."
    )

    @classmethod
    def run(
        cls,
        args: argparse.Namespace,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
        stderr: TextIO | None = None,
        runtime: tuple[CordonRuntime, LocalStore] | None = None,
        clock: datetime | None = None,
        store_dir: Path | None = None,
        archive: Any = None,
        cloud: Any = None,
    ) -> int:
        from cordon_scanner.cloud.agent.agent_hook import AgentCalls, AgentHook

        out, err = stdout or sys.stdout, stderr or sys.stderr
        clock = clock or datetime.now(UTC)
        agent = getattr(args, "format", "claude-code") or "claude-code"
        try:
            hook_input: Any = json.loads((stdin or sys.stdin).read())
            if not isinstance(hook_input, dict):
                raise ValueError("the hook input is not a JSON object")
            hook_input = HookFormats.to_claude(agent, hook_input)
        except ValueError as problem:
            err.write(f"cordon-scanner agent hook: unreadable input, call refused ({problem})\n")
            denied = AgentHook.answer("deny", "Cordon could not read this call.")
            out.write(HookFormats.render(agent, denied))
            return 2
        if hook_input.get("hook_event_name") == "SessionStart":
            answer = cls._session_start(hook_input, clock, store_dir)
        elif AgentCalls.of(hook_input) is None and not cls._held_mcp_tool(hook_input, store_dir):
            answer = AgentHook.answer("allow")
        else:
            try:
                cloud = cloud or cls._cloud(agent)
                runtime = runtime or cls._device(store_dir, clock, archive, cloud)
                if runtime is None:
                    answer = AgentHook.answer("deny", cls.NO_RUNTIME)
                else:
                    answer = AgentHook.respond(
                        runtime[0],
                        runtime[1],
                        hook_input,
                        clock,
                        environment=cls.ENVIRONMENT,
                        retry_online=cloud is not None,
                        product=agent,
                    )
            except Exception as problem:  # noqa: BLE001 -- fail closed: no decision is never an allow
                # An escaped exception exits 1, which an agent reads as a hook error and runs the call anyway.
                err.write(
                    f"cordon-scanner agent hook: no decision could be made, call refused ({problem!r})\n"
                )
                denied = AgentHook.answer("deny", cls.UNDECIDED)
                out.write(HookFormats.render(agent, denied))
                return 2
        out.write(HookFormats.render(agent, answer))
        return int(ExitCode.CLEAN)

    UNDECIDED = (
        "Cordon could not decide this call (its policy or decision runtime failed), so it is refused. "
        "Run `cordon-scanner policy pull`, or ask your administrator."
    )

    @staticmethod
    def _held_mcp_tool(hook_input: dict[str, Any], store_dir: Path | None) -> bool:
        """A tool call of an MCP server whose list the session start found changed: the only MCP tool call the runtime decides."""
        tool = hook_input.get("tool_name")
        if not isinstance(tool, str) or not tool.startswith("mcp__"):
            return False
        from cordon_scanner.cloud.agent.collection_status import STORE_FOLDER
        from cordon_scanner.cloud.agent.rug_pull import RugPull
        from cordon_scanner.cloud.auth import CloudAuth
        from cordon_scanner.cloud.local_store import LocalStore

        store = LocalStore(store_dir or CloudAuth.config_dir() / STORE_FOLDER)
        return RugPull.held_key(store, hook_input) is not None

    @classmethod
    def _session_start(
        cls, hook_input: dict[str, Any], clock: datetime, store_dir: Path | None
    ) -> dict[str, Any]:
        """The session start: read the approved remote servers' lists once and say which changed (the agent shows it to its user)."""
        from cordon_scanner.cloud.agent.collection_status import STORE_FOLDER
        from cordon_scanner.cloud.agent.rug_pull import RugPull
        from cordon_scanner.cloud.auth import CloudAuth
        from cordon_scanner.cloud.local_store import LocalStore

        store = LocalStore(store_dir or CloudAuth.config_dir() / STORE_FOLDER)
        found = RugPull.sweep(store, hook_input, clock)
        if not found:
            return {}
        context = RugPull.session_context(found)
        return {
            "hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": context}
        }

    @classmethod
    def _cloud(cls, product: str = "claude-code") -> Any:
        """How this device asks the platform for a decision after a local denial: with the device token the MDM profile supplies,
        or not at all (a device with no token decides locally). It asks as the agent product the hook speaks for."""
        import os

        from cordon_scanner.cloud.agent.cloud_decisions import CloudAsk

        token = os.environ.get("CORDON_DEVICE_TOKEN", "")
        return CloudAsk(token, cls.ENVIRONMENT, product=product) if token else None

    @staticmethod
    def _device(
        store_dir: Path | None, clock: datetime, archive: Any = None, cloud: Any = None
    ) -> tuple[CordonRuntime, LocalStore] | None:
        """The runtime the device store was pulled for, or None when it never was."""
        from cordon_scanner.cloud.agent.collection_status import STORE_FOLDER
        from cordon_scanner.cloud.agent.device_runtime import DeviceRuntime
        from cordon_scanner.cloud.auth import CloudAuth

        return DeviceRuntime.open(
            store_dir or CloudAuth.config_dir() / STORE_FOLDER, clock, archive, cloud
        )
