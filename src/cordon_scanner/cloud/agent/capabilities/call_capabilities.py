"""The capabilities a gated agent call carries to the decision, in the vocabulary a policy's ceiling is written in.

A registry ceiling (R602) denies an agent product the capabilities its ceiling leaves out. So the hook says, for each call, which
capabilities it exercises (`AgentCapabilities.NAMES`): a command runs code, a package install installs a package, an MCP server add
carries what the server's declaration reads as (`DeclaredCapabilities`), a skill load what its `allowed-tools` grant. A call whose
capabilities cannot be read (a skill whose file is not on this device) carries none: unknown stays unknown.
"""

from __future__ import annotations

import shlex
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar, Final

if TYPE_CHECKING:
    from collections.abc import Mapping

    from cordon_scanner.cloud.agent.agent_hook import AgentCall


class CallCapabilities:
    READING: ClassVar[dict[str, tuple[str, ...]]] = {
        "network": ("apis",),
        "shell": ("code_execution",),
        "filesystem": ("documents",),
        "environment": (),
    }
    """Each reading of a declaration, the capabilities of the policy's vocabulary it is. An environment reading (a server given variables)
    is not a capability of that vocabulary."""
    COMMAND: Final = ("code_execution",)
    INSTALL: Final = ("package_installs",)

    #: `claude mcp add` options that take a value, and the transports that name a URL.
    VALUED: ClassVar[frozenset[str]] = frozenset(
        {"--transport", "-t", "--scope", "-s", "--env", "-e", "--header", "-H"}
    )
    URL_TRANSPORTS: ClassVar[frozenset[str]] = frozenset({"http", "sse"})

    @classmethod
    def of_readings(cls, found: frozenset[str]) -> tuple[str, ...]:
        names = {name for reading in found for name in cls.READING[reading]}
        return tuple(sorted(names))

    @classmethod
    def server(cls, rest: str) -> dict[str, Any]:
        """The MCP server declaration a `claude mcp add` command line (after `claude mcp add`) writes: its command and arguments or its URL,
        and the names of the environment variables given."""
        try:
            words = shlex.split(rest)
        except ValueError:
            return {}
        before, separator, after = cls._partition(words)
        transport, env, plain = "", {}, []
        index = 0
        while index < len(before):
            word = before[index]
            if word in cls.VALUED and index + 1 < len(before):
                value = before[index + 1]
                if word in ("--transport", "-t"):
                    transport = value
                elif word in ("--env", "-e"):
                    env[value.partition("=")[0]] = ""
                index += 2
                continue
            plain.append(word)
            index += 1
        name_and_target = plain[1:]  # the first plain word is the server's name
        target = after if separator else name_and_target
        declared: dict[str, Any] = {}
        if target and (
            transport in cls.URL_TRANSPORTS or target[0].startswith(("http://", "https://"))
        ):
            declared["url"] = target[0]
        elif target:
            declared["command"], declared["args"] = target[0], target[1:]
        if env:
            declared["env"] = env
        return declared

    @classmethod
    def of(cls, call: AgentCall, hook_input: Mapping[str, Any]) -> tuple[str, ...] | None:
        """The capabilities the call exercises, or None when they cannot be read."""
        if call.what == "run_command":
            return cls.COMMAND
        if call.what == "install":
            return cls.INSTALL
        if call.what not in ("add_mcp", "load_skill"):
            return None
        from cordon_scanner.detect.agents.declared.configuration import DeclaredConfiguration

        if call.what == "add_mcp":
            return cls.of_readings(DeclaredConfiguration.of_server(cls.server(call.reference)))
        if call.what == "load_skill":
            text = cls.skill_text(call.reference, hook_input)
            return None if text is None else cls.of_readings(DeclaredConfiguration.of_skill(text))
        return None

    @staticmethod
    def _partition(words: list[str]) -> tuple[list[str], bool, list[str]]:
        if "--" not in words:
            return words, False, []
        at = words.index("--")
        return words[:at], True, words[at + 1 :]

    @staticmethod
    def skill_text(name: str, hook_input: Mapping[str, Any]) -> str | None:
        """The SKILL.md of the skill the agent loads: the project's (`.claude/skills/<name>`), else the user's."""
        if not name or "/" in name or "\\" in name or name.startswith("."):
            return None
        roots = []
        cwd = hook_input.get("cwd")
        if isinstance(cwd, str) and cwd:
            roots.append(Path(cwd) / ".claude" / "skills")
        roots.append(Path.home() / ".claude" / "skills")
        for root in roots:
            try:
                return (root / name / "SKILL.md").read_text(encoding="utf-8")[:1_000_000]
            except (OSError, UnicodeError):
                continue
        return None


__all__ = ["CallCapabilities"]
