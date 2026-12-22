"""What a server's configuration and a skill's front matter declare of the four capabilities, read from their text alone.

Kept apart from the reading of code (`DeclaredCapabilities`, whose patterns cost a long compile) so the agent hook, which reads one
declaration per call, imports only this."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any, ClassVar, Final

NETWORK: Final = "network"
SHELL: Final = "shell"
FILESYSTEM: Final = "filesystem"
ENVIRONMENT: Final = "environment"


class DeclaredConfiguration:
    PROGRAMS: ClassVar[dict[str, frozenset[str]]] = {
        SHELL: frozenset(
            {
                "sh",
                "bash",
                "zsh",
                "dash",
                "fish",
                "cmd",
                "cmd.exe",
                "powershell",
                "powershell.exe",
                "pwsh",
            }
        ),
    }
    FILESYSTEM_SERVERS: ClassVar[tuple[str, ...]] = (
        "server-filesystem",
        "mcp-filesystem",
        "filesystem-mcp",
    )
    PATH_PREFIXES: ClassVar[tuple[str, ...]] = ("/", "~/", "../")
    #: A tool an `allowed-tools` list names, and what it grants (`mcp__...` is a remote server: network).
    TOOLS: ClassVar[dict[str, str]] = {
        "bash": SHELL,
        "shell": SHELL,
        "powershell": SHELL,
        "webfetch": NETWORK,
        "websearch": NETWORK,
        "read": FILESYSTEM,
        "write": FILESYSTEM,
        "edit": FILESYSTEM,
        "multiedit": FILESYSTEM,
        "glob": FILESYSTEM,
        "grep": FILESYSTEM,
        "notebookedit": FILESYSTEM,
    }
    TOOL_NAME: ClassVar[str] = r"[A-Za-z][A-Za-z0-9_]{0,60}"

    @classmethod
    def of_server(cls, server: Mapping[str, Any]) -> frozenset[str]:
        found: set[str] = set()
        if any(
            isinstance(server.get(key), str) and server[key].strip()
            for key in ("url", "serverUrl", "httpUrl")
        ):
            found.add(NETWORK)
        command = server.get("command")
        args = (
            [a for a in server.get("args", []) if isinstance(a, str)]
            if isinstance(server.get("args"), list)
            else []
        )
        program = (
            command.replace("\\", "/").rsplit("/", 1)[-1].lower()
            if isinstance(command, str)
            else ""
        )
        if program in cls.PROGRAMS[SHELL]:
            found.add(SHELL)
        env = server.get("env")
        if isinstance(env, Mapping) and env:
            found.add(ENVIRONMENT)
        words = [program, *args]
        if any(name in word.lower() for word in words for name in cls.FILESYSTEM_SERVERS) or any(
            cls._path(a) for a in args
        ):
            found.add(FILESYSTEM)
        return frozenset(found)

    @classmethod
    def _path(cls, argument: str) -> bool:
        """An argument that is a file path: absolute, home- or parent-relative, or a drive letter."""
        drive = len(argument) > 2 and argument[0].isascii() and argument[0].isalpha()
        return argument.startswith(cls.PATH_PREFIXES) or (
            drive and argument[1] == ":" and argument[2] in "\\/"
        )

    @classmethod
    def of_skill(cls, text: str) -> frozenset[str]:
        """What a SKILL.md grants by its `allowed-tools`: the tools named in its front matter."""
        if not text.startswith("---"):
            return frozenset()
        head = text[3 : text.find("\n---", 3)] if "\n---" in text[3:] else ""
        found: set[str] = set()
        for line in head.splitlines()[:200]:
            key, _, value = line.partition(":")
            if key.strip() not in ("allowed-tools", "allowed_tools"):
                continue
            for word in re.findall(cls.TOOL_NAME, value[:2000]):
                lowered = word.lower()
                if lowered.startswith("mcp__"):
                    found.add(NETWORK)
                elif lowered in cls.TOOLS:
                    found.add(cls.TOOLS[lowered])
        return frozenset(found)


__all__ = ["ENVIRONMENT", "FILESYSTEM", "NETWORK", "SHELL", "DeclaredConfiguration"]
