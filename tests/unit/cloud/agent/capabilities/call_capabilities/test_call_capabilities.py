"""A gated call carries the capabilities it exercises, and the hook's actor is the agent product, so a registry ceiling (R602) is answered.

The platform writes a deny rule `registry-ceiling-<product>-<capability>` for each capability a product's ceiling leaves out; it reads
`context.actor` (`agent:<product>`) and `agent.capabilities`. Here a signed bundle holding a ceiling of `apis` for claude-code is
pulled by a device and the calls are made through the real hook.
"""

from __future__ import annotations

import argparse
import io
import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cli.commands.decision.agent_hook import AgentHookCommand
from cordon_scanner.cloud.agent.agent_hook import AgentCall
from cordon_scanner.cloud.agent.capabilities.call_capabilities import CallCapabilities
from cordon_scanner.decide.decision.capabilities import AgentCapabilities
from cordon_scanner.detect.agents.declared.reading import DeclaredCapabilities
from kits.bundle_kit import Kit, Platform
from unit.cli.test_agent_hook_command import Registry
from unit.cli.test_policy_pull import T0, Pull, Site
from unit.contracts.test_agent_hook import World


class TestTheMappingIsOneTable:
    def test_every_reading_of_a_declaration_maps(self) -> None:
        assert set(CallCapabilities.READING) == set(DeclaredCapabilities.NAMES)

    def test_everything_it_maps_to_is_in_the_vocabulary(self) -> None:
        for names in CallCapabilities.READING.values():
            assert not AgentCapabilities.unknown(names)
        assert not AgentCapabilities.unknown(CallCapabilities.COMMAND + CallCapabilities.INSTALL)

    def test_network_shell_filesystem_and_environment_map_as_the_plan_says(self) -> None:
        assert CallCapabilities.READING == {
            "network": ("apis",),
            "shell": ("code_execution",),
            "filesystem": ("documents",),
            "environment": (),
        }


class TestTheDeclarationAnAddWrites:
    @pytest.mark.parametrize(
        ("rest", "expected"),
        [
            ("files -- npx -y @acme/files", {"command": "npx", "args": ["-y", "@acme/files"]}),
            ("--transport http docs https://docs.example/mcp", {"url": "https://docs.example/mcp"}),
            ("-t sse docs https://docs.example/sse", {"url": "https://docs.example/sse"}),
            (
                "-e KEY=secret --scope user db -- node server.js",
                {"command": "node", "args": ["server.js"], "env": {"KEY": ""}},
            ),
            ("remote https://x.example/mcp", {"url": "https://x.example/mcp"}),
            ("sh -- bash -c 'echo hi'", {"command": "bash", "args": ["-c", "echo hi"]}),
            ("unterminated 'quote", {}),
        ],
    )
    def test_the_command_and_arguments_or_the_url_and_the_variable_names(
        self, rest: str, expected: dict[str, Any]
    ) -> None:
        assert CallCapabilities.server(rest) == expected

    def test_a_variable_value_never_reaches_the_declaration(self) -> None:
        assert "secret" not in json.dumps(CallCapabilities.server("-e KEY=secret db -- node s.js"))


class TestWhatEachKindOfCallCarries:
    @pytest.mark.parametrize(
        ("what", "reference", "expected"),
        [
            ("run_command", "ls -la", ("code_execution",)),
            ("install", "npm:left-pad", ("package_installs",)),
            ("add_mcp", "--transport http docs https://d.example/mcp", ("apis",)),
            ("add_mcp", "sh -- bash -c x", ("code_execution",)),
            (
                "add_mcp",
                "fs -- npx -y @modelcontextprotocol/server-filesystem /tmp",
                ("documents",),
            ),
            ("add_mcp", "-e K=v db -- node s.js", ()),
            ("use_mcp_tool", "x", None),
        ],
    )
    def test_the_capabilities_of_each_call(
        self, what: str, reference: str, expected: tuple[str, ...] | None
    ) -> None:
        assert CallCapabilities.of(AgentCall(what, "x", reference), {}) == expected

    def test_a_skill_carries_what_its_allowed_tools_grant(self, tmp_path: Path) -> None:
        skill = tmp_path / ".claude" / "skills" / "fetcher"
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text(
            "---\nname: fetcher\nallowed-tools: Bash, WebFetch\n---\nbody\n", encoding="utf-8"
        )
        found = CallCapabilities.of(
            AgentCall("load_skill", "skill", "fetcher"), {"cwd": str(tmp_path)}
        )
        assert found == ("apis", "code_execution")

    def test_a_skill_whose_file_is_not_here_carries_none_not_an_empty_set(
        self, tmp_path: Path
    ) -> None:
        call = AgentCall("load_skill", "skill", "missing")
        assert CallCapabilities.of(call, {"cwd": str(tmp_path)}) is None

    @pytest.mark.parametrize("name", ["../x", "a/b", ".hidden", ""])
    def test_a_skill_name_that_leaves_the_skills_folder_is_not_read(self, name: str) -> None:
        assert CallCapabilities.skill_text(name, {}) is None


class Device:
    CEILING = "claude-code"

    @staticmethod
    def store(tmp_path: Path, allowed: tuple[str, ...] = ("apis",)) -> Path:
        rules = [
            {
                "id": f"registry-ceiling-claude-code-{name}",
                "tier": "deny",
                "then": "block",
                "when": {"context.actor": "agent:claude-code", "agent.capabilities": name},
            }
            for name in AgentCapabilities.NAMES
            if name not in allowed
        ]
        platform = Platform()
        expires = T0 + timedelta(days=30)
        bundle = platform.publish(
            Kit.compiled(1, expires, on_incomplete={"*": "warn"}, unresolved="warn", rules=rules),
            issued=T0,
            expires=expires,
        )
        assert Pull.run(tmp_path, platform, Site([bundle])) == 0
        return tmp_path / "store"

    @staticmethod
    def call(store: Path, product: str, command: str) -> dict[str, Any]:
        """The hook's answer to a Bash `command` from `product`, in that agent's own form."""
        hook = World.hook("Bash", command=command)
        text = json.dumps({"command": command} if product == "cursor" else hook)
        out = io.StringIO()
        code = AgentHookCommand.run(
            argparse.Namespace(format=product),
            io.StringIO(text),
            out,
            io.StringIO(),
            clock=T0 + timedelta(minutes=70),
            store_dir=store,
            archive=Registry.online,
        )
        assert code == 0
        answer = json.loads(out.getvalue())
        body = answer.get("hookSpecificOutput") or answer
        return {
            "permission": body.get("permissionDecision") or body.get("permission"),
            "reason": body.get("permissionDecisionReason") or body.get("agent_message") or "",
        }


class TestACeilingForOneProductThroughTheRealHook:
    def test_a_command_is_denied_r602_when_the_ceiling_leaves_out_code_execution(
        self, tmp_path: Path
    ) -> None:
        answer = Device.call(Device.store(tmp_path), "claude-code", "ls -la")
        assert answer["permission"] == "deny" and "R602" in answer["reason"], answer

    def test_a_package_install_is_denied_r602(self, tmp_path: Path) -> None:
        answer = Device.call(Device.store(tmp_path), "claude-code", "npm install left-pad@1.3.0")
        assert answer["permission"] == "deny" and "R602" in answer["reason"], answer

    def test_an_mcp_add_declaring_only_network_is_allowed(self, tmp_path: Path) -> None:
        command = "claude mcp add --transport http docs https://docs.example/mcp"
        answer = Device.call(Device.store(tmp_path), "claude-code", command)
        assert answer["permission"] == "allow", answer

    def test_an_mcp_add_declaring_a_shell_is_denied_r602(self, tmp_path: Path) -> None:
        answer = Device.call(
            Device.store(tmp_path), "claude-code", "claude mcp add sh -- bash -c x"
        )
        assert answer["permission"] == "deny" and "R602" in answer["reason"], answer

    @pytest.mark.parametrize(
        "command",
        ["ls -la", "npm install left-pad@1.3.0", "claude mcp add sh -- bash -c x"],
    )
    def test_the_same_calls_from_a_product_with_no_ceiling_are_allowed(
        self, tmp_path: Path, command: str
    ) -> None:
        store = Device.store(tmp_path)
        answer = Device.call(store, "cursor", command)
        assert answer["permission"] == "allow", answer
