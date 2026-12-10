"""The command line starts fast: `import cordon_scanner` loads nothing of the scanner, a command imports only its own class, the help lists
every command from a table that cannot drift from the parser, and `agent hook` in a fresh interpreter loads none of the rules, the
ecosystem registry, the detectors or the command line's own dispatch."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import cordon_scanner
from cordon_scanner.cli.command_table import CommandTable
from cordon_scanner.cli.commands.install.command import InstallGuardCommand
from cordon_scanner.cli.parser import CommandParser

HEAVY = (
    "cordon_scanner.rules",
    "cordon_scanner.ecosystems",
    "cordon_scanner.detect",
    "cordon_scanner.cli.main",
    "cordon_scanner.cli.parser",
    "cordon_scanner.engine",
)


class Fresh:
    @staticmethod
    def clean_environment() -> dict[str, str]:
        """This process's environment without the test harness's start-up hooks (`tests/sitehooks`, which every child interpreter would
        load and which imports the intel feed): the hook is measured as an agent starts it."""
        env = dict(os.environ)
        env.pop("CORDON_TEST_INTEL_AT_BUILD", None)
        env["PYTHONPATH"] = os.pathsep.join(
            p
            for p in env.get("PYTHONPATH", "").split(os.pathsep)
            if p and not p.endswith("sitehooks")
        )
        return env

    @staticmethod
    def modules(code: str, stdin: str = "", config: Path | None = None) -> set[str]:
        """The `cordon_scanner` modules a fresh interpreter has loaded after `code`."""
        script = (
            code
            + "\nimport json, sys\nprint(json.dumps(sorted(m for m in sys.modules if m.startswith('cordon_scanner'))))\n"
        )
        done = subprocess.run(
            [sys.executable, "-c", script],
            input=stdin,
            capture_output=True,
            text=True,
            env={
                **Fresh.clean_environment(),
                "CORDON_CONFIG_DIR": str(
                    config or Path(os.environ.get("TMPDIR", "/tmp")) / "cordon-fast-start"
                ),
            },
            check=False,
            timeout=60,
        )
        assert done.returncode in (0, 2), done.stderr
        return set(json.loads(done.stdout.strip().splitlines()[-1]))

    @staticmethod
    def loaded(modules: set[str], prefix: str) -> list[str]:
        return sorted(m for m in modules if m == prefix or m.startswith(prefix + "."))


class TestThePackageImportsLazily:
    def test_importing_the_package_loads_nothing_of_the_scanner(self) -> None:
        modules = Fresh.modules("import cordon_scanner")
        assert modules <= {"cordon_scanner", "cordon_scanner.version"}, sorted(modules)

    @pytest.mark.parametrize("name", cordon_scanner.__all__)
    def test_every_public_name_is_importable(self, name: str) -> None:
        namespace: dict[str, object] = {}
        exec(f"from cordon_scanner import {name} as value", namespace)  # noqa: S102
        assert namespace["value"] is getattr(cordon_scanner, name)

    def test_an_unknown_name_is_an_attribute_error(self) -> None:
        with pytest.raises(AttributeError):
            cordon_scanner.no_such_name  # noqa: B018

    def test_the_names_listed_are_the_names_it_resolves(self) -> None:
        assert set(cordon_scanner.__all__) <= set(dir(cordon_scanner))


class TestTheTableIsTheParser:
    def test_the_table_lists_the_commands_the_whole_parser_has_in_the_same_order_with_the_same_help(
        self,
    ) -> None:
        sub = next(a for a in CommandParser.build()._actions if a.dest == "command")
        real = [(a.dest, a.help) for a in sub._choices_actions]  # type: ignore[attr-defined]
        listed = [
            (name, help_line)
            for _, _, entries in CommandTable.GROUPS
            for name, help_line in entries
        ]
        listed += list(CommandTable.FRONT_ENDS)
        listed += [("help", "this screen, or the help for one command")]
        assert real == listed

    def test_the_wrapped_package_managers_are_the_install_guards_tools(self) -> None:
        group = next(g for g in CommandTable.GROUPS if g[1] == CommandTable.WRAPPED)
        assert tuple(name for name, _ in group[2]) == InstallGuardCommand.TOOLS

    def test_the_front_ends_are_the_entry_points_the_distribution_ships(self) -> None:
        shipped = [(f.NAME, f.HELP) for f in CommandParser.front_ends()]
        assert shipped == list(CommandTable.FRONT_ENDS)

    @pytest.mark.parametrize(
        "name", [n for n in CommandTable.names() if n not in CommandTable.WHOLE]
    )
    def test_a_parser_built_for_one_command_prints_the_same_help_as_the_whole_one(
        self, name: str
    ) -> None:
        whole = CommandParser.build()
        alone = CommandParser.build(name)
        assert alone.format_help() == whole.format_help()
        sub_whole = next(a for a in whole._actions if a.dest == "command").choices[name]  # type: ignore[attr-defined]
        sub_alone = next(a for a in alone._actions if a.dest == "command").choices[name]  # type: ignore[attr-defined]
        assert sub_alone.format_help() == sub_whole.format_help()

    def test_every_command_of_the_table_has_a_handler_but_the_wrapped_ones(self) -> None:
        for name in CommandTable.names():
            group = CommandTable.group(name)
            assert group is not None
            assert (CommandTable.handler(name) is None) == (group[1] == CommandTable.WRAPPED), name


class TestTheHookStartsLight:
    HOOK = (
        "import sys, io\n"
        "from cordon_scanner.cli.main import CommandLine\n"
        "sys.stdin = io.StringIO({call!r})\n"
        "CommandLine.run(['agent', 'hook'])\n"
    )

    @staticmethod
    def modules(tmp_path: Path, command: str) -> set[str]:
        from unit.cli.commands.decision.agent_hook.test_agent_hook_process_p95 import Device

        Device.pulled(tmp_path)
        call = json.dumps(
            {
                "session_id": "s",
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": command},
            }
        )
        return Fresh.modules(TestTheHookStartsLight.HOOK.format(call=call), config=tmp_path)

    @staticmethod
    def offenders(modules: set[str]) -> dict[str, list[str]]:
        loaded = {prefix: Fresh.loaded(modules, prefix) for prefix in HEAVY}
        allowed = {"cordon_scanner.cli.main", "cordon_scanner.cli.parser"}
        loaded["cordon_scanner.engine"] = [
            m
            for m in loaded["cordon_scanner.engine"]
            if m not in ("cordon_scanner.engine", "cordon_scanner.engine.netguard")
        ]  # the network guard is installed before any command runs
        feed_checks = {
            "cordon_scanner.rules",
            "cordon_scanner.rules.feed_floor",
            "cordon_scanner.rules.feed_gaps",
            "cordon_scanner.rules.pack_signatures",
            "cordon_scanner.rules.warn_list",
        }  # what the intel feed's own reader imports to check what it reads
        loaded["cordon_scanner.rules"] = [
            m for m in loaded["cordon_scanner.rules"] if m not in feed_checks
        ]
        return {p: m for p, m in loaded.items() if m and p not in allowed}

    def test_a_call_the_hook_does_not_gate_loads_none_of_the_heavy_modules(self) -> None:
        call = json.dumps({"tool_name": "Read", "tool_input": {"file_path": "x"}})
        modules = Fresh.modules(self.HOOK.format(call=call))
        assert not self.offenders(modules)

    def test_a_gated_call_decided_on_the_device_loads_none_of_the_heavy_modules(
        self, tmp_path: Path
    ) -> None:
        modules = self.modules(tmp_path, "claude mcp add files -- npx -y @acme/files")
        assert "cordon_scanner.cloud.agent.device_runtime" in modules, "the call was gated"
        assert not self.offenders(modules)
