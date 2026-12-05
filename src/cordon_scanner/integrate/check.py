"""`integrate check`: each piece of the integration, checked where it lives, with what to do if it fails.

Offline by default: it reads the files and the local git hooks and runs nothing. A check that needs the
network (the firewall answering) runs only with `--online`, and sends nothing but that one request.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from cordon_scanner.foundation.errors import ConfigError
from cordon_scanner.foundation.formats.datayaml import DataYaml, DataYamlError
from cordon_scanner.integrate.managed import ManagedBlock
from cordon_scanner.integrate.pin import ScannerPin
from cordon_scanner.version import __version__

if TYPE_CHECKING:
    from pathlib import Path


@dataclass(frozen=True, slots=True)
class Result:
    name: str
    ok: bool
    detail: str
    fix: str = ""


class Checks:
    @classmethod
    def run(
        cls, root: Path, managed: list[tuple[str, str]], *, online: bool = False
    ) -> list[Result]:
        results = [cls._pin(root)]
        results += cls._blocks(root, managed)
        results += cls._hooks(root)
        results += cls._agents(root)
        results += cls._firewall(root, online=online)
        return results

    @staticmethod
    def _pin(root: Path) -> Result:
        path = root / ".cordon" / "scanner-pin.txt"
        if not path.is_file():
            return Result(
                "scanner pin",
                False,
                "no .cordon/scanner-pin.txt",
                "run `cordon-scanner integrate --write`",
            )
        try:
            pin = ScannerPin.parse(path.read_text(encoding="utf-8"))
        except ConfigError as exc:
            return Result(
                "scanner pin", False, exc.message, "rerun `cordon-scanner integrate --write`"
            )
        note = "" if pin.version == __version__ else f"; this machine runs {__version__}"
        return Result(
            "scanner pin",
            True,
            f"cordon-scanner {pin.version}, {len(pin.hashes)} file hashes{note}",
        )

    @staticmethod
    def _blocks(root: Path, managed: list[tuple[str, str]]) -> list[Result]:
        results = []
        for path, comment in managed:
            full = root / path
            if not full.is_file():
                continue
            text = full.read_text(encoding="utf-8")
            block = ManagedBlock(comment)
            found = block.find(text)
            if found is None:
                continue
            if block.digest(found.body) != found.digest:
                results.append(
                    Result(
                        path,
                        False,
                        "Cordon's block was edited by hand",
                        "review the edit; `cordon-scanner integrate --write --force` restores it",
                    )
                )
                continue
            if path.endswith((".yml", ".yaml")):
                try:
                    DataYaml.load(text, source=path)
                except DataYamlError as exc:
                    results.append(
                        Result(path, False, f"not valid YAML: {exc}", "fix the file's YAML")
                    )
                    continue
            results.append(Result(path, True, f"intact (written by {found.version})"))
        return results

    @staticmethod
    def _hooks(root: Path) -> list[Result]:
        config = root / ".pre-commit-config.yaml"
        text = config.read_text(encoding="utf-8") if config.is_file() else ""
        if "scan.sh --staged" not in text and "cordon-scanner scan --staged" not in text:
            return []
        hooks = root / ".git" / "hooks"
        missing = [
            name
            for name in ("pre-commit", "pre-push")
            if not (hooks / name).is_file()
            or "pre-commit" not in (hooks / name).read_text(encoding="utf-8", errors="replace")
        ]
        if missing:
            return [
                Result(
                    "git hooks",
                    False,
                    f"not installed in this clone: {', '.join(missing)}",
                    "pre-commit install --hook-type pre-commit --hook-type pre-push",
                )
            ]
        return [Result("git hooks", True, "pre-commit and pre-push installed")]

    @staticmethod
    def _agents(root: Path) -> list[Result]:
        results = []
        for path in (".claude/settings.json", ".cursor/hooks.json", ".gemini/settings.json"):
            full = root / path
            if full.is_file() and "cordon-scanner agent hook" in full.read_text(encoding="utf-8"):
                results.append(Result(path, True, "the agent asks Cordon before it acts"))
        return results

    @staticmethod
    def _firewall(root: Path, *, online: bool) -> list[Result]:
        """The firewall Cordon's own settings file names: its token in this environment and,
        with `--online`, whether it answers."""
        env = root / ".cordon" / "firewall" / "env.sh"
        if not env.is_file():
            return []
        hosts = sorted(
            {
                m.group(1)
                for m in re.finditer(r"@([\w.-]+(?::\d+)?)/", env.read_text(encoding="utf-8"))
            }
        )
        present = "CORDON_FIREWALL_TOKEN" in os.environ
        results = [
            Result(
                "firewall token",
                present,
                "set in this environment" if present else "CORDON_FIREWALL_TOKEN is not set here",
                "" if present else "export CORDON_FIREWALL_TOKEN (CI: the secret of that name)",
            )
        ]
        if online:
            from cordon_scanner.integrate.reachability import Reachability

            for host in hosts:
                answered, detail = Reachability.status(host)
                results.append(
                    Result(
                        f"firewall {host}",
                        answered,
                        detail,
                        "" if answered else "check the address and that this network can reach it",
                    )
                )
        return results


__all__ = ["Checks", "Result"]
