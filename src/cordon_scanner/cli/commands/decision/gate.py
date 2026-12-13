"""`gate TARGET --base REF`: decide what a change adds, naming the evidence that decided each artifact (flow 9.1)."""

from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path
from typing import Any

from cordon_scanner.foundation.errors import CordonError, ExitCode


class GateCommand:
    @staticmethod
    def add_parser(sub: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
        gate = sub.add_parser(
            "gate", help="decide what a change adds, and say what evidence decided each artifact"
        )
        gate.add_argument(
            "target", nargs="?", default=".", help="repository directory (default: .)"
        )
        gate.add_argument(
            "--base", required=True, metavar="REF", help="the revision to compare with"
        )
        gate.add_argument(
            "--online",
            action="store_true",
            help="fetch and scan each changed release from its registry",
        )
        gate.add_argument(
            "--policy-bundle",
            metavar="FILE",
            help="a compiled policy (default: the strict baseline)",
        )
        gate.add_argument(
            "--environment", default="ci", help="the environment the gate decides for"
        )
        gate.add_argument("--output", metavar="FILE", help="write the gate document to FILE")
        gate.add_argument(
            "--upload",
            action="store_true",
            help="scan the head and send the results, with the gate document inside what is signed",
        )
        gate.add_argument("--cloud-url", default=None)
        gate.add_argument("--quiet", action="store_true", help="no progress on stderr")

    @staticmethod
    def run(args: argparse.Namespace) -> int:
        from datetime import UTC, datetime

        from cordon_scanner.cli.commands.review import ChangeReview, GraphDiff
        from cordon_scanner.cloud.ci.gate_run import GateRun

        target = Path(args.target)
        if not target.is_dir():
            raise CordonError(f"gate needs a repository directory: {target}")
        with tempfile.TemporaryDirectory(prefix="cordon-base-") as base_dir:
            GraphDiff.at_revision(target, args.base, Path(base_dir))
            old = GraphDiff.graph(Path(base_dir))
        changes = GraphDiff.diff(old, GraphDiff.graph(target))
        ChangeReview.advisories(changes)
        if args.online:
            ChangeReview.releases(changes, quiet=args.quiet)
        policy = GateRun.policy_from(Path(args.policy_bundle)) if args.policy_bundle else None
        document = GateRun(
            base=args.base,
            clock=datetime.now(UTC).replace(microsecond=0),
            environment=args.environment,
            online=args.online,
            changes=changes,
            policy=policy,
        ).run()
        text = json.dumps(document, sort_keys=True, indent=2)
        code = int(ExitCode.CLEAN if document["passes"] else ExitCode.FINDINGS)
        if getattr(args, "upload", False):
            GateCommand.upload(args, target, document, code)
        if args.output:
            Path(args.output).write_text(text + "\n", encoding="utf-8")
        else:
            print(text)
        return code

    @staticmethod
    def upload(args: argparse.Namespace, target: Path, document: dict[str, Any], code: int) -> None:
        """Scan the head as `scan --upload` does and send its results with the gate document in them; the gate
        document is in the signed results, so a changed one fails the signature. Reported on stderr, never allowed to
        change the exit code."""
        from types import SimpleNamespace

        from cordon_scanner import Scanner
        from cordon_scanner.cli.commands.scan.output import ScanOutput
        from cordon_scanner.foundation.config.settings import Config

        result = Scanner(Config.default()).scan(target)
        verdict = SimpleNamespace(exit_code=code, reason="gate: " + str(document["state"]))
        ScanOutput.upload(args, result, verdict, target, gate=document)


__all__ = ["GateCommand"]
