"""`gate TARGET --base REF`: decide what a change adds, naming the evidence that decided each artifact (flow 9.1)."""

from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path

from cordon_scanner.foundation.errors import CordonError, ExitCode


class GateCommand:
    @staticmethod
    def add_parser(sub: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
        gate = sub.add_parser(
            "gate", help="decide what a change adds, and say what evidence decided each artifact"
        )
        gate.add_argument("target", nargs="?", default=".", help="repository directory (default: .)")
        gate.add_argument("--base", required=True, metavar="REF", help="the revision to compare with")
        gate.add_argument(
            "--online", action="store_true", help="fetch and scan each changed release from its registry"
        )
        gate.add_argument(
            "--policy-bundle", metavar="FILE", help="a compiled policy (default: the strict baseline)"
        )
        gate.add_argument("--environment", default="ci", help="the environment the gate decides for")
        gate.add_argument("--output", metavar="FILE", help="write the gate document to FILE")
        gate.add_argument("--quiet", action="store_true", help="no progress on stderr")

    @staticmethod
    def run(args: argparse.Namespace) -> int:
        from datetime import UTC, datetime

        from cordon_scanner.cli.commands.review import ChangeReview, GraphDiff
        from cordon_scanner.cloud.gate_run import GateRun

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
        if args.output:
            Path(args.output).write_text(text + "\n", encoding="utf-8")
        else:
            print(text)
        return int(ExitCode.CLEAN if document["passes"] else ExitCode.FINDINGS)


__all__ = ["GateCommand"]
