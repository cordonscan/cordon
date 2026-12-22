"""`facts send`: release the scan counts a scan queued (`scan --facts-export counts`) to the platform, in groups of five or more.

Never a side effect of a scan: counts leave only when this command runs, and only what `FactsExport.releasable` allows. A record
in a group smaller than five stays queued until more like it arrive. `facts status` says what is queued and what would leave."""

from __future__ import annotations

import argparse
import sys

from cordon_scanner.foundation.errors import ConfigError, ExitCode
from cordon_scanner.version import PROGRAM


class FactsCommand:
    @staticmethod
    def add_parser(sub: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
        facts = sub.add_parser(
            "facts", help="scan counts queued by `scan --facts-export`: see them, release them"
        ).add_subparsers(dest="facts_command")
        facts.add_parser("status", help="how many counts are queued and how many would leave")
        send = facts.add_parser(
            "send",
            help=(
                "upload the queued counts that form a group of five or more scans of one ecosystem and verdict; "
                "the rest stay queued. Needs CORDON_DEVICE_TOKEN, and the organisation's agreement on the platform"
            ),
        )
        send.add_argument(
            "--url", metavar="URL", help="the platform's address (default: CORDON_CLOUD_URL)"
        )

    @staticmethod
    def run(args: argparse.Namespace) -> int:
        from cordon_scanner.cloud import CloudError
        from cordon_scanner.cloud.agent.facts_export import FactsExport
        from cordon_scanner.cloud.auth import CloudAuth
        from cordon_scanner.cloud.local_store import LocalStore

        command = getattr(args, "facts_command", None)
        if command not in ("status", "send"):
            print(f"usage: {PROGRAM} facts status|send", file=sys.stderr)
            return int(ExitCode.CONFIG_ERROR)
        store = LocalStore(CloudAuth.config_dir() / "facts")
        if command == "status":
            leaving, held = FactsExport.releasable(store)
            print(
                f"queued: {len(leaving) + len(held)}, would leave: {len(leaving)}, held back: {len(held)}"
            )
            return 0
        try:
            answer = FactsExport.send(store, url=getattr(args, "url", None))
        except CloudError as problem:
            raise ConfigError(str(problem)) from problem
        print(
            f"sent: {answer['sent']}, held back (groups under five): {answer['held']}, refused: {answer['refused']}"
        )
        return 0
