"""`ci-run`: tell Cordon Cloud which run of a pipeline built and used which files."""

from __future__ import annotations

import argparse

from cordon_scanner.foundation.errors import ExitCode


class CiRunCommand:
    @staticmethod
    def add_parser(sub: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
        run = sub.add_parser("ci-run", help="record what a pipeline run built and used, by hash")
        run.add_argument("--pipeline", required=True, help="the pipeline's name")
        run.add_argument("--run", required=True, help="this run's id")
        run.add_argument("--revision", default="", help="the commit it ran on")
        run.add_argument("--built", action="append", default=[], metavar="NAME=PATH")
        run.add_argument("--used", action="append", default=[], metavar="NAME=PATH")
        run.add_argument(
            "--step",
            default=None,
            help="the CI step that used the --used files, by its own name (never guessed); one call for each step",
        )
        run.add_argument("--cloud-url", default=None)

    @staticmethod
    def run(args: argparse.Namespace) -> int:
        from cordon_scanner.cloud import CloudError, auth
        from cordon_scanner.cloud.ci.ci_run import CiRunReport

        try:
            body = CiRunReport.body(
                args.pipeline, args.run, args.built, args.used, args.revision, args.step
            )
            credentials = auth.CloudAuth.current(args.cloud_url)
            answer = CiRunReport.send(credentials, body)
        except CloudError as exc:
            print(f"error: {exc}")
            return int(ExitCode.CONFIG_ERROR)
        state = "recorded" if answer.get("recorded", True) else "already recorded"
        print(
            f"{args.pipeline} {args.run}: {state}, {len(body['built'])} built, {len(body['used'])} used"
        )
        return int(ExitCode.CLEAN)


__all__ = ["CiRunCommand"]
