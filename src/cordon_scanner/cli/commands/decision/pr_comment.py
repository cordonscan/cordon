"""`pr-comment`: the pull-request comment for a build gate's decisions, and the one notification a REVIEW result raises.

Reads what `decide --lock` printed (standard input), writes the comment as markdown (standard output) and, with
`--notification-out`, the notification record when the result is REVIEW. The action posts the first and hands the second to the
platform; a result that needs a person shows the platform's own links (`--explanation`); a REVIEW result also names the owner in the comment so the repository host notifies them.
"""

from __future__ import annotations

import json
import sys
from typing import TYPE_CHECKING, Any

from cordon_scanner.foundation.errors import ConfigError, ExitCode

if TYPE_CHECKING:
    import argparse
    from pathlib import Path
    from typing import TextIO


class PrCommentCommand:
    @staticmethod
    def add_parser(sub: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
        comment = sub.add_parser(
            "pr-comment",
            help="the pull-request comment for `decide --lock` output (stdin), with its REVIEW notification",
        )
        comment.add_argument(
            "--explanation",
            default=None,
            help="the platform's explanations of the blocked decisions, `{<artifact digest>: explanation}` (see `explain-blocks`); its console links are the ones printed",
        )
        comment.add_argument(
            "--owner", default=None, help="who a REVIEW result is for: a user or `org/team`"
        )
        comment.add_argument("--pr", required=True, help="the pull request, e.g. owner/repo#12")
        comment.add_argument(
            "--annotations-out",
            default=None,
            help="write GitHub workflow-command annotations naming each decision's id here",
        )
        comment.add_argument(
            "--notification-out", default=None, help="write the REVIEW notification record here"
        )

    @classmethod
    def run(
        cls, args: argparse.Namespace, stdin: TextIO | None = None, stdout: TextIO | None = None
    ) -> int:
        from cordon_scanner.cloud.agent.pr_comment import PrComment
        from cordon_scanner.decide.decision.outcome import Decision
        from cordon_scanner.decide.decision.records import DecisionError

        try:
            document = json.loads((stdin or sys.stdin).read())
            results = [
                (str(item["subject"]), Decision.from_json(item["decision"]))
                for item in document["decisions"]
            ]
            explanations = cls._explanations(args.explanation)
            digests = {
                str(item["subject"]): str(item["digest"])
                for item in document["decisions"]
                if item.get("digest")
            }
            body = PrComment.render(results, explanations, args.owner, digests)
            note = PrComment.notification(results, args.owner, args.pr) if args.owner else None
        except (OSError, ValueError, KeyError, TypeError, DecisionError) as problem:
            raise ConfigError(
                f"pr-comment: not the output of `decide --lock`, or a bad option: {problem}"
            ) from problem
        (stdout or sys.stdout).write(body)
        if getattr(args, "annotations_out", None):
            from pathlib import Path as _Path

            lines = PrComment.annotations(results, explanations, digests)
            _Path(args.annotations_out).write_text(
                "".join(f"{line}\n" for line in lines), encoding="utf-8"
            )
        if args.notification_out and note is not None:
            cls._write(args.notification_out, note)
        return int(ExitCode.CLEAN)

    @staticmethod
    def _explanations(path: str | None) -> dict[str, Any]:
        if not path:
            return {}
        from pathlib import Path as _Path

        found = json.loads(_Path(path).read_text(encoding="utf-8"))
        if not isinstance(found, dict):
            raise ValueError("the explanations are `{<artifact digest>: explanation}`")
        return found

    @staticmethod
    def _write(path: Path | str, note: dict[str, object]) -> None:
        from pathlib import Path as _Path

        _Path(path).write_text(json.dumps(note, sort_keys=True) + "\n", encoding="utf-8")
