"""`explain-blocks`: what the platform says a person can do about each blocked artifact of a gate's question.

The action asks the platform once, with the same question file `decide --lock` read, and keeps the platform's own explanation of each
artifact it decides BLOCK: `{<artifact digest>: explanation}`, the file `pr-comment --explanation` reads. The platform and the token come
from the environment only (`CORDON_CLOUD_URL`, `CORDON_TOKEN`: a CI token, never a device token), never from an argument, and nothing but
counts is printed. With no platform or no token it writes `{}` and the comment keeps the reasons-page line.

An answer is kept only when it is about an artifact that was asked, says BLOCK, carries an envelope whose statement names that digest and
that state, and an explanation. The envelope's signature is not checked here: a CI job holds no pinned root to check it with."""

from __future__ import annotations

import base64
import json
import os
import sys
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.foundation.errors import ConfigError, ExitCode

if TYPE_CHECKING:
    import argparse
    from typing import TextIO


class ExplainBlocksCommand:
    MAX_ARTIFACTS: ClassVar[int] = 500

    @staticmethod
    def add_parser(sub: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
        explain = sub.add_parser(
            "explain-blocks",
            help="the platform's explanations of the blocked artifacts of a `decide --lock` question (stdin), for `pr-comment --explanation`",
        )
        explain.add_argument(
            "--out", required=True, help="write {<artifact digest>: explanation} here"
        )

    @classmethod
    def run(
        cls, args: argparse.Namespace, stdin: TextIO | None = None, stderr: TextIO | None = None
    ) -> int:
        from pathlib import Path

        from cordon_scanner.cloud import CloudEndpoint, CloudError
        from cordon_scanner.cloud.transport import CloudTransport

        err = stderr or sys.stderr
        try:
            question = json.loads((stdin or sys.stdin).read())
            asked = cls.asked(question)
        except (ValueError, KeyError, TypeError) as problem:
            raise ConfigError(f"explain-blocks: not a gate question: {problem}") from problem
        url, token = (
            os.environ.get("CORDON_CLOUD_URL", "").strip(),
            os.environ.get("CORDON_TOKEN", ""),
        )
        found: dict[str, Any] = {}
        if url and token and asked:
            try:
                response = CloudTransport.request(
                    "POST",
                    f"{CloudEndpoint.base_url(url)}/v1/decide",
                    json_body=cls.body(question, asked),
                    token=token,
                )
                if response.status == 200:
                    found = cls.explanations(response.body, asked)
            except (CloudError, ValueError, KeyError, TypeError):
                found = {}
        Path(args.out).write_text(json.dumps(found, sort_keys=True) + "\n", encoding="utf-8")
        print(f"explain-blocks: {len(found)} of {len(asked)} artifacts explained", file=err)
        return int(ExitCode.CLEAN)

    @classmethod
    def asked(cls, question: dict[str, Any]) -> list[dict[str, str]]:
        """The `{subject, version, digest}` of each artifact of the question that has a digest."""
        items = question.get("artifacts") or (
            [question["artifact"]] if "artifact" in question else []
        )
        found = [
            {
                "subject": str(item["subject_id"]),
                "version": str(item.get("version") or ""),
                "digest": str(item["digest"]),
            }
            for item in items
            if item.get("digest")
        ]
        return found[: cls.MAX_ARTIFACTS]

    @staticmethod
    def body(question: dict[str, Any], asked: list[dict[str, str]]) -> dict[str, Any]:
        context = question.get("context") or {}
        return {
            "artifacts": asked,
            "context": {
                "point": "ci_gate",
                "environment": str(context.get("environment") or "ci"),
                "actor": "ci",
            },
            "mode": "cached_only",
        }

    @classmethod
    def explanations(cls, body: Any, asked: list[dict[str, str]]) -> dict[str, Any]:
        wanted = {a["digest"] for a in asked}
        kept: dict[str, Any] = {}
        for entry in body.get("decisions") or ():
            digest = entry.get("digest")
            if (
                digest in wanted
                and entry.get("state") == "BLOCK"
                and isinstance(entry.get("explanation"), dict)
                and cls.states(entry.get("envelope"), str(digest), "BLOCK")
            ):
                kept[digest] = entry["explanation"]
        return kept

    @staticmethod
    def states(envelope: object, digest: str, state: str) -> bool:
        """Whether the envelope's statement is about `digest` and says `state`."""
        try:
            statement = json.loads(base64.b64decode(envelope["payload"]))  # type: ignore[index]
            algorithm, _, value = digest.partition(":")
            subject = statement["subject"]
            return (
                len(subject) == 1
                and subject[0]["digest"] == {algorithm: value}
                and statement["predicate"]["state"] == state
            )
        except (ValueError, KeyError, TypeError):
            return False
