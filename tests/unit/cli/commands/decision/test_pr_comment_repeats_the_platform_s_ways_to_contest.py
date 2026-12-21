"""`pr-comment` repeats the four ways to contest a refusal that the platform gave beside its decision, and builds no link of its
own for that artifact; an entry with no such answer keeps the comment's own three links."""

from __future__ import annotations

import io
import json
import re
from argparse import Namespace
from pathlib import Path
from typing import Any, ClassVar

from cordon_scanner.cli.commands.decision.pr_comment import PrCommentCommand
from cordon_scanner.decide.decision.outcome import Decision, Explanation, PolicyRef, Reason, States

BASE = "https://cordon.example.com/t/acme"


class Gate:
    CONTEST: ClassVar[dict[str, Any]] = {
        "alternative": {"version": "1.4.0", "runs_in": 3},
        "exception": {"path": "/exceptions", "label": "Ask for an exception"},
        "false_positive": {
            "path": "",
            "label": "Not available: reports are for learned-detector findings.",
        },
        "appeal": {
            "path": "",
            "label": "Only a verdict from the shared intelligence can be appealed.",
        },
    }

    @staticmethod
    def entry(state: str, contest: object = None) -> dict[str, Any]:
        decision = Decision(
            state=state,
            reason_codes=("R604",),
            explanation=Explanation(
                "A reviewer is needed.", (Reason("R604", "the tool description changed"),)
            ),
            obligations=(),
            inputs_digest="sha256:" + "a" * 64,
            policy=PolicyRef("default", 1, "sha256:" + "b" * 64),
        )
        item: dict[str, Any] = {"subject": "npm:left-pad@1.3.0", "decision": decision.to_json()}
        if contest is not None:
            item["contest"] = contest
        return {"state": state, "passes": state != "BLOCK", "decisions": [item]}

    @staticmethod
    def run(document: dict[str, Any], tmp_path: Path) -> str:
        out = io.StringIO()
        args = Namespace(
            base=BASE, owner=None, pr="acme/app#12", notification_out=str(tmp_path / "note.json")
        )
        assert PrCommentCommand.run(args, io.StringIO(json.dumps(document)), out) == 0
        return out.getvalue()


class TestThePlatformsWaysToContest:
    def test_a_refusal_the_platform_answered_repeats_its_four_ways_and_no_link_of_the_comment(
        self, tmp_path: Path
    ) -> None:
        body = Gate.run(Gate.entry(States.BLOCK, Gate.CONTEST), tmp_path)
        assert (
            "To contest it: use version 1.4.0, already run in 3 repositories; Ask for an exception"
            in body
        )
        assert "Only a verdict from the shared intelligence can be appealed." in body
        assert not re.findall(r"\]\(https://", body)

    def test_with_no_answer_beside_it_the_comment_keeps_its_own_three_links(
        self, tmp_path: Path
    ) -> None:
        body = Gate.run(Gate.entry(States.BLOCK), tmp_path)
        assert "To contest it" not in body
        assert len(re.findall(r"\]\(https://cordon\.example\.com/t/acme/", body)) == 3

    def test_an_answer_not_of_the_platforms_shape_is_not_repeated(self, tmp_path: Path) -> None:
        broken = {k: v for k, v in Gate.CONTEST.items() if k != "appeal"}
        body = Gate.run(Gate.entry(States.BLOCK, broken), tmp_path)
        assert "To contest it" not in body
        assert len(re.findall(r"\]\(https://cordon\.example\.com/t/acme/", body)) == 3

    def test_the_platforms_labels_are_written_as_plain_text(self, tmp_path: Path) -> None:
        loud = json.loads(json.dumps(Gate.CONTEST))
        loud["exception"]["label"] = "[Click](https://evil.example/x) | <b>now</b>"
        body = Gate.run(Gate.entry(States.BLOCK, loud), tmp_path)
        assert "](https://evil.example" not in body and "<b>" not in body
