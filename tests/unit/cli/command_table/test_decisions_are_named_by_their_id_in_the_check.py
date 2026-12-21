"""A decide-mode CI run names each decision by its id where the change's author sees it.

The id is the decision's `inputs_digest`, the same id the platform records the decision under and the agent hook
reports. Each row of the pull-request comment names it, and `pr-comment --format github-annotations` turns the same
`decide --lock` output into the check's annotations: one `::error` per BLOCK and one `::warning` per REVIEW, titled
with the first reason code and naming the subject and the decision id, or a `::notice` when nothing holds the change.
The Action writes them on every decide-mode run, a push as well as a pull request, after a failed gate too.
"""

from __future__ import annotations

import io
import json
from argparse import Namespace
from typing import Any

from cordon_scanner.cli.commands.decision.pr_comment import PrCommentCommand
from cordon_scanner.decide.decision.outcome import Decision, Explanation, PolicyRef, Reason, States
from support import ROOT

BASE = "https://cordon.example.com/t/acme"


class Gate:
    """`decide --lock` output with one decision per state given, each with its own id."""

    @staticmethod
    def decision(state: str, index: int, codes: tuple[str, ...] = ("R604",)) -> Decision:
        return Decision(
            state=state,
            reason_codes=codes,
            explanation=Explanation(
                "A reviewer is needed.", (Reason(codes[0], "the tool description changed"),)
            ),
            obligations=(),
            inputs_digest="sha256:" + f"{index:x}" * 64,
            policy=PolicyRef("default", 1, "sha256:" + "b" * 64),
        )

    @classmethod
    def document(cls, *states: str, codes: tuple[str, ...] = ("R604",)) -> dict[str, Any]:
        decisions = [
            {"subject": f"npm:p{i}@1.0.0", "decision": cls.decision(state, i, codes).to_json()}
            for i, state in enumerate(states)
        ]
        return {"state": states[0], "passes": States.BLOCK not in states, "decisions": decisions}

    @staticmethod
    def run(document: dict[str, Any], output: str = "markdown") -> str:
        out = io.StringIO()
        args = Namespace(
            base=BASE, owner=None, pr="acme/app#12", notification_out=None, format=output
        )
        assert PrCommentCommand.run(args, io.StringIO(json.dumps(document)), out) == 0
        return out.getvalue()

    @staticmethod
    def id_of(index: int) -> str:
        return "sha256:" + f"{index:x}" * 64


class TestTheCommentNamesEachDecision:
    def test_every_row_names_its_decision_id(self) -> None:
        body = Gate.run(Gate.document(States.REVIEW, States.ALLOW))
        assert f"decision `{Gate.id_of(0)}`" in body
        assert f"decision `{Gate.id_of(1)}`" in body

    def test_the_id_is_on_its_own_row(self) -> None:
        rows = [
            line
            for line in Gate.run(Gate.document(States.BLOCK, States.ALLOW)).splitlines()
            if "**npm:" in line
        ]
        assert Gate.id_of(0) in rows[0] and Gate.id_of(1) not in rows[0]

    def test_an_id_that_is_not_a_decision_id_is_not_echoed(self) -> None:
        document = Gate.document(States.BLOCK)
        document["decisions"][0]["decision"]["inputs_digest"] = (
            "sha256:x`) [evil](https://evil.example"
        )
        (row,) = [line for line in Gate.run(document).splitlines() if line.startswith("- **npm:")]
        assert row.endswith("decision `not known`") and "evil" not in row


class TestTheAnnotations:
    def test_a_block_is_an_error_titled_with_its_reason_naming_the_subject_and_the_id(self) -> None:
        lines = Gate.run(
            Gate.document(States.BLOCK, codes=("R100", "R604")), "github-annotations"
        ).splitlines()
        assert len(lines) == 1
        assert lines[0].startswith("::error title=Cordon BLOCK R100::")
        assert "npm%3Ap0@1.0.0" not in lines[0] and "npm:p0@1.0.0" in lines[0]
        assert f"decision {Gate.id_of(0)}" in lines[0]

    def test_a_review_is_a_warning_and_an_allow_is_not_annotated(self) -> None:
        lines = Gate.run(
            Gate.document(States.REVIEW, States.ALLOW), "github-annotations"
        ).splitlines()
        assert [line.split("::")[1].split(" ")[0] for line in lines] == ["warning"]
        assert Gate.id_of(0) in lines[0] and Gate.id_of(1) not in lines[0]

    def test_nothing_held_is_one_notice(self) -> None:
        lines = Gate.run(
            Gate.document(States.ALLOW, States.ALLOW), "github-annotations"
        ).splitlines()
        assert len(lines) == 1 and lines[0].startswith("::notice title=Cordon ALLOW::")
        assert "2 decision(s)" in lines[0]

    def test_text_cannot_end_the_command_or_start_another(self) -> None:
        document = Gate.document(States.BLOCK)
        document["decisions"][0]["subject"] = "npm:x@1\n::error::forged"
        (line,) = Gate.run(document, "github-annotations").splitlines()
        assert "\n" not in line and "%0A::error::forged" in line

    def test_the_markdown_comment_is_still_the_default(self) -> None:
        assert Gate.run(Gate.document(States.REVIEW), "markdown").startswith("## Cordon: REVIEW")


class TestTheActionWritesThem:
    text = (ROOT / "action" / "action.yml").read_text(encoding="utf-8")
    step = (
        text.split("Annotate the decisions", 1)[1].split("\n    - name:", 1)[0]
        if "Annotate the decisions" in text
        else ""
    )

    def test_the_step_runs_on_every_decide_mode_run_even_after_a_failed_gate(self) -> None:
        assert "if: always() && inputs.mode == 'decide'\n" in self.step

    def test_it_prints_the_annotations_from_the_same_decide_output(self) -> None:
        assert "--format github-annotations" in self.step and "< cordon-decision.json" in self.step

    def test_chosen_text_reaches_the_shell_only_through_the_environment(self) -> None:
        assert "run: |" in self.step and "${{" not in self.step.split("run: |", 1)[1]

    def test_it_comes_after_the_decision_and_before_the_comment(self) -> None:
        names = ("Decide", "Annotate the decisions", "Comment the decisions on the pull request")
        order = [self.text.find(f"- name: {n}\n") for n in names]
        assert -1 not in order and order == sorted(order)
