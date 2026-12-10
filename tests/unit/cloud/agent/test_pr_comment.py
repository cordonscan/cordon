"""The PR comment shows the explanation and the platform's own actions; a REVIEW result creates one notification to the owner."""

from __future__ import annotations

import re
from typing import Any

import pytest

from cordon_scanner.cloud.agent.pr_comment import PrComment
from cordon_scanner.decide.decision.outcome import Decision, Explanation, PolicyRef, Reason, States
from unit.cloud.agent.explain.platform_actions.test_platform_actions import CONSOLE, Recorded

DIGEST = "sha256:" + "e" * 64
OTHER = "sha256:" + "f" * 64


class Platform:
    """What the platform explained, by artifact digest, and which digest each subject of the results has."""

    @staticmethod
    def explained(explanation: dict[str, Any]) -> dict[str, Any]:
        return {DIGEST: explanation}

    @staticmethod
    def digests(*names: str) -> dict[str, str]:
        return dict.fromkeys(names, DIGEST)


BASE = Platform.explained(Recorded.block())


class Kit:
    @staticmethod
    def decision(
        state: str,
        code: str = "R604",
        text: str = "the tool description changed",
        digest: str = "a" * 64,
    ) -> Decision:
        return Decision(
            state=state,
            reason_codes=(code,),
            explanation=Explanation("A reviewer is needed.", (Reason(code, text),)),
            obligations=(),
            inputs_digest="sha256:" + digest,
            policy=PolicyRef("default", 1, "sha256:" + "b" * 64),
        )


class TestTheComment:
    def test_a_review_result_shows_the_explanation_and_the_platforms_links(self) -> None:
        body = PrComment.render(
            [("npm:left-pad@1.3.0", Kit.decision(States.REVIEW))],
            BASE,
            digests=Platform.digests("npm:left-pad@1.3.0"),
        )
        assert (
            "## Cordon: REVIEW" in body
            and "the tool description changed" in body
            and "R604" in body
        )
        assert re.findall(r"\]\((https://[^)]+)\)", body) == [
            f"{CONSOLE}/exceptions?ask=1",
            f"{CONSOLE}/findings/f_1",
            f"{CONSOLE}/findings/f_1",
        ]

    def test_an_action_that_is_not_available_says_why_and_has_no_link(self) -> None:
        body = PrComment.render(
            [("npm:x@1", Kit.decision(States.BLOCK, "R102"))],
            Platform.explained(Recorded.hard_stop()),
            digests=Platform.digests("npm:x@1"),
        )
        assert "- Request an exception: R102 is a hard stop that no exception lifts." in body
        assert f"{CONSOLE}/exceptions" not in body

    def test_with_no_explanation_it_points_at_the_reasons_page_and_makes_no_link(self) -> None:
        body = PrComment.render([("npm:x@1", Kit.decision(States.REVIEW))])
        assert "https://www.cordonscan.com/reasons#R604" in body
        assert "](" not in body

    def test_an_allow_result_offers_no_actions(self) -> None:
        body = PrComment.render([("npm:ok@1.0.0", Kit.decision(States.ALLOW, "R100"))])
        assert "## Cordon: ALLOW" in body and "https://" not in body

    def test_each_blocked_subject_gets_the_actions_of_its_own_digest(self) -> None:
        results = [
            ("npm:a@1", Kit.decision(States.BLOCK, "R201", digest="c" * 64)),
            ("npm:b@1", Kit.decision(States.BLOCK, "R102", digest="d" * 64)),
            ("npm:ok@1", Kit.decision(States.ALLOW, "R100", digest="9" * 64)),
        ]
        explained = {DIGEST: Recorded.block(), OTHER: Recorded.hard_stop()}
        body = PrComment.render(
            results, explained, digests={"npm:a@1": DIGEST, "npm:b@1": OTHER, "npm:ok@1": DIGEST}
        )
        first, second = body.split("What you can do about **npm:b@1**")
        assert "**npm:a@1**" in first and f"]({CONSOLE}/exceptions?ask=1)" in first
        assert "R102 is a hard stop" in second and f"]({CONSOLE}/exceptions" not in second
        assert body.count("What you can do about") == 2  # the allowed result has none

    def test_at_most_ten_subjects_get_actions_and_the_rest_are_counted(self) -> None:
        results = [
            (f"npm:p{i}@1", Kit.decision(States.BLOCK, "R201", digest=f"{i:x}" * 64))
            for i in range(13)
        ]
        body = PrComment.render(results, BASE, digests={n: DIGEST for n, _ in results})
        assert body.count("What you can do about") == PrComment.MAX_SUBJECTS == 10
        assert "- and 3 more" in body.split("What you can do about **npm:p9@1**")[1]

    def test_a_subject_with_another_digest_is_not_given_the_actions_of_this_one(self) -> None:
        body = PrComment.render(
            [("npm:x@1", Kit.decision(States.BLOCK, "R201"))],
            BASE,
            digests={"npm:x@1": OTHER},
        )
        assert CONSOLE not in body and "reasons#R201" in body

    def test_package_text_cannot_make_markup_or_a_link(self) -> None:
        hostile = Kit.decision(
            States.REVIEW,
            text="<img src=x onerror=1> [click](https://evil.example/x) | `rm`\n# head",
        )
        body = PrComment.render([("npm:x@1", hostile)])
        reason = next(line for line in body.splitlines() if "click" in line)
        assert (
            not re.search(r"(?<!\\)[<>\[\]`|]", reason)
            and "](https://evil" not in reason
            and "\\[click\\]" in reason
        )


class TestALongAndAnOwnedComment:
    def test_rows_past_the_limit_are_counted_not_listed(self) -> None:
        results = [
            (f"npm:p{i}@1", Kit.decision(States.ALLOW, "R100"))
            for i in range(PrComment.MAX_ROWS + 3)
        ]
        assert "- and 3 more" in PrComment.render(results)

    def test_a_review_names_its_owner_and_a_bad_owner_is_refused(self) -> None:
        results = [("npm:a@1", Kit.decision(States.REVIEW))]
        assert "Needs review from @acme/security." in PrComment.render(
            results, None, owner="acme/security"
        )
        with pytest.raises(ValueError, match="GitHub user"):
            PrComment.render(results, None, owner="not an owner")


class TestTheNotification:
    def test_a_review_result_raises_one_notification_to_the_owner(self) -> None:
        results = [
            ("npm:a@1", Kit.decision(States.REVIEW)),
            ("npm:b@1", Kit.decision(States.REVIEW, digest="c" * 64)),
        ]
        note = PrComment.notification(results, "owner@acme", "acme/app#12")
        assert (
            note is not None
            and note["to"] == "owner@acme"
            and note["subjects"] == ["npm:a@1", "npm:b@1"]
        )

    def test_the_same_decisions_on_the_same_pull_request_give_the_same_key(self) -> None:
        one = PrComment.notification([("npm:a@1", Kit.decision(States.REVIEW))], "o", "acme/app#12")
        again = PrComment.notification(
            [("npm:a@1", Kit.decision(States.REVIEW))], "o", "acme/app#12"
        )
        other = PrComment.notification(
            [("npm:a@1", Kit.decision(States.REVIEW))], "o", "acme/app#13"
        )
        assert one is not None and again is not None and other is not None
        assert one["key"] == again["key"] != other["key"]

    @pytest.mark.parametrize("state", [States.ALLOW, States.ALLOW_WITH_CONDITIONS, States.BLOCK])
    def test_any_other_result_raises_none(self, state: str) -> None:
        assert (
            PrComment.notification([("npm:a@1", Kit.decision(state))], "o", "acme/app#12") is None
        )
