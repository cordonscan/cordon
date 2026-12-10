"""The pull-request comment for a set of decisions (flow 9.1), and the one notification a REVIEW result raises.

The comment says what was decided and why, and, for a result that needs a person (REVIEW or BLOCK), gives what the author can do about
it as the platform says it (`PlatformActions`: each action's label and its console link, or why it is not available). It makes no
link of its own: with no explanation from the platform it points at the page that explains the reason code. Text that came from a
package (a name, a reason) is written as plain text: markup, links and table breaks are neutralised.
"""

from __future__ import annotations

import hashlib
import re
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.decide.decision.outcome import Decision, States

if TYPE_CHECKING:
    from collections.abc import Mapping


class PrComment:
    """`render(results, explanations)` and `notification(results, owner, pr)`; `results` are (artifact name, Decision) pairs."""

    MAX_REASONS: ClassVar[int] = 5
    MAX_TEXT: ClassVar[int] = 300
    MAX_ROWS: ClassVar[int] = 50
    MAX_SUBJECTS: ClassVar[int] = 10
    REASONS: ClassVar[str] = "https://www.cordonscan.com/reasons"
    _OWNER: ClassVar[re.Pattern[str]] = re.compile(
        r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:/[A-Za-z0-9_.-]{1,100})?"
    )
    _MARKUP: ClassVar[re.Pattern[str]] = re.compile(r"[\\`*_<>\[\]()|#!&~]")

    @classmethod
    def text(cls, value: str) -> str:
        """`value` as one line of plain text in markdown: every character that could open markup or HTML is escaped."""
        flat = " ".join(value.split())[: cls.MAX_TEXT]
        return cls._MARKUP.sub(lambda m: "\\" + m.group(0), flat)

    @classmethod
    def verdict(cls, results: list[tuple[str, Decision]]) -> str:
        """The strictest state of the results (ALLOW when there are none)."""
        state = States.ALLOW
        for _name, decision in results:
            state = States.stricter(state, decision.state)
        return state

    @classmethod
    def render(
        cls,
        results: list[tuple[str, Decision]],
        explanations: Mapping[str, Any] | None = None,
        owner: str | None = None,
        digests: Mapping[str, str] | None = None,
    ) -> str:
        overall = cls.verdict(results)
        lines = [f"## Cordon: {overall}", ""]
        for name, decision in results[: cls.MAX_ROWS]:
            lines.append(
                f"- **{cls.text(name)}**: {decision.state} ({', '.join(cls.text(c) for c in decision.reason_codes)})"
            )
            lines.append(f"  {cls.text(decision.summary_line)}")
            lines.extend(
                f"  - {cls.text(r.sentence)}"
                for r in decision.explanation.reasons[: cls.MAX_REASONS]
            )
        if len(results) > cls.MAX_ROWS:
            lines.append(f"- and {len(results) - cls.MAX_ROWS} more")
        needing = [(n, d) for n, d in results if States.rank(d.state) >= States.rank(States.REVIEW)]
        for name, decision in needing[: cls.MAX_SUBJECTS]:
            lines += ["", f"What you can do about **{cls.text(name)}**:", ""]
            found = (explanations or {}).get((digests or {}).get(name, ""))
            lines += cls._ways(found, decision)
        if len(needing) > cls.MAX_SUBJECTS:
            lines += ["", f"- and {len(needing) - cls.MAX_SUBJECTS} more"]
        if owner is not None and overall == States.REVIEW:
            if not cls._OWNER.fullmatch(owner):
                raise ValueError("the owner is a GitHub user or `org/team` name")
            lines += ["", f"Needs review from @{owner}."]
        return "\n".join(lines) + "\n"

    @classmethod
    def _ways(cls, explanation: object, decision: Decision) -> list[str]:
        """The platform's actions, each a link to its console page or the reason it is not available; the page that explains the reason
        code when the platform gave none."""
        from cordon_scanner.cloud.agent.explain.platform_actions import PlatformActions

        actions = PlatformActions.of(explanation)
        if not actions:
            first = decision.reason_codes[0] if decision.reason_codes else ""
            return [
                f"- Why this was decided: {cls.REASONS}#{first}"
                if first
                else f"- Reasons: {cls.REASONS}"
            ]
        return [
            f"- [{cls.text(a.label)}]({a.link})"
            if a.link
            else f"- {cls.text(a.label)}: {cls.text(a.why or '')}"
            for a in actions
        ]

    MAX_ANNOTATIONS: ClassVar[int] = 10

    @classmethod
    def annotations(
        cls,
        results: list[tuple[str, Decision]],
        explanations: Mapping[str, Any] | None = None,
        digests: Mapping[str, str] | None = None,
    ) -> list[str]:
        """GitHub workflow commands, one per decision that is not an ALLOW (at most ten of each level, as GitHub shows no more), each naming
        the decision by its id: the platform's `decision_id` when it explained the block, else the decision's own `inputs_digest`."""
        from cordon_scanner.report.github import GithubReporter

        level = {States.BLOCK: "error", States.REVIEW: "warning"}
        shown: dict[str, int] = {"error": 0, "warning": 0}
        lines: list[str] = []
        for name, decision in results:
            kind = level.get(decision.state)
            if kind is None or shown[kind] >= cls.MAX_ANNOTATIONS:
                continue
            shown[kind] += 1
            found = (explanations or {}).get((digests or {}).get(name, ""))
            given = found.get("decision_id") if isinstance(found, dict) else None
            identity = given if isinstance(given, str) and given else decision.inputs_digest
            title = GithubReporter._escape_property(
                f"Cordon {decision.state} {', '.join(decision.reason_codes)}"
            )
            message = GithubReporter._escape_data(
                f"{name}: {decision.summary_line} [decision {identity}]"
            )
            lines.append(f"::{kind} title={title}::{message}")
        return lines

    @classmethod
    def notification(
        cls, results: list[tuple[str, Decision]], owner: str, pr: str
    ) -> dict[str, Any] | None:
        """The one notification a REVIEW result raises, to `owner`: None for any other result. Its `key` is the same for the same
        decisions on the same pull request, so a re-run or an edited comment never raises a second one."""
        if cls.verdict(results) != States.REVIEW:
            return None
        digests = sorted(d.inputs_digest for _n, d in results if d.state == States.REVIEW)
        key = hashlib.sha256("\n".join([pr, *digests]).encode("utf-8")).hexdigest()
        return {
            "type": "notification",
            "to": owner,
            "pull_request": pr,
            "state": States.REVIEW,
            "subjects": sorted({n for n, d in results if d.state == States.REVIEW})[: cls.MAX_ROWS],
            "key": key,
        }


__all__ = ["PrComment"]
