"""What `scan` prints under a block: how to contest it.

With the platform's explanation of the blocked decision, each action it gives, as it gives it: its label and its console link, or
why the action is not available. Without one (offline, or a decision made here, which the platform has not seen), the one thing every
device has: the page that explains the reason code. No console address is ever made here."""

from __future__ import annotations

from typing import ClassVar


class ContestWays:
    REASONS: ClassVar[str] = "https://www.cordonscan.com/reasons"

    @classmethod
    def render(cls, decision: object, explanation: object = None) -> str:
        """The lines to print for a blocked `decision`, or an empty string for one that is not a block."""
        if decision is None or not getattr(decision, "blocked", False):
            return ""
        from cordon_scanner.cloud.agent.explain.platform_actions import PlatformActions

        lines = PlatformActions.lines(explanation)
        if lines:
            return "To contest this:\n" + "\n".join(lines)
        codes = getattr(decision, "reason_codes", ())
        first = codes[0] if codes else ""
        return f"Why it was blocked: {cls.REASONS}#{first}" if first else f"Reasons: {cls.REASONS}"


__all__ = ["ContestWays"]
