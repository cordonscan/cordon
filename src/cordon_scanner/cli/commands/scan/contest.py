"""What `scan` prints under a block: how to contest it (BP-5-23).

With a platform configured (`CORDON_CLOUD_URL`, https), the four ways the platform gives for a refusal, each with its link made from the
platform's base and the subject and decision digest: use an allowed version, request an exception, report a false positive, and the
maintainer's appeal. Without one, the one thing every device has: the page that explains the reason code."""

from __future__ import annotations

import os
from typing import ClassVar


class ContestWays:
    REASONS: ClassVar[str] = "https://www.cordonscan.com/reasons"
    WAYS: ClassVar[tuple[tuple[str, str], ...]] = (
        ("Use an allowed version", "allowed-versions"),
        ("Request an exception", "exceptions/new"),
        ("Report a false positive", "false-positives/new"),
        ("Appeal as the maintainer", "appeals/new"),
    )

    @classmethod
    def render(cls, decision: object, subject: str) -> str:
        """The lines to print for a blocked `decision`, or an empty string for one that is not a block."""
        if decision is None or not getattr(decision, "blocked", False):
            return ""
        base = os.environ.get("CORDON_CLOUD_URL", "").strip()
        if base:
            from cordon_scanner.cloud.agent.pr_comment import PrComment

            try:
                lines = [
                    f"  {label}: {PrComment.link(base, path, subject, decision)}"  # type: ignore[arg-type]
                    for label, path in cls.WAYS
                ]
            except ValueError:
                lines = []
            if lines:
                return "To contest this:\n" + "\n".join(lines)
        codes = getattr(decision, "reason_codes", ())
        first = codes[0] if codes else ""
        return f"Why it was blocked: {cls.REASONS}#{first}" if first else f"Reasons: {cls.REASONS}"


__all__ = ["ContestWays"]
