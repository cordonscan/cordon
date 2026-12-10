"""The public failure gate: a scan result against a policy, answered by the decision function."""

from __future__ import annotations

from cordon_scanner.decide.decided_verdict import DecidedVerdict
from cordon_scanner.decide.policy import Verdict
from cordon_scanner.foundation.config.policy import Policy
from cordon_scanner.foundation.results import ScanResult


class PolicyGate:
    """Decides whether a scan result should fail the build.

    Separate from the scan itself, and from reporting. The gate is the only
    thing a CI pipeline acts on, so it is kept small enough to read in one
    sitting and has no dependency on how findings are rendered.

    Stateless: the policy is passed in rather than held, because one process may
    evaluate the same result against an organisation policy and a repository one
    to explain which of them failed the build.
    """

    @classmethod
    def evaluate(cls, result: ScanResult, policy: Policy) -> Verdict:
        """The verdict of a scan against a policy, from the decision function at the cli point. Nothing here decides."""
        return DecidedVerdict.of(result, policy, "cli")


__all__ = ["PolicyGate"]
