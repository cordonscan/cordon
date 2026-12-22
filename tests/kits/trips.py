"""What the policy's decision says of one finding or one result, for tests that ask the question a gate used to answer."""

from __future__ import annotations

from cordon_scanner.decide.decided_verdict import DecidedVerdict
from cordon_scanner.foundation.config.policy import Policy
from cordon_scanner.foundation.models import Finding
from cordon_scanner.foundation.results import ScanResult


class Trips:
    @staticmethod
    def finding(finding: Finding, policy: Policy) -> bool:
        """Whether the decision names this one finding as meeting the policy."""
        return bool(DecidedVerdict.tripping(ScanResult(findings=(finding,)), policy, "cli"))

    @staticmethod
    def blocking(result: ScanResult, policy: Policy) -> tuple[Finding, ...]:
        return DecidedVerdict.blocking(result, policy, "cli")
