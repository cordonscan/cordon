"""The verdict of a scan, as `decide()` gives it: what the command line, the CI gate and the cloud runner exit by (BP-8-2).

The scan's result and the legacy policy are written as evidence and a compiled policy (`LegacyBridge`), the one decision function is
asked at the point the caller names (`PointRuntime.ask`), and the decision's state is the exit code: BLOCK is a failure, anything else
a pass. The exit code's kind is read back from the decision's reasons: a scan that did not finish under `fail_on_incomplete`, or a
content gap no acceptance covers, is INCOMPLETE; findings that met the policy are FINDINGS, and the findings behind the content
reasons are the verdict's `triggering` ones. `PolicyGate` stays as the reference the equivalence tests hold this to
(`LegacyBridge.differences`); nothing here reads it to decide.
"""

from __future__ import annotations

from datetime import UTC, date, datetime

from cordon_scanner.decide.decision.evidence import ArtifactRef
from cordon_scanner.decide.decision.legacy import LegacyBridge
from cordon_scanner.decide.decision.outcome import Decision
from cordon_scanner.decide.points import PointRuntime
from cordon_scanner.decide.policy import Verdict
from cordon_scanner.foundation.config.policy import Policy
from cordon_scanner.foundation.errors import ExitCode
from cordon_scanner.foundation.results import ScanResult


class DecidedVerdict:
    SUBJECT = "pkg:scan/target"
    ENVIRONMENT = "scan"

    @classmethod
    def decision(
        cls, result: ScanResult, policy: Policy, point: str, today: date | None = None
    ) -> Decision:
        today = today or date.today()
        return PointRuntime.ask(
            point,
            ArtifactRef("package", cls.SUBJECT),
            LegacyBridge.evidence(result, policy, today),
            LegacyBridge.compiled(policy),
            datetime(today.year, today.month, today.day, 12, tzinfo=UTC),
            environment=cls.ENVIRONMENT,
        )

    @classmethod
    def of(
        cls, result: ScanResult, policy: Policy, point: str = "cli", today: date | None = None
    ) -> Verdict:
        """The scan's verdict at `point`, from the decision."""
        decision = cls.decision(result, policy, point, today)
        if not decision.blocked:
            if not result.complete:
                return Verdict(
                    ExitCode.CLEAN,
                    "no findings met the failure policy (scan was incomplete)",
                    (),
                    decision,
                )
            return Verdict(ExitCode.CLEAN, "no findings met the failure policy", (), decision)
        reasons = decision.explanation.reasons
        if not result.complete and policy.fail_on_incomplete:
            return Verdict(
                ExitCode.INCOMPLETE,
                "the scan did not complete and policy requires a complete scan",
                (),
                decision,
            )
        content = {
            (item.rule_id, item.path or None, item.line)
            for item in reasons
            if item.code in LegacyBridge.RULE_CODES
        }
        triggering = tuple(
            f
            for f in result.active
            if (f.rule_id, f.location.path or None, f.location.line) in content
        )
        if triggering:
            worst = max(f.severity for f in triggering)
            return Verdict(
                ExitCode.FINDINGS,
                f"{len(triggering)} finding(s) met the failure policy (highest: {worst})",
                triggering,
                decision,
            )
        gaps = [item for item in reasons if item.code == "R204" and item.rule_id]
        first = gaps[0] if gaps else None
        where = f"{first.rule_id} at {first.path}" if first else "unknown"
        more = f", and {len(gaps) - 1} more" if len(gaps) > 1 else ""
        return Verdict(
            ExitCode.INCOMPLETE,
            f"part of the content was not examined because of the content itself ({where}{more}); "
            "a file's gap is accepted only in policy.accepted_gaps",
            (),
            decision,
        )


__all__ = ["DecidedVerdict"]
