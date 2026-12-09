"""A dependency change decided by `decide()`: what `cordon-scanner review` and the pre-merge check exit by (BP-8-4).

Each changed package is evidence at the `ci_gate` point: a known-malicious release is an intel match (R100), a known vulnerability or
a release finding is a finding fact with its severity and category. The policy blocks a finding of severity high or critical, which is
what the review has always failed a pull request on; the decision's state, not a second test, is the exit. The review's own
`reasons()` stay as the annotations' text, and the tests hold the two to the same answer and the same codes."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, ClassVar

from cordon_scanner.decide.decision.compiler import PolicyCompiler
from cordon_scanner.decide.decision.evidence import (
    ArtifactRef,
    EvidenceSet,
    FindingFact,
    IntelMatch,
)
from cordon_scanner.decide.decision.policy_source import PolicySource
from cordon_scanner.decide.points import PointRuntime

if TYPE_CHECKING:
    from cordon_scanner.decide.decision.outcome import Decision
    from cordon_scanner.decide.decision.table import CompiledPolicy


class ChangeDecision:
    POINT = "ci_gate"
    ENVIRONMENT = "pull-request"
    SOURCE: ClassVar[str] = "cordon-intel"

    @classmethod
    def policy(cls) -> CompiledPolicy:
        return PolicyCompiler.compile(
            PolicySource.from_json(
                {
                    "policy_schema": 2,
                    "id": "review",
                    "version": 1,
                    "rules": [
                        {
                            "id": "review-high",
                            "tier": "deny",
                            "then": "block",
                            "when": {"finding.severity": ">=high"},
                        }
                    ],
                    "defaults": {"default": "allow", "on_incomplete": {"*": "warn"}},
                }
            )
        )

    @staticmethod
    def severity(text: str) -> str:
        text = text.lower()
        return text if text in FindingFact.SEVERITIES else "low"

    @classmethod
    def evidence(cls, change: object, clock: datetime) -> EvidenceSet:
        stamp = clock.strftime("%Y-%m-%dT%H:%M:%SZ")
        findings = [
            FindingFact(vid, cls.severity(severity), "high", "vulnerable")
            for vid, severity in change.vulnerable  # type: ignore[attr-defined]
        ]
        for rule, severity, _ in change.release:  # type: ignore[attr-defined]
            category = change.categories.get(rule, "suspicious")  # type: ignore[attr-defined]
            findings.append(
                FindingFact(
                    rule,
                    cls.severity(severity),
                    "high",
                    category if category in FindingFact.CATEGORIES else "suspicious",
                )
            )
        return EvidenceSet(
            findings=tuple(findings),
            intel=tuple(
                IntelMatch("known_malware", advisory, cls.SOURCE, stamp)
                for advisory in change.malicious  # type: ignore[attr-defined]
            ),
        )

    @classmethod
    def of(cls, change: object, clock: datetime | None = None) -> Decision:
        clock = clock or datetime.now(UTC)
        name = f"{change.ecosystem}/{change.name}"  # type: ignore[attr-defined]
        return PointRuntime.ask(
            cls.POINT,
            ArtifactRef("package", f"pkg:{name}", ecosystem=change.ecosystem),  # type: ignore[attr-defined]
            cls.evidence(change, clock),
            cls.policy(),
            clock,
            environment=cls.ENVIRONMENT,
        )

    @classmethod
    def blocks(cls, changes: list[object]) -> bool:
        """Whether any changed package is blocked by its decision."""
        return any(cls.of(change).blocked for change in changes)


__all__ = ["ChangeDecision"]
