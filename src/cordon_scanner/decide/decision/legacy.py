"""Today's failure policy as a policy v2, and the check that the two agree (design spec M1, 20).

`LegacyBridge.compiled(policy)` writes `foundation.config.policy.Policy` (what `PolicyGate` reads) as a
compiled v2 table; `LegacyBridge.evidence(result, policy, today)` writes a `ScanResult` as an `EvidenceSet`;
`LegacyBridge.differences` runs the real `PolicyGate` and `Decider.decide` on one (result, policy) pair and
lists where they disagree. The harness over 50,000 pairs calls only that.

```
  fail_on_categories           a deny rule on the category (a category match bypasses the confidence floor)
  fail_on_severity + floor     a deny rule on severity and confidence, in every domain that is not advisory
  advisory_domains             the severity rule's domain list leaves them out (the category rule still fires)
  fail_on_incomplete           defaults.on_incomplete: block (else warn)
  content gaps no acceptance covers   evidence.gaps, which `defaults.on_gaps` (block) turns into R204
```
Every entry point now asks `decide()`; the old gate survives only as a test reference.
"""

from __future__ import annotations

import itertools
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, date, datetime
from typing import ClassVar

from cordon_scanner.contracts.schema_check import SchemaChecker
from cordon_scanner.contracts.schemas import ContractSchemas
from cordon_scanner.decide.decision.compiler import PolicyCompiler
from cordon_scanner.decide.decision.decider import Decider
from cordon_scanner.decide.decision.evidence import (
    ArtifactRef,
    Context,
    EvidenceSet,
    FindingFact,
    GapFact,
)
from cordon_scanner.decide.decision.policy_source import PolicySource
from cordon_scanner.decide.decision.reason_map import ReasonMap
from cordon_scanner.decide.decision.table import CompiledPolicy
from cordon_scanner.decide.policy import SuppressionMatcher, Verdict
from cordon_scanner.foundation.config.policy import (
    DEFAULT_ADVISORY_DOMAINS,
    EXPLOITED_RULES,
    UNREACHED,
    Policy,
    VulnerableGate,
)
from cordon_scanner.foundation.errors import ExitCode
from cordon_scanner.foundation.models import Category, Confidence, Finding, Severity, Suppression
from cordon_scanner.foundation.results import ScanResult
from cordon_scanner.foundation.taxonomy import ThreatDomain


class LegacyBridge:
    #: The codes a reason has when a rule matched a finding: `RuleStage`'s own three, and every code the AI-component
    #: rules have of their own (`ReasonMap`), so a finding named by one is still the finding the verdict reports.
    RULE_CODES: ClassVar[tuple[str, ...]] = (
        "R400",
        "R401",
        "R404",
        *sorted(set(ReasonMap.TABLE.values())),
    )
    #: The category sets of the policy grid.
    CATEGORY_SETS: ClassVar[tuple[frozenset[Category], ...]] = (
        frozenset(),
        frozenset({Category.MALICIOUS}),
        frozenset({Category.MALICIOUS, Category.SUSPICIOUS}),
        frozenset({Category.VULNERABLE, Category.POLICY}),
    )

    @classmethod
    def policy_grid(cls) -> list[Policy]:
        """The deterministic grid of failure policies the equivalence check runs: `fail_on_severity` (none and the
        five) x `min_confidence_to_fail` (4) x `fail_on_categories` (4 sets) x `advisory_domains` (the default and
        none) x `fail_on_incomplete` (2) x accepted content gaps (none, one unexpired, one expired) = 1,152."""
        gap = {"rule": "OPERATIONAL.SOURCE.UNPARSED", "path": "*.py", "justification": "accepted"}
        accepted = (
            None,
            (Suppression(expires="2999-01-01", **gap),),
            (Suppression(expires="2000-01-01", **gap),),
        )
        return [
            Policy(
                fail_on_severity=severity,
                min_confidence_to_fail=confidence,
                fail_on_categories=categories,
                advisory_domains=advisory,
                fail_on_incomplete=incomplete,
                accepted_gaps=gaps,
            )
            for severity, confidence, categories, advisory, incomplete, gaps in itertools.product(
                (None, *Severity),
                tuple(Confidence),
                cls.CATEGORY_SETS,
                (DEFAULT_ADVISORY_DOMAINS, frozenset()),
                (False, True),
                accepted,
            )
        ]

    @classmethod
    def source(cls, policy: Policy) -> PolicySource:
        """`policy` as a v2 source: the rules PolicyGate's `_fails` is, in the order it tests them."""
        rules: list[dict[str, object]] = []
        if policy.fail_on_categories:
            rules.append(
                {
                    "id": "legacy-categories",
                    "tier": "deny",
                    "then": "block",
                    "when": {
                        "finding.category": {
                            "in": sorted(str(c) for c in policy.fail_on_categories)
                        }
                    },
                }
            )
        failing = sorted(
            domain.value for domain in ThreatDomain if domain not in policy.advisory_domains
        )
        if policy.fail_on_severity is not None and failing:
            rules.append(
                {
                    "id": "legacy-severity",
                    "tier": "deny",
                    "then": "block",
                    "when": {
                        "finding.severity": f">={policy.fail_on_severity}",
                        "finding.confidence": f">={policy.min_confidence_to_fail}",
                        "finding.domain": {"in": failing},
                    },
                }
            )
        return PolicySource.from_json(
            {
                "policy_schema": 2,
                "id": "legacy",
                "version": 1,
                "rules": rules,
                "defaults": {
                    "on_incomplete": "block" if policy.fail_on_incomplete else "warn",
                    "on_gaps": "block",
                    "default": "allow",
                },
            }
        )

    @classmethod
    def compiled(cls, policy: Policy) -> CompiledPolicy:
        return PolicyCompiler.compile(cls.source(policy))

    @staticmethod
    def fact(finding: Finding) -> FindingFact:
        """One finding as a policy sees it."""
        stamp = finding.fingerprint
        hashed = len(stamp) in range(16, 65) and all(char in "0123456789abcdef" for char in stamp)
        return FindingFact(
            rule_id=finding.rule_id,
            severity=str(finding.severity),
            confidence=str(finding.confidence),
            category=str(finding.category),
            domain=str(finding.threat_domain.value if finding.threat_domain else "unspecified"),
            path=finding.location.path,
            line=finding.location.line,
            evidence_hash=stamp if hashed else None,
        )

    @staticmethod
    def counted(finding: Finding, policy: Policy) -> bool:
        """Whether a finding is put to the policy at all. A `vulnerable` finding that `policy.fail_vulnerable_when`
        does not count (unreached under `reachable`, not known exploited under `exploited`) is left out, so no rule
        trips on it; a policy that fails on the whole `vulnerable` category still sees every one. The rules have no
        field for reachability and no negation, so the gate is applied to the evidence, where it says the same."""
        if (
            finding.category is not Category.VULNERABLE
            or finding.category in policy.fail_on_categories
        ):
            return True
        gate = policy.fail_vulnerable_when
        if gate is VulnerableGate.EXPLOITED:
            return finding.rule_id in EXPLOITED_RULES
        if gate is VulnerableGate.REACHABLE:
            return dict(finding.evidence.metadata).get("reachability") not in UNREACHED
        return True

    @classmethod
    def evidence(cls, result: ScanResult, policy: Policy, today: date) -> EvidenceSet:
        """The evidence of a scan: its active findings, whether it completed, and the content gaps no unexpired
        acceptance covers (acceptance is judged at `today`, as `PolicyGate` judges it at today's date)."""
        accepted = [
            gap for gap in policy.accepted_gaps or () if date.fromisoformat(gap.expires) >= today
        ]
        gaps = tuple(
            GapFact(rule, path)
            for rule, path in result.content_gaps
            if not any(SuppressionMatcher.covers(rule, path, gap) for gap in accepted)
        )
        # `complete` is about the content: advisory data that was not there (an offline check) is said in its own
        # reason (R207), not as a scan that did not complete, so `on_incomplete` does not apply to it.
        return EvidenceSet(
            findings=tuple(cls.fact(item) for item in result.active if cls.counted(item, policy)),
            gaps=gaps,
            complete=result.complete or (result.content_complete and not result.advisory_complete),
            advisory_gap=True if not result.advisory_complete else None,
        )

    @classmethod
    def differences(
        cls,
        result: ScanResult,
        policy: Policy,
        today: date | None = None,
        *,
        reference: Callable[[ScanResult, Policy], Verdict],
        check_schema: bool = False,
    ) -> list[str]:
        """Where the `reference` gate and `Decider.decide` disagree on this pair; empty when they agree. The reference is the old
        failure gate, which the equivalence tests hold (`tests/kits/old_gate.py`); nothing in the product passes one.

        Agreement means: BLOCK exactly when the gate's exit code is not CLEAN; for FINDINGS, the findings
        behind the content reasons are the gate's triggering findings; for INCOMPLETE, an R204 reason; for
        CLEAN, no content reason. Also: the decision is the same bytes on a second call and when the findings
        arrive in the opposite order."""
        today = today or date.today()
        verdict = reference(result, policy)
        artifact, context = ArtifactRef("package", "pkg:npm/legacy"), Context("cli", "dev")
        table, evidence = cls.compiled(policy), cls.evidence(result, policy, today)
        clock = datetime(today.year, today.month, today.day, 12, tzinfo=UTC)
        decision = Decider.decide(artifact, context, table, evidence, clock)
        found: list[str] = []
        # Determinism: the same call again, and the evidence assembled in the opposite order, are the same bytes.
        again = Decider.decide(artifact, context, table, evidence, clock)
        flipped = replace(evidence, findings=tuple(reversed(evidence.findings)))
        if check_schema:
            shape = decision.to_json()
            if SchemaChecker.errors(ContractSchemas.load("decision-v1"), shape):
                found.append("schema: the decision is not a valid decision/v1 predicate")
        if again.canonical_bytes() != decision.canonical_bytes():
            found.append("nondeterministic: the same call differs")
        if (
            Decider.decide(artifact, context, table, flipped, clock).canonical_bytes()
            != decision.canonical_bytes()
        ):
            found.append("nondeterministic: the order of the findings matters")
        failed = verdict.exit_code is not ExitCode.CLEAN
        if decision.blocked != failed:
            found.append(f"state: gate {verdict.exit_code.name}, decision {decision.state}")
        content = {
            (item.rule_id, item.path or None, item.line)
            for item in decision.explanation.reasons
            if item.code in cls.RULE_CODES
        }
        if verdict.exit_code is ExitCode.FINDINGS:
            triggering = {
                (f.rule_id, f.location.path or None, f.location.line) for f in verdict.triggering
            }
            if content != triggering:
                found.append("triggering findings differ")
        elif verdict.exit_code is ExitCode.INCOMPLETE:
            if "R204" not in decision.reason_codes:
                found.append("incomplete without R204")
        elif content:
            found.append("a content reason where the gate passed")
        return found


__all__ = ["LegacyBridge"]
