"""What stops an install, a clone or a pull is read from the decision (BP-20-1): the same findings as the old gate over a grid of
results and policies, and the decision function is asked at the point the caller names."""

from __future__ import annotations

import dataclasses
import itertools
from datetime import date, timedelta
from typing import ClassVar

import pytest

from cordon_scanner.decide.decided_verdict import DecidedVerdict
from cordon_scanner.decide.decision.decider import Decider
from cordon_scanner.decide.policy import PolicyGate
from cordon_scanner.foundation.config.policy import Policy
from cordon_scanner.foundation.models import Category, Confidence, Severity, Suppression
from cordon_scanner.foundation.results import OperationalFinding, ScanResult
from unit.decide.test_scoring_policy import ScoringPolicyHelpers

GAP = ("OPERATIONAL.ARCHIVE.MEMBER_REJECTED", "pkg-1.0.tar.gz!pkg/inner.tgz")


class Grid:
    FINDINGS: ClassVar[dict[str, tuple]] = {
        "none": (),
        "malicious": ((Category.MALICIOUS, Severity.CRITICAL, Confidence.HIGH),),
        "high": ((Category.SUSPICIOUS, Severity.HIGH, Confidence.HIGH),),
        "low-confidence-high": ((Category.SUSPICIOUS, Severity.HIGH, Confidence.LOW),),
        "info": ((Category.SUSPICIOUS, Severity.INFO, Confidence.HIGH),),
        "two": (
            (Category.SUSPICIOUS, Severity.HIGH, Confidence.HIGH),
            (Category.MALICIOUS, Severity.MEDIUM, Confidence.MEDIUM),
        ),
    }

    @staticmethod
    def accepted(days: int) -> Suppression:
        return Suppression(
            rule=GAP[0],
            path=GAP[1],
            justification="a deliberately broken fixture",
            expires=(date.today() + timedelta(days=days)).isoformat(),
            approved_by="security@example.org",
        )

    @classmethod
    def results(cls) -> dict[str, ScanResult]:
        made: dict[str, ScanResult] = {}
        for name, specs in cls.FINDINGS.items():
            findings = tuple(
                ScoringPolicyHelpers.make_finding(
                    f"T.R{i}", category=c, severity=s, confidence=k, path=f"src/f{i}.py"
                )
                for i, (c, s, k) in enumerate(specs)
            )
            made[f"{name}/complete"] = ScanResult(findings=findings)
            made[f"{name}/incomplete"] = ScanResult(findings=findings, complete=False)
            note = OperationalFinding.build(
                path="x", rule_id="OPERATIONAL.TEST.NOTE", message="m", remediation="r"
            )
            made[f"{name}/incomplete+note"] = ScanResult(findings=(*findings, note), complete=False)
            made[f"{name}/content-gap"] = ScanResult(
                findings=findings, complete=False, content_complete=False, content_gaps=(GAP,)
            )
        return made

    @classmethod
    def policies(cls) -> dict[str, Policy]:
        base = Policy.default()
        return {
            "default": base,
            "flag": dataclasses.replace(base, fail_on_incomplete=True),
            "malicious-only": dataclasses.replace(
                base, fail_on_severity=None, fail_on_categories=frozenset({Category.MALICIOUS})
            ),
            "accepted-gap": dataclasses.replace(base, accepted_gaps=(cls.accepted(30),)),
            "expired-gap": dataclasses.replace(base, accepted_gaps=(cls.accepted(-1),)),
            "flag+accepted": dataclasses.replace(
                base, fail_on_incomplete=True, accepted_gaps=(cls.accepted(30),)
            ),
        }


class TestTheSameFindingsAsTheOldGate:
    def test_every_result_and_policy_of_the_grid_blocks_on_the_same_findings(self) -> None:
        differing: list[str] = []
        pairs = list(itertools.product(Grid.results().items(), Grid.policies().items()))
        for (rname, result), (pname, policy) in pairs:
            old = PolicyGate.blocking(result, policy)
            new = DecidedVerdict.blocking(result, policy, "cli")
            shape = lambda found: sorted((f.rule_id, f.location.path) for f in found)  # noqa: E731
            if shape(old) != shape(new):
                differing.append(f"{rname} x {pname}: old {shape(old)} new {shape(new)}")
        assert len(pairs) == 144 and not differing, "\n".join(differing[:10])

    def test_a_scan_that_read_less_blocks_even_with_no_finding_to_name(self) -> None:
        result = ScanResult(complete=False, content_complete=False, content_gaps=(GAP,))
        (found,) = DecidedVerdict.blocking(result, Policy.default(), "cli")
        assert (found.rule_id, found.location.path) == GAP

    def test_the_default_policy_does_not_block_an_incomplete_scan_without_a_content_gap(
        self,
    ) -> None:
        result = ScanResult(complete=False, content_complete=True)
        assert DecidedVerdict.blocking(result, Policy.default(), "cli") == ()
        flagged = dataclasses.replace(Policy.default(), fail_on_incomplete=True)
        assert DecidedVerdict.blocking(result, flagged, "cli")


class TestTheDecisionIsAskedAtThePointNamed:
    @pytest.mark.parametrize("point", ["cli", "firewall", "ci_gate"])
    def test_it_is_asked_at_that_point(self, monkeypatch: pytest.MonkeyPatch, point: str) -> None:
        asked: list[str] = []
        real = Decider.decide.__func__  # type: ignore[attr-defined]

        def spy(cls, artifact, context, *args, **kwargs):
            asked.append(context.point)
            return real(cls, artifact, context, *args, **kwargs)

        monkeypatch.setattr(Decider, "decide", classmethod(spy))
        DecidedVerdict.blocking(ScanResult(), Policy.default(), point)
        assert set(asked) == {point}


class TestTheDependencyReadsAreTheOldGatesToo:
    def test_the_findings_that_trip_and_the_gaps_unread_are_the_old_gates_over_the_grid(
        self,
    ) -> None:
        differing: list[str] = []
        for (rname, result), (pname, policy) in itertools.product(
            Grid.results().items(), Grid.policies().items()
        ):
            old = [f for f in result.findings if PolicyGate._fails(f, policy)]
            new = DecidedVerdict.tripping(result, policy, "cli")
            old_gaps = PolicyGate._unaccepted_gaps(result, policy)
            new_gaps = DecidedVerdict.unread(result, policy, "cli")
            if [(f.rule_id, f.location.path) for f in old] != [
                (f.rule_id, f.location.path) for f in new
            ]:
                differing.append(f"{rname} x {pname}: findings")
            if sorted(old_gaps) != sorted(new_gaps):
                differing.append(f"{rname} x {pname}: gaps {old_gaps} vs {new_gaps}")
        assert not differing, "\n".join(differing[:10])

    def test_a_suppressed_malicious_finding_still_trips_for_the_dependency_as_it_did(self) -> None:
        finding = ScoringPolicyHelpers.make_finding(
            "T.M", category=Category.MALICIOUS, severity=Severity.CRITICAL
        )
        hidden = finding.with_suppression(Grid.accepted(30))
        result = ScanResult(findings=(hidden,))
        assert DecidedVerdict.blocking(result, Policy.default(), "cli") == ()
        assert DecidedVerdict.tripping(result, Policy.default(), "cli") == (hidden,)


class TestTheReportingFilterKeepsWhatTheOldGateKept:
    @staticmethod
    def old(result: ScanResult, config) -> list:
        return [
            f
            for f in result.findings
            if f.category is Category.OPERATIONAL
            or f.always_report
            or PolicyGate._fails(f, config.policy)
            or (
                f.severity >= config.severity_threshold
                and f.confidence >= config.confidence_threshold
            )
        ]

    def test_over_the_grid_and_every_threshold_the_same_findings_are_kept(self) -> None:
        from cordon_scanner.decide.reporting_filter import ReportingFilter
        from cordon_scanner.foundation.config.settings import Config

        differing: list[str] = []
        for (rname, result), (pname, policy) in itertools.product(
            Grid.results().items(), Grid.policies().items()
        ):
            for threshold in (Severity.INFO, Severity.HIGH, Severity.CRITICAL):
                config = dataclasses.replace(
                    Config.default(), policy=policy, severity_threshold=threshold
                )
                kept = ReportingFilter.apply(result, config).findings
                if [id(f) for f in kept] != [id(f) for f in self.old(result, config)]:
                    differing.append(f"{rname} x {pname} x {threshold}")
        assert not differing, "\n".join(differing[:10])
