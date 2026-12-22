"""The old failure gate, kept as a reference for the equivalence tests only: nothing in the product reads it (BP-20-1).

`PolicyGate` once decided here; every point now asks the decision function (`DecidedVerdict`). The equivalence grids hold the decision
to what this gave over the same results and policies."""

from __future__ import annotations

from datetime import date

from cordon_scanner.decide.policy import SuppressionMatcher, Verdict
from cordon_scanner.foundation.config.policy import (
    EXPLOITED_RULES,
    UNREACHED,
    Policy,
    VulnerableGate,
)
from cordon_scanner.foundation.errors import ExitCode
from cordon_scanner.foundation.models import Category, Finding, Severity
from cordon_scanner.foundation.results import ScanResult


class OldGate:
    @classmethod
    def evaluate(cls, result: ScanResult, policy: Policy) -> Verdict:
        """Decide whether a scan result should fail the build.

        Order matters. Completeness is checked before findings, because a scan
        that did not finish cannot support a claim that nothing was found --
        reporting "clean" from a partial scan is a false negative that looks
        exactly like a pass.
        """
        if not result.complete and policy.fail_on_incomplete:
            return Verdict(
                ExitCode.INCOMPLETE,
                "the scan did not complete and policy requires a complete scan",
            )

        triggering = tuple(f for f in result.active if cls._fails(f, policy))
        if triggering:
            worst = max(f.severity for f in triggering)
            return Verdict(
                ExitCode.FINDINGS,
                f"{len(triggering)} finding(s) met the failure policy (highest: {worst})",
                triggering,
            )

        gaps = cls._unaccepted_gaps(result, policy)
        if gaps:
            # Part of the content was left unread because of the content itself (item 27): that
            # blocks whatever `fail_on_incomplete` says, as reading less is how a payload is
            # hidden. After the findings, so a scan that found something still says so (exit 1).
            rule, path = gaps[0]
            more = f", and {len(gaps) - 1} more" if len(gaps) > 1 else ""
            return Verdict(
                ExitCode.INCOMPLETE,
                f"part of the content was not examined because of the content itself ({rule} at "
                f"{path}{more}); a file's gap is accepted only in policy.accepted_gaps",
            )

        if not result.complete:
            # Reported, but not fatal without the flag. The distinction is
            # deliberate: making an incomplete scan fail by default would break
            # pipelines on the first large repository and teach people to append
            # `|| true`, which is worse than the failure it was preventing.
            return Verdict(
                ExitCode.CLEAN, "no findings met the failure policy (scan was incomplete)"
            )

        return Verdict(ExitCode.CLEAN, "no findings met the failure policy")

    @classmethod
    def blocking(cls, result: ScanResult, policy: Policy) -> tuple[Finding, ...]:
        """What stops an install, a clone or a pull: every finding that trips the gate and, when
        `evaluate` fails the scan as incomplete, the records of what was left unread.

        A gate that judges findings one at a time asks this, never `_fails` alone. A scan that read
        less than it was given has no finding for the part it did not read, so a per-finding gate
        passes exactly the package whose payload hid behind an archive that would not open: the
        fail-open `evaluate` exists to stop. Each unread part is attributed to its own file."""
        tripping = [f for f in result.active if cls._fails(f, policy)]
        if cls.evaluate(result, policy).exit_code is not ExitCode.INCOMPLETE:
            return tuple(tripping)
        gaps = cls._unaccepted_gaps(result, policy)
        if not gaps:
            # Incomplete with `fail_on_incomplete`: the scan's own notes say what it could not do.
            notes = [f for f in result.active if f.category is Category.OPERATIONAL]
            return tuple(tripping + notes) or (cls._unread(".", "OPERATIONAL.SCAN.INCOMPLETE"),)
        recorded = {(f.rule_id, f.location.path): f for f in result.findings}
        unread = [recorded.get((rule, path)) or cls._unread(path, rule) for rule, path in gaps]
        return tuple(tripping + [f for f in unread if f not in tripping])

    @staticmethod
    def _unread(path: str, rule: str) -> Finding:
        """A gap's record when the scan's findings carry none for it: the gap still blocks."""
        from cordon_scanner.foundation.results import OperationalFinding

        return OperationalFinding.build(
            path=path,
            rule_id=rule,
            message="Part of this content was not examined, so it cannot be called clean.",
            remediation="Find out why it could not be read; accept the gap only in policy.accepted_gaps.",
            severity=Severity.MEDIUM,
        )

    @staticmethod
    def _unaccepted_gaps(result: ScanResult, policy: Policy) -> list[tuple[str, str]]:
        """The content gaps no unexpired acceptance covers, by the suppression's own matching of a
        rule at a path (an archive member by its path within the archive too)."""
        today = date.today()
        accepted = [
            gap for gap in policy.accepted_gaps or () if date.fromisoformat(gap.expires) >= today
        ]
        return [
            (rule, path)
            for rule, path in result.content_gaps
            if not any(SuppressionMatcher.covers(rule, path, gap) for gap in accepted)
        ]

    @staticmethod
    def _fails(finding: Finding, policy: Policy) -> bool:
        """Whether one finding trips the gate.

        A category match bypasses the confidence floor. If a rule asserts
        evidence of intent to harm, "we were only moderately sure" is not a
        reason to let the build through -- it is a reason to look.
        """
        if finding.category in policy.fail_on_categories:
            return True
        # Reported in full, and not a reason to stop a release. See
        # `Policy.advisory_domains`: these describe how a project configured its
        # own infrastructure and pipelines, which is a choice it already made,
        # about itself, deliberately. Checked AFTER the category test on purpose
        # -- `MALWARE.CI.SECRET_EXFIL.001` lives in `cicd` and still fails,
        # because its category is the stronger claim about the same file.
        if finding.threat_domain in policy.advisory_domains:
            return False
        if finding.confidence < policy.min_confidence_to_fail:
            return False
        if finding.category is Category.VULNERABLE and not OldGate._vulnerable_counts(
            finding, policy
        ):
            return False
        return policy.fail_on_severity is not None and finding.severity >= policy.fail_on_severity

    @staticmethod
    def _vulnerable_counts(finding: Finding, policy: Policy) -> bool:
        """Whether a `vulnerable` finding may fail under `policy.fail_vulnerable_when`.

        Checked after the category test: a policy that fails on the whole `vulnerable` category keeps doing so."""
        gate = policy.fail_vulnerable_when
        if gate is VulnerableGate.EXPLOITED:
            return finding.rule_id in EXPLOITED_RULES
        if gate is VulnerableGate.REACHABLE:
            verdict = dict(finding.evidence.metadata).get("reachability")
            return verdict not in UNREACHED
        return True
