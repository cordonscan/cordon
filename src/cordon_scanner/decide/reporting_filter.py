"""The reporting threshold, applied inside the scan, and what it may never hide."""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING

from cordon_scanner.foundation.models import Category

if TYPE_CHECKING:
    from cordon_scanner.foundation.config.settings import Config
    from cordon_scanner.foundation.results import ScanResult


class ReportingFilter:
    @classmethod
    def apply(cls, result: ScanResult, config: Config) -> ScanResult:
        """Apply reporting thresholds.

        Separate from the failure policy, and unable to weaken it. Anything that
        trips the gate is kept regardless of threshold, because the alternative
        was demonstrably worse than it sounds: this filter runs inside the scan,
        so the gate only ever saw what survived it, and

            scan:
              confidence_threshold: confirmed

        in a repository's own configuration hid a CRITICAL malware finding about
        that repository and returned exit 0. One line, in a file the scan target
        supplies, and the build went green over a fetch-and-execute preinstall
        hook.

        The docstring here previously asserted the opposite -- that the gate had
        already run and so could not be weakened. It had not. Keeping the
        gate-tripping findings in the filter itself is what makes the claim true
        rather than intended, and it holds no matter where the filter is called
        from.

        Findings about the scan itself bypass the severity threshold entirely
        -- every OPERATIONAL finding, and anything flagged `always_report`.
        They describe a degraded scan, and hiding one behind a threshold is how
        a scan that examined almost nothing comes to look like a clean one.

        That exemption is load-bearing rather than tidy. Without it, a
        repository blinds its own scan with `exclude: ["**/*"]` and then hides
        the finding that says so with `severity_threshold: critical` -- two
        lines, in a file the scan target itself supplies, and the result is
        again indistinguishable from clean.
        """
        from cordon_scanner.decide.decided_verdict import DecidedVerdict

        tripping = {id(f) for f in DecidedVerdict.tripping(result, config.policy, "cli")}
        kept = tuple(
            f
            for f in result.findings
            if f.category is Category.OPERATIONAL
            or f.always_report
            or id(f) in tripping
            or (
                f.severity >= config.severity_threshold
                and f.confidence >= config.confidence_threshold
            )
        )
        return replace(result, findings=kept)


__all__ = ["ReportingFilter"]
