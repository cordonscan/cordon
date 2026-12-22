"""GitLab's vulnerability report: the security report artifact a job uploads for the merge request's security widget and the project's
vulnerability report (`artifacts: reports: sast`).

Code Quality (`codeclimate`) is the report every plan renders inline; this is the one GitLab's security dashboards read, in its own schema
(security report schema 15, SAST). Each finding is a vulnerability with a stable id (a UUID made from the finding's fingerprint, so one
finding keeps its id across commits and GitLab tracks it as the same vulnerability), the rule as an identifier, and the location as a file
and a line. Findings about the scan itself (operational) are not vulnerabilities and are left out, as in the other reports.

Severity is GitLab's own vocabulary: Critical, High, Medium, Low, Info. A finding's remediation is the vulnerability's solution.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, ClassVar

from cordon_scanner.foundation.models import Category, Severity
from cordon_scanner.report.base import BaseReporter
from cordon_scanner.version import PROGRAM, __version__

if TYPE_CHECKING:
    from collections.abc import Iterator

    from cordon_scanner.foundation.models import Finding
    from cordon_scanner.foundation.results import ScanResult
    from cordon_scanner.report.base import ReportOptions


class GitlabSastReporter(BaseReporter):
    """Security report JSON, for `artifacts: reports: sast`."""

    id = "gitlab"
    media_type = "application/json"
    file_extension = ".json"

    SCHEMA_VERSION: ClassVar[str] = "15.0.7"
    NAMESPACE: ClassVar[uuid.UUID] = uuid.UUID("5b0b3a3e-7d1c-5a52-9d3a-3f0a1c0e4d11")
    SEVERITY: ClassVar[dict[Severity, str]] = {
        Severity.CRITICAL: "Critical",
        Severity.HIGH: "High",
        Severity.MEDIUM: "Medium",
        Severity.LOW: "Low",
        Severity.INFO: "Info",
    }

    def render(self, result: ScanResult, opts: ReportOptions) -> Iterator[bytes]:
        findings = [f for f in result.findings if f.category is not Category.OPERATIONAL]
        if not opts.show_suppressed:
            findings = [f for f in findings if not f.is_suppressed]
        now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S")
        tool = {
            "id": PROGRAM,
            "name": "Cordon",
            "url": "https://cordonscan.com",
            "vendor": {"name": "Cordon"},
            "version": __version__,
        }
        report = {
            "version": self.SCHEMA_VERSION,
            "vulnerabilities": [self._vulnerability(f) for f in findings],
            "scan": {
                "analyzer": tool,
                "scanner": tool,
                "type": "sast",
                "start_time": now,
                "end_time": now,
                "status": "success" if result.complete else "failure",
            },
        }
        yield json.dumps(report, indent=2, sort_keys=True).encode("utf-8")
        yield b"\n"

    @classmethod
    def _vulnerability(cls, finding: Finding) -> dict[str, object]:
        # A finding about a whole file still has to name a line: GitLab shows the vulnerability at the top of the file otherwise.
        line = finding.location.line or 1
        entry: dict[str, object] = {
            "id": str(uuid.uuid5(cls.NAMESPACE, finding.fingerprint)),
            "category": "sast",
            "name": finding.rule_id,
            "message": finding.message,
            "description": finding.explanation.summary or finding.message,
            "severity": cls.SEVERITY.get(finding.severity, "Unknown"),
            "scanner": {"id": PROGRAM, "name": "Cordon"},
            "location": {"file": finding.location.path, "start_line": line, "end_line": line},
            "identifiers": [
                {"type": "cordon_rule_id", "name": finding.rule_id, "value": finding.rule_id}
            ],
        }
        if finding.remediation:
            entry["solution"] = finding.remediation
        return entry


__all__ = ["GitlabSastReporter"]
