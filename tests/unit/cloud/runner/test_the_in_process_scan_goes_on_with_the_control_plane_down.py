"""Row BP-0-12, the in-process scan path: a point that scans in its own process keeps deciding every artifact while the
control plane goes down in the middle of the run, from the policy bundle it holds, and decides exactly as it did before.
"""

from __future__ import annotations

import hashlib
from datetime import timedelta
from pathlib import Path

from cordon_scanner.cloud.local_store import LocalStore
from cordon_scanner.cloud.runtime import CordonRuntime, ScanEvidence, Sources
from cordon_scanner.decide.decision.evidence import FindingFact
from cordon_scanner.decide.resolve.action import ActionResolver
from cordon_scanner.decide.resolve.resolution import SourceUnavailable
from kits.bundle_kit import T0, Kit, Platform

QUESTIONS = 120
DENY = [
    {
        "id": "deny",
        "tier": "deny",
        "then": "block",
        "when": {"finding.category": "suspicious"},
    }
]
LEVELS = {"*": "block", "ci": "warn"}


class Scm:
    def commit_of(self, owner: str, repo: str, ref: str) -> str:
        return hashlib.sha1(f"{owner}/{repo}@{ref}".encode(), usedforsecurity=False).hexdigest()


class ControlPlane:
    """The network sources of a point: the control plane's decision store. Up it has no decision to reuse; down it fails."""

    def __init__(self, down_from: int | None) -> None:
        self.down_from, self.asked, self.failed = down_from, 0, 0

    def decision(self, artifact):
        self.asked += 1
        if self.down_from is not None and self.asked > self.down_from:
            self.failed += 1
            raise SourceUnavailable("control plane")
        return


class Scanner:
    """The point's own scan: every fourth action carries a finding the policy blocks."""

    def __init__(self) -> None:
        self.scanned = 0

    def scan(self, artifact) -> ScanEvidence:
        self.scanned += 1
        bad = int(artifact.digest.split(":")[1][:2], 16) % 4 == 0 if artifact.digest else False
        finding = FindingFact("SUSPECT.X", "high", "high", "suspicious")
        return ScanEvidence(findings=(finding,) if bad else ())


class Run:
    @staticmethod
    def of(
        tmp_path: Path, down_from: int | None
    ) -> tuple[list[tuple[str, tuple[str, ...]]], ControlPlane, Scanner]:
        platform = Platform()
        local = Kit.runtime(platform, LocalStore(tmp_path))
        expires = T0 + timedelta(days=2)
        local.accept(
            [
                platform.publish(
                    Kit.compiled(1, expires, on_incomplete=LEVELS, rules=DENY),
                    issued=T0,
                    expires=expires,
                )
            ],
            T0,
        )
        plane, scanner = ControlPlane(down_from), Scanner()
        runtime = CordonRuntime(
            local,
            resolvers={"ci_action": lambda reference: ActionResolver.resolve(reference, Scm())},
            sources=Sources(cloud=plane.decision, scan=scanner.scan, rules_version="rules-1"),
        )
        answers = []
        for number in range(QUESTIONS):
            outcome = runtime.run(
                "ci_action",
                f"acme/action-{number}@v1",
                "ci_gate",
                T0 + timedelta(minutes=5),
                environment="production",
                scope_path=("acme",),
                online=True,
            )
            answers.append((outcome.decision.state, outcome.decision.reason_codes))
        return answers, plane, scanner


class TestTheScanGoesOnWithTheControlPlaneDown:
    def test_every_artifact_is_decided_and_the_decisions_are_the_ones_made_with_the_control_plane_up(
        self, tmp_path: Path
    ) -> None:
        steady, _, _ = Run.of(tmp_path / "up", None)
        degraded, plane, scanner = Run.of(tmp_path / "down", QUESTIONS // 3)
        assert len(degraded) == QUESTIONS and plane.failed == QUESTIONS - QUESTIONS // 3
        assert scanner.scanned == QUESTIONS
        assert degraded == steady

    def test_the_run_has_both_answers_so_the_comparison_is_not_empty(self, tmp_path: Path) -> None:
        answers, _, _ = Run.of(tmp_path, QUESTIONS // 3)
        assert {state for state, _ in answers} == {"ALLOW", "BLOCK"}

    def test_a_control_plane_that_is_down_from_the_first_question_changes_nothing(
        self, tmp_path: Path
    ) -> None:
        steady, _, _ = Run.of(tmp_path / "up", None)
        down, plane, _ = Run.of(tmp_path / "down", 0)
        assert plane.failed == QUESTIONS and down == steady
