"""BP-2-18: one rule's whole life through the promotion path, in order: it earns shadow (reports, never blocks), the
stages let a sound candidate through and stop an unsound one, an approved pack blocks, and the kill switch turns it off
at the next scan."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from bench.cdi.stages import Stages

from cordon_scanner import Scanner
from cordon_scanner.foundation.models import Category, Severity
from cordon_scanner.intel.malware.feed_rules import FeedRules
from kits.feedkit import FeedKit
from unit.intel.malware.test_feed_rules import PACK, FeedRulesKit

RULE = "LEARNED.TEST.1"
NOW = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
FRESH_DRILL = {"at": (NOW - timedelta(days=1)).isoformat(), "applied_seconds": 120.0}
SOUND = {"pretest": (0, 4000), "gate": (3, 4000), "shadow": (2, 1000), "rollback": (1, 1000)}


class Drill:
    @staticmethod
    def pack() -> str:
        """A malicious-category pack: the case where a shadow that only lowered the severity would still block."""
        return (
            PACK.format(pid="one", rid=RULE)
            .replace("category: suspicious", "category: malicious")
            .replace("    title:", "    provenance: {kind: incident, reference: test}\n    title:")
        )

    @staticmethod
    def project(tmp_path: Path) -> Path:
        project = tmp_path / "project"
        project.mkdir()
        (project / "a.py").write_text("dangerous_call(x)\n", encoding="utf-8")
        return project

    @staticmethod
    def found(project: Path) -> list:
        return [f for f in Scanner().scan(project).findings if f.rule_id == RULE]

    @staticmethod
    def deliver(enforcement: str, disabled: tuple[str, ...] = ()) -> None:
        FeedRules.install(
            FeedKit.rule_packs({"rulepack-one.yaml": (Drill.pack(), enforcement)}, disabled)
        )


class TestShadowApproveBlockKill(FeedRulesKit):
    def test_the_whole_drill_in_order(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, worker_start
    ) -> None:
        project = Drill.project(tmp_path)

        # 1. Shadow: a fleet that opts in sees it, at low severity and not malicious.
        Drill.deliver("shadow")
        monkeypatch.setenv("CORDON_SHADOW_RULES", "1")
        (shadowed,) = Drill.found(project)
        assert shadowed.severity is Severity.LOW and shadowed.category is not Category.MALICIOUS
        monkeypatch.delenv(
            "CORDON_SHADOW_RULES"
        )  # a device that has not opted in loads no shadow pack at all

        # 2. The gate's stages: a sound record passes every stage, a shadow rate that is too high stops it there.
        assert Stages.run(SOUND, FRESH_DRILL, NOW)["stopped_at"] is None
        assert (
            Stages.run({**SOUND, "shadow": (50, 1000)}, FRESH_DRILL, NOW)["stopped_at"] == "shadow"
        )

        # 3. Approved: the same pack delivered as block now blocks (malicious, above low).
        Drill.deliver("block")
        (blocking,) = Drill.found(project)
        assert blocking.category is Category.MALICIOUS and blocking.severity is not Severity.LOW

        # 4. Kill switch: the next scan does not run the rule.
        Drill.deliver("block", disabled=(RULE,))
        assert Drill.found(project) == []
