"""LL-28: a learned rule carries a review date; one past it raises an alarm in the scan's intel status and stays in force."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from cordon_scanner.engine.assembly import ScanAssembly
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.foundation.errors import RulePackError
from cordon_scanner.rules.learned import LearnedBlock

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
BASE = {"families": 4, "legit_rate": 0.001, "interval": [0.0, 0.004], "batch": "b1"}


class Pack:
    @staticmethod
    def text(extra: str) -> str:
        return f"""
pack:
  id: edge.learned
  version: 1.0.0
  license: Apache-2.0
  expires: 2099-12-31

rules:
  - id: LEARNED.EDGE.001
    category: suspicious
    severity: high
    confidence: medium
    title: A learned detector
    message: Something happened.
    remediation: Fix it.
    learned:
      families: 4
      legit_rate: 0.001
      interval: [0.0, 0.004]
      batch: b1
{extra}
    match:
      kind: regex
      pattern: 'dangerous_call'
    tests:
      positive:
        - "dangerous_call(x)"
      negative:
        - "safe_call(x)"
"""

    @classmethod
    def scan(cls, tmp_path, extra: str):
        """The pack is given as an operator's pack file, as a scan is given one: every worker loads it from the
        configuration. A rule set handed to the engine in memory reaches only workers forked from it, so on Windows,
        where every worker is spawned, the scan ran without it."""
        pack = tmp_path / "pack" / "learned.yaml"
        pack.parent.mkdir()
        pack.write_text(cls.text(extra), encoding="utf-8")
        project = tmp_path / "project"
        project.mkdir()
        (project / "x.py").write_text("dangerous_call()\n", encoding="utf-8")
        config = Config.default().with_overrides(
            use_cache=False, offline=True, extra_rule_paths=(str(pack),)
        )
        return ScanAssembly.engine(config).scan(project).to_dict()

    @staticmethod
    def why(result: dict) -> str:
        """The scan's own account when a finding is missing: everything it says but the findings' bodies."""
        kept = {k: v for k, v in result.items() if k not in ("findings", "intel")}
        return f"scan said (findings {len(result['findings'])}): {str(kept)[:1500]}"


class TestTheReviewState:
    @pytest.mark.parametrize(
        ("due", "state"),
        [
            ("2026-12-07", "overdue"),
            ("2026-12-08", "due"),
            ("2027-01-01", "due"),
            (None, "unreviewed-without-date"),
            ("next week", "unreviewed-without-date"),
            ("2026-13-45", "unreviewed-without-date"),
            (20261207, "unreviewed-without-date"),
        ],
    )
    def test_each_date_is_due_overdue_or_reported_as_undated(self, due, state) -> None:
        raw = dict(BASE) if due is None else {**BASE, "review_due": due}
        assert LearnedBlock.review_state(raw, NOW) == state
        assert LearnedBlock.overdue(raw, NOW) is (state == "overdue")

    def test_a_rule_with_no_learned_block_has_no_review_state(self) -> None:
        assert LearnedBlock.review_state(None, NOW) == "none"

    def test_the_alarm_names_the_rules_and_is_ok_when_none_is_late(self) -> None:
        learned = [
            ("A", {**BASE, "review_due": "2026-01-01"}),
            ("B", {**BASE, "review_due": "2099-01-01"}),
            ("C", dict(BASE)),
        ]
        assert LearnedBlock.alarm(learned, NOW) == {
            "status": "alarm",
            "overdue": ["A"],
            "unreviewed_without_date": ["C"],
        }
        assert LearnedBlock.alarm(learned[1:2], NOW)["status"] == "ok"

    def test_a_malformed_date_does_not_refuse_the_pack(self) -> None:
        LearnedBlock.check({**BASE, "review_due": "soon"}, where="r")
        with pytest.raises(RulePackError):
            LearnedBlock.check({**BASE, "surprise": 1}, where="r")


class TestTheScanSaysSo:
    def test_an_overdue_rule_raises_the_alarm_and_still_fires(self, tmp_path) -> None:
        result = Pack.scan(tmp_path, "      review_due: 2020-01-01")
        assert result["intel"]["learned_review"]["overdue"] == ["LEARNED.EDGE.001"]
        assert result["intel"]["learned_review"]["status"] == "alarm"
        assert "LEARNED.EDGE.001" in str(result["findings"]), Pack.why(result)

    def test_a_rule_not_yet_due_raises_no_alarm(self, tmp_path, worker_start) -> None:
        """Under each way a worker can start, spawned included: the learned rule reaches every one."""
        result = Pack.scan(tmp_path, "      review_due: 2099-01-01")
        assert result["intel"]["learned_review"]["status"] == "ok"
        assert "LEARNED.EDGE.001" in str(result["findings"]), Pack.why(result)

    def test_a_rule_with_no_date_is_reported_and_still_fires(self, tmp_path) -> None:
        result = Pack.scan(tmp_path, "")
        assert result["intel"]["learned_review"]["unreviewed_without_date"] == ["LEARNED.EDGE.001"]
        assert "LEARNED.EDGE.001" in str(result["findings"]), Pack.why(result)
