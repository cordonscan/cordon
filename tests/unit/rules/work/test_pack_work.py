"""A delivered pack's package-scope rules are held to a count of work, not a time (LL-146b).

Work is counted the same on every machine: the terms a rule writes, and the facts visited, one pass over the package's files for each distinct `file`
term. A rule over a limit, a pack over its limit and a pack that takes the feed past its total are refused at load, in order, with the reason, which the
scan's result carries like any rule it did not run (`FeedGaps`)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner import Scanner
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.intel.malware.feed_rules import FeedRules
from cordon_scanner.rules.budgets.pack_work import PackWork
from cordon_scanner.rules.feed_packs import FeedPacks
from cordon_scanner.rules.loader import RuleLoader
from kits.delivered_sets import Isolated, Sets

PACK = """
pack:
  id: work.{pid}
  version: 1.0.0
  license: Apache-2.0
  expires: 2099-12-31

rules:
{rules}
"""

RULE = """  - id: {rid}
    category: suspicious
    severity: high
    confidence: medium
    title: A delivered rule
    message: Something happened.
    remediation: Fix it.
    match:
      kind: composite
      scope: package
      all:
{all_of}
      any:
{any_of}
      unless:
        - hook: preinstall
"""


class Kit:
    @staticmethod
    def file_term(where: str, *capabilities: str) -> str:
        return f"        - file: {{where: {where}, capabilities: [{', '.join(capabilities)}]}}"

    @classmethod
    def rule(cls, rid: str, all_of: list[str], any_of: list[str]) -> str:
        return RULE.format(rid=rid, all_of="\n".join(all_of), any_of="\n".join(any_of))

    @classmethod
    def pack(cls, pid: str, *rules: str) -> str:
        return PACK.format(pid=pid, rules="".join(rules))

    @classmethod
    def small(cls, pid: str, rid: str, wheres: tuple[str, ...] = ("unreached",)) -> str:
        """One rule: two `all` file terms and one `any` file term, plus one `unless` hook term (4 terms; 3 file terms for one place)."""
        first, second = wheres[0], wheres[-1]
        return cls.pack(
            pid,
            cls.rule(
                rid,
                [cls.file_term(first, "spawn", "egress"), cls.file_term(first, "credential")],
                [cls.file_term(second, "egress")],
            ),
        )

    @classmethod
    def installed(cls, *packs: tuple[str, str]) -> None:
        files, entries = {}, []
        for pid, text in packs:
            name = f"rulepack-{pid}.yaml"
            files[name] = text
            entries.append(Sets.entry(name))
        FeedRules.install(Sets.rules(entries, files))

    @staticmethod
    def loaded() -> list[str]:
        return Sets.ids(FeedPacks.packs(RuleLoader(), set(), shadow=False))


class TestTheWorkIsCounted:
    def test_terms_and_facts_are_counted_by_hand(self) -> None:
        work = PackWork.measure(RuleLoader().load_text(Kit.small("a", "LEARNED.WORK.1")))
        # 4 terms (two all, one any, one unless); the three file terms are distinct: 3 passes over the calibration files.
        assert work.terms_evaluated == 4
        assert len(work.file_terms) == 3 and work.facts_visited == 3 * PackWork.FILES

    def test_a_term_two_rules_share_is_one_pass(self) -> None:
        pack = Kit.pack(
            "shared",
            Kit.rule(
                "LEARNED.WORK.2",
                [Kit.file_term("unreached", "spawn")],
                [Kit.file_term("any", "egress")],
            ),
            Kit.rule(
                "LEARNED.WORK.3",
                [Kit.file_term("unreached", "spawn")],
                [Kit.file_term("any", "credential")],
            ),
        )
        work = PackWork.measure(RuleLoader().load_text(pack))
        assert work.terms_evaluated == 6 and len(work.file_terms) == 3

    def test_the_count_is_the_same_every_time(self) -> None:
        pack = RuleLoader().load_text(Kit.small("again", "LEARNED.WORK.4"))
        assert PackWork.measure(pack) == PackWork.measure(pack)


class TestALimitRefusesAtLoad:
    def test_a_pack_under_every_limit_loads(self) -> None:
        pack = RuleLoader().load_text(Kit.small("ok", "LEARNED.WORK.5"))
        assert PackWork.problem(pack) is None
        Kit.installed(("ok", Kit.small("ok", "LEARNED.WORK.5")))
        assert Kit.loaded() == ["LEARNED.WORK.5"]

    def test_a_rule_with_too_many_terms_is_named(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(PackWork, "MAX_TERMS_PER_RULE", 3)
        why = PackWork.problem(RuleLoader().load_text(Kit.small("wide", "LEARNED.WORK.6")))
        assert why is not None and "LEARNED.WORK.6" in why and "4 terms" in why

    def test_a_pack_over_its_facts_limit_is_refused_with_the_reason(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            PackWork, "PACK_FACTS", 2 * PackWork.FILES
        )  # three distinct file terms are one too many
        why = PackWork.problem(RuleLoader().load_text(Kit.small("heavy", "LEARNED.WORK.7")))
        assert (
            why is not None
            and f"{3 * PackWork.FILES} facts" in why
            and "3 distinct file terms" in why
        )

    def test_the_gate_function_and_a_scan_say_the_same(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(PackWork, "PACK_FACTS", 2 * PackWork.FILES)
        Kit.installed(("heavy", Kit.small("heavy", "LEARNED.WORK.8")))
        assert Kit.loaded() == []
        ((rule_id, why),) = FeedPacks.skipped(RuleLoader(), set(), shadow=False)
        assert rule_id == "LEARNED.WORK.8" and why == PackWork.problem(
            RuleLoader().load_text(Kit.small("heavy", "LEARNED.WORK.8"))
        )


class TestAllPacksTogether(Isolated):
    def test_packs_each_under_the_limit_but_over_it_together_are_cut_off_in_order(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            PackWork, "FEED_FACTS", 7 * PackWork.FILES
        )  # each pack asks 3 distinct file terms: two fit, the third crosses
        places = ("unreached", "install_hook", "import_entry")
        Kit.installed(
            *(
                (f"p{n}", Kit.small(f"p{n}", f"LEARNED.WORK.1{n}", (places[n], places[n])))
                for n in range(3)
            )
        )
        assert Kit.loaded() == ["LEARNED.WORK.10", "LEARNED.WORK.11"]
        ((rule_id, why),) = FeedPacks.skipped(RuleLoader(), set(), shadow=False)
        assert rule_id == "LEARNED.WORK.12" and "all packs may visit" in why

    def test_a_term_a_later_pack_shares_costs_nothing_more(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(PackWork, "FEED_FACTS", 4 * PackWork.FILES)
        both = [
            Kit.file_term("unreached", "spawn", "egress"),
            Kit.file_term("unreached", "credential"),
        ]
        Kit.installed(
            (
                "a",
                Kit.pack("a", Kit.rule("LEARNED.WORK.20", both, [Kit.file_term("any", "egress")])),
            ),
            (
                "b",
                Kit.pack("b", Kit.rule("LEARNED.WORK.21", both, [Kit.file_term("any", "spawn")])),
            ),
        )
        # three distinct file terms each, four together (two shared): 4 passes fit, where the sum of the two packs (6) would not
        assert Kit.loaded() == ["LEARNED.WORK.20", "LEARNED.WORK.21"]


class TestTheScanResultSaysSo(Isolated):
    def test_a_pack_not_run_for_work_is_in_the_stats_and_the_json(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.engine.registry import Registry
        from cordon_scanner.report.base import ReportOptions

        monkeypatch.setattr(PackWork, "PACK_FACTS", 2 * PackWork.FILES)
        Kit.installed(("heavy", Kit.small("heavy", "LEARNED.WORK.30")))
        (tmp_path / "package.json").write_text(
            json.dumps({"name": "p", "version": "1.0.0"}), encoding="utf-8"
        )
        result = Scanner(Config.default().with_overrides(use_cache=False)).scan(tmp_path)
        assert list(result.stats.rule_gaps) == ["LEARNED.WORK.30"]
        body: Any = json.loads(
            b"".join(Registry().reporter("json").render(result, ReportOptions(color=False)))
        )
        assert "distinct file terms" in body["stats"]["rule_gaps"]["LEARNED.WORK.30"]
