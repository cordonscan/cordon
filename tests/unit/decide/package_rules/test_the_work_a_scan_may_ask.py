"""A scan counts the work its package-scope rules ask, and stops at a ceiling (LL-146b).

`PackageFacts` counts the terms asked and the facts visited (one pass over the package's files for each distinct `file` term). Past `PackWork.PACKAGE_FACTS`
the rules that are left are not evaluated, and the scan is incomplete, named by `OPERATIONAL.RULES.WORK_BUDGET`: the gate blocks it (fail closed)."""

from __future__ import annotations

import io
import json
import tarfile
from dataclasses import replace
from pathlib import Path

import pytest

from cordon_scanner import Scanner
from cordon_scanner.decide.package_rules import WORK_GAP, PackageFacts
from cordon_scanner.detect.base import ScanContext
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.rules.budgets.pack_work import PackWork
from cordon_scanner.rules.loader import RuleLoader, RuleSet

ONE = """
pack: {{id: test.work, version: 1.0.0, license: Apache-2.0}}
rules:
  - id: LEARNED.WORK.{n}
    category: suspicious
    severity: high
    confidence: medium
    title: A rule
    message: A file nothing in the package runs does both.
    remediation: Remove it.
    match:
      kind: composite
      scope: package
      all:
        - file: {{where: {where}, capabilities: [spawn, egress]}}
"""


class Kit:
    @staticmethod
    def facts(files: int) -> PackageFacts:
        ctx = ScanContext(config=Config.default(), rules=RuleSet(RuleLoader.load_builtin()))
        return PackageFacts([], ctx, {f"lib/f{n}.js": ["spawn"] for n in range(files)})

    @staticmethod
    def package(tmp_path: Path, *, modules: int) -> Path:
        index = "".join(f"require('./lib/m{n}');\n" for n in range(modules))
        files = {
            "package/package.json": json.dumps(
                {"name": "wide", "version": "1.0.0", "main": "index.js"}
            ),
            "package/index.js": index,
        }
        files.update({f"package/lib/m{n}.js": f"module.exports = {n};\n" for n in range(modules)})
        path = tmp_path / "wide-1.0.0.tgz"
        with tarfile.open(path, "w:gz") as tar:
            for name, text in files.items():
                data = text.encode()
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        return path

    @staticmethod
    def scan(tmp_path: Path, *, modules: int, wheres: tuple[str, ...]):
        pack = tmp_path / "learned.yaml"
        rules = "".join(
            ONE.format(n=i, where=w).split("rules:\n", 1)[1] if i else ONE.format(n=i, where=w)
            for i, w in enumerate(wheres)
        )
        pack.write_text(rules, encoding="utf-8")
        config = replace(Config.default(), extra_rule_paths=(str(pack),))
        return Scanner(config).scan(Kit.package(tmp_path, modules=modules))


class TestTheWorkIsCounted:
    def test_a_term_is_one_pass_over_the_files_however_often_it_is_asked(self) -> None:
        facts, term = Kit.facts(7), ("file", "any", "spawn")
        for _ in range(3):
            assert facts.has(term)
        assert facts.terms_evaluated == 3 and facts.facts_visited == 7

    def test_a_package_term_visits_no_files(self) -> None:
        facts = Kit.facts(7)
        facts.has(("hook", "preinstall"))
        assert facts.terms_evaluated == 1 and facts.facts_visited == 0

    def test_each_distinct_file_term_is_its_own_pass(self) -> None:
        facts = Kit.facts(5)
        facts.has(("file", "any", "spawn"))
        facts.has(("file", "unreached", "spawn"))
        assert facts.facts_visited == 10

    def test_the_count_is_the_same_on_every_run(self) -> None:
        counts = []
        for _ in range(2):
            facts = Kit.facts(9)
            for where in ("any", "unreached", "install_hook"):
                facts.has(("file", where, "spawn"))
            counts.append((facts.terms_evaluated, facts.facts_visited))
        assert counts[0] == counts[1] == (3, 27)


class TestTheCeilingStopsTheRulesAndFailsClosed:
    def test_a_package_of_many_files_over_the_ceiling_is_incomplete_and_named(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            PackWork, "PACKAGE_FACTS", 40
        )  # sixty modules, three distinct file terms: the second pass crosses it
        result = Kit.scan(tmp_path, modules=60, wheres=("any", "unreached", "install_hook"))
        rules = {f.rule_id for f in result.findings}
        assert WORK_GAP in rules
        assert not result.content_complete and not result.complete
        assert WORK_GAP in {g[0] for g in result.content_gaps}

    def test_the_same_package_under_the_ceiling_is_complete_and_reports_nothing(
        self, tmp_path: Path
    ) -> None:
        result = Kit.scan(tmp_path, modules=60, wheres=("any", "unreached", "install_hook"))
        assert WORK_GAP not in {f.rule_id for f in result.findings}
        assert result.content_complete

    def test_a_ceiling_of_one_fact_stops_at_the_first_rule(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(PackWork, "PACKAGE_FACTS", 1)
        cut = Kit.scan(tmp_path, modules=20, wheres=("any", "unreached", "install_hook"))
        gaps = [f for f in cut.findings if f.rule_id == WORK_GAP]
        assert len(gaps) == 1 and "0 facts" in gaps[0].message

    def test_a_directory_scan_over_the_ceiling_is_incomplete_too(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(PackWork, "PACKAGE_FACTS", 1)
        (tmp_path / "learned.yaml").write_text(ONE.format(n=0, where="any"), encoding="utf-8")
        package = tmp_path / "pkg"
        (package / "lib").mkdir(parents=True)
        (package / "package.json").write_text(
            json.dumps({"name": "w", "version": "1.0.0"}), encoding="utf-8"
        )
        for n in range(20):
            (package / "lib" / f"m{n}.js").write_text(
                "require('child_process').spawn('ls');\n", encoding="utf-8"
            )
        config = replace(Config.default(), extra_rule_paths=(str(tmp_path / "learned.yaml"),))
        result = Scanner(config).scan(package)
        assert WORK_GAP in {f.rule_id for f in result.findings} and not result.content_complete
