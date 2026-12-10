"""The recorded-rows check (`scripts/checks/recorded_rows_schema.py`): a row is valid only when the `scan/v1` statement built
from it passes the shipped envelope and predicate schemas, and the report holds counts and never a name."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

from support import ROOT as REPO

SCRIPT = REPO / "scripts" / "checks" / "recorded_rows_schema.py"
_spec = importlib.util.spec_from_file_location("recorded_rows_schema", SCRIPT)
assert _spec is not None and _spec.loader is not None
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)
RecordedRows = _mod.RecordedRows

GOOD = {
    "file": "skills/a/SKILL.md",
    "exit": 0,
    "complete": True,
    "findings": [["SUSPECT.DROPPER.001", "high", "medium", "suspicious", "a/b.js", 12, "code"]],
}


class Kit:
    @staticmethod
    def write(tmp: Path, rows: list[dict]) -> Path:
        path = tmp / "rows.jsonl"
        path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
        return path


class TestWhatIsValid:
    def test_a_recorded_row_builds_a_valid_statement(self) -> None:
        assert RecordedRows.check([GOOD]) == {
            "rows": 1,
            "findings": 1,
            "valid": 1,
            "invalid": 0,
            "shapes": {},
        }

    def test_a_row_with_no_findings_is_valid(self) -> None:
        assert (
            RecordedRows.check([{"file": "x", "complete": False, "findings": []}])["invalid"] == 0
        )

    def test_a_row_with_no_output_is_not_counted(self) -> None:
        assert RecordedRows.check([{"file": "x", "parse_error": "boom"}])["rows"] == 0

    def test_a_severity_the_schema_does_not_have_is_invalid(self) -> None:
        bad = {
            **GOOD,
            "findings": [["SUSPECT.X.001", "severe", "medium", "suspicious", "p", 1, "code"]],
        }
        result = RecordedRows.check([GOOD, bad])
        assert (result["valid"], result["invalid"]) == (1, 1)

    def test_a_category_the_schema_does_not_have_is_invalid(self) -> None:
        bad = {**GOOD, "findings": [["SUSPECT.X.001", "high", "medium", "other", "p", 1, "code"]]}
        assert RecordedRows.check([bad])["invalid"] == 1

    def test_a_rule_id_that_is_not_a_rule_id_is_invalid(self) -> None:
        bad = {**GOOD, "findings": [["lower.case", "high", "medium", "suspicious", "p", 1, "code"]]}
        assert RecordedRows.check([bad])["invalid"] == 1


class TestTheReport:
    def test_main_exits_zero_only_when_every_row_is_valid_and_prints_counts_only(
        self, tmp_path, capsys
    ) -> None:
        assert RecordedRows.main([str(Kit.write(tmp_path, [GOOD, GOOD]))]) == 0
        out = capsys.readouterr().out
        assert json.loads(out)["valid"] == 2
        assert "skills" not in out and "SUSPECT" not in out and "SKILL.md" not in out

    def test_one_invalid_row_fails_the_run_and_still_names_no_file_or_rule(
        self, tmp_path, capsys
    ) -> None:
        bad = {
            **GOOD,
            "file": "secret-name",
            "findings": [["SUSPECT.Q.001", "severe", "low", "policy", "p", 1, "c"]],
        }
        assert RecordedRows.main([str(Kit.write(tmp_path, [GOOD, bad]))]) == 1
        out = capsys.readouterr().out
        assert json.loads(out)["invalid"] == 1
        assert "secret-name" not in out and "SUSPECT.Q.001" not in out

    def test_no_rows_is_a_failure_not_a_pass(self, tmp_path) -> None:
        assert RecordedRows.main([str(Kit.write(tmp_path, []))]) == 1
