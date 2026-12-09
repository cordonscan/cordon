"""REL-18: the narrowing gate is in the merge check. `content_gate.py --record` leaves a counts-only record stamped with the digest of the
detection code; `scripts/checks/content_gate_record.py`, a job of checks.yml (and so of the pre-push run), fails when a record is missing, was
made on other code, or did not pass. Rows are built here in the harness's shape; no corpus is read."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
import yaml

from support import ROOT as REPO

sys.path.insert(0, str(REPO / "bench" / "tools"))
sys.path.insert(0, str(REPO / "scripts" / "checks"))

from content_gate import ContentGate
from content_gate_record import RECORDS, ContentGateRecord

CONTENT = ["MALWARE.DROPPER.001", "critical", "high", "malicious", "setup.py", None, "capability"]


class Tree:
    """A repository root with only the detection folders, in a temporary folder."""

    @staticmethod
    def make(root: Path) -> Path:
        for folder in ContentGateRecord.DETECTION:
            (root / folder).mkdir(parents=True)
            (root / folder / "rule.py").write_text("RULE = 1\n", encoding="utf-8")
        return root

    @staticmethod
    def gate(root: Path, kind: str, lost: bool = False) -> int:
        def row(unit: str, *findings: list) -> dict:
            return {
                "file": unit,
                "exit": 1 if findings else 0,
                "content_complete": True,
                "findings": list(findings),
            }

        before = [row("u1", CONTENT)]
        after = [row("u1")] if lost else [row("u1", CONTENT)]
        for name, rows in (("before", before), ("after", after)):
            (root / f"{name}.jsonl").write_text(
                "".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8"
            )
        return ContentGate.main(
            [
                str(root / "before.jsonl"),
                str(root / "after.jsonl"),
                "--kind",
                kind,
                "--code",
                str(root),
                "--record",
                str(root / RECORDS),
            ]
        )


class TestTheMergeCheck:
    def test_a_tree_with_no_record_fails_for_each_kind(self, tmp_path: Path) -> None:
        problems = ContentGateRecord.problems(Tree.make(tmp_path))
        assert len(problems) == 2 and all("is missing" in p for p in problems)

    def test_the_gate_run_leaves_the_records_and_the_tree_passes(self, tmp_path: Path) -> None:
        root = Tree.make(tmp_path)
        assert Tree.gate(root, "malware") == 0
        assert Tree.gate(root, "benign") == 0
        assert (root / RECORDS / "malware.json").is_file() and (
            root / RECORDS / "benign.json"
        ).is_file()
        assert ContentGateRecord.problems(root) == []
        assert ContentGateRecord.main(["--root", str(root)]) == 0

    def test_a_change_to_the_detection_code_makes_the_records_stale(self, tmp_path: Path) -> None:
        root = Tree.make(tmp_path)
        Tree.gate(root, "malware")
        Tree.gate(root, "benign")
        (root / ContentGateRecord.DETECTION[0] / "rule.py").write_text(
            "RULE = 2\n", encoding="utf-8"
        )
        problems = ContentGateRecord.problems(root)
        assert len(problems) == 2 and all("other detection code" in p for p in problems)
        assert ContentGateRecord.main(["--root", str(root)]) == 1

    def test_a_new_detection_file_makes_the_records_stale(self, tmp_path: Path) -> None:
        root = Tree.make(tmp_path)
        Tree.gate(root, "malware")
        Tree.gate(root, "benign")
        (root / ContentGateRecord.DETECTION[1] / "new.yaml").write_text(
            "rules: []\n", encoding="utf-8"
        )
        assert ContentGateRecord.problems(root)

    def test_a_change_outside_the_detection_code_leaves_the_records_current(
        self, tmp_path: Path
    ) -> None:
        root = Tree.make(tmp_path)
        Tree.gate(root, "malware")
        Tree.gate(root, "benign")
        (root / "README.md").write_text("docs\n", encoding="utf-8")
        assert ContentGateRecord.problems(root) == []

    def test_a_gate_that_lost_a_block_is_recorded_as_not_passed_and_the_tree_fails(
        self, tmp_path: Path
    ) -> None:
        root = Tree.make(tmp_path)
        assert Tree.gate(root, "malware", lost=True) == 1
        Tree.gate(root, "benign")
        record = json.loads((root / RECORDS / "malware.json").read_text(encoding="utf-8"))
        assert record["passed"] is False and record["lost"] == 1
        assert any("did not pass" in p for p in ContentGateRecord.problems(root))

    def test_a_record_holds_counts_and_names_no_unit(self, tmp_path: Path) -> None:
        root = Tree.make(tmp_path)
        Tree.gate(root, "malware", lost=True)
        text = (root / RECORDS / "malware.json").read_text(encoding="utf-8")
        assert "u1" not in text and "MALWARE.DROPPER" not in text

    def test_a_record_of_the_other_kind_is_refused(self, tmp_path: Path) -> None:
        root = Tree.make(tmp_path)
        Tree.gate(root, "malware")
        Tree.gate(root, "benign")
        (root / RECORDS / "benign.json").write_text(
            (root / RECORDS / "malware.json").read_text(encoding="utf-8"), encoding="utf-8"
        )
        assert any("is a record of" in p for p in ContentGateRecord.problems(root))

    def test_a_record_written_apart_from_the_code_is_stamped_with_that_codes_digest(
        self, tmp_path: Path
    ) -> None:
        """In a hardened container the code is mounted read-only and the record goes to a volume."""
        root = Tree.make(tmp_path / "code")
        out = tmp_path / "volume"
        rows = tmp_path / "rows.jsonl"
        rows.write_text(
            json.dumps({"file": "u1", "exit": 0, "content_complete": True, "findings": []}) + "\n",
            encoding="utf-8",
        )
        args = [str(rows), str(rows), "--kind", "benign", "--code", str(root), "--record", str(out)]
        assert ContentGate.main(args) == 0
        record = json.loads((out / "benign.json").read_text(encoding="utf-8"))
        assert record["detection_digest"] == ContentGateRecord.digest(root)
        assert not (root / RECORDS).exists()

    def test_a_kind_that_is_not_one_of_the_two_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="malware or benign"):
            ContentGateRecord.stamp("secrets", {"units": 1}, Tree.make(tmp_path))


class TestItIsInTheMergeCheck:
    WORKFLOW = REPO / ".github" / "workflows" / "checks.yml"

    def test_checks_yml_has_a_job_that_runs_the_check_script(self) -> None:
        jobs = yaml.safe_load(self.WORKFLOW.read_text(encoding="utf-8"))["jobs"]
        commands = [step.get("run", "") for step in jobs["content-gate"]["steps"]]
        assert "python3 scripts/checks/content_gate_record.py" in commands

    def test_the_pre_push_run_includes_the_job(self) -> None:
        sys.path.insert(0, str(REPO / "scripts" / "checks"))
        import ci_parity

        assert "content-gate" in ci_parity.JOBS_QUICK
        assert "content-gate" in ci_parity.Workflow.jobs()
