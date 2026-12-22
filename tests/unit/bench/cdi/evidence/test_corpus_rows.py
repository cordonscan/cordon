"""A named corpus run writes what the measurement scorer reads: a manifest naming the pool as the backend registers it,
and one scan row per unit under a positional id, never a name or path from the set."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

from support import ROOT as REPO

sys.path.insert(0, str(REPO))

from bench.cdi.corpus_rows import CorpusRows


class Finding:
    def __init__(
        self,
        rule_id="SUSPECT.CI.EXFIL.001",
        severity="HIGH",
        confidence="HIGH",
        path="x.yml",
        line=3,
    ):
        self.rule_id, self.path, self.line = rule_id, path, line
        self.severity = type("S", (), {"name": severity})()
        self.confidence = type("C", (), {"name": confidence})()
        self.category = type("K", (), {"value": "malware"})()
        self.location = type("L", (), {"path": path, "line": line})()
        self.detector = "ci"


class Scan:
    """Stands in for the scanner: a unit whose folder holds `bad` is blocked, any other is clear."""

    def __init__(self) -> None:
        self.seen: list[Path] = []

    def __call__(self, folder: Path) -> tuple[int, bool, list[Finding]]:
        self.seen.append(folder)
        if (folder / "bad").exists():
            return 1, True, [Finding()]
        if (folder / "partial").exists():
            return 0, False, []
        return 0, True, []


class Kit:
    @staticmethod
    def units(tmp_path: Path, *marks: str) -> list[Path]:
        folders = []
        for index, mark in enumerate(marks):
            folder = tmp_path / f"cordon-fixture-unit-{index}"
            folder.mkdir()
            (folder / "workflow.yml").write_text("on: push\n", encoding="utf-8")
            if mark:
                (folder / mark).write_text("", encoding="utf-8")
            folders.append(folder)
        return folders


class TestTheManifest:
    def test_each_named_corpus_is_described_as_the_backend_registers_it(self, tmp_path):
        folders = Kit.units(tmp_path, "bad", "")
        ghost = CorpusRows.manifest("ghostaction-ci", len(folders))
        assert {k: ghost[k] for k in ("pool_id", "ecosystem", "kind", "split", "sealed")} == {
            "pool_id": "ghostaction-ci",
            "ecosystem": "actions",
            "kind": "malware",
            "split": "heldout",
            "sealed": True,
        }
        atr = CorpusRows.manifest("agent-threat-rules", 4034)
        assert (atr["kind"], atr["split"], atr["sealed"]) == ("malware", "work", False)

    def test_the_list_digest_is_of_the_positional_ids_only(self):
        ids = CorpusRows.ids("ghostaction-ci", 3)
        assert ids == ["ghostaction-ci-00000", "ghostaction-ci-00001", "ghostaction-ci-00002"]
        expected = hashlib.sha256("\n".join(ids).encode("utf-8")).hexdigest()
        assert CorpusRows.manifest("ghostaction-ci", 3)["list_sha256"] == expected

    def test_a_pool_that_is_not_a_named_corpus_is_refused(self):
        with pytest.raises(ValueError, match="not a named corpus"):
            CorpusRows.manifest("npm-malware-heldout-sealed", 10)


class TestTheRows:
    def test_a_blocked_unit_and_a_clear_one_are_rows_the_scorer_reads(self, tmp_path):
        rows = CorpusRows.rows("ghostaction-ci", Kit.units(tmp_path, "bad", ""), scan=Scan())
        assert [r["file"] for r in rows] == ["ghostaction-ci-00000", "ghostaction-ci-00001"]
        assert [r["exit"] for r in rows] == [1, 0]
        assert rows[0]["findings"] == [
            ["SUSPECT.CI.EXFIL.001", "high", "high", "malware", "x.yml", 3, "ci"]
        ]
        assert rows[1]["findings"] == [] and all(r["content_complete"] is True for r in rows)

    def test_an_incomplete_scan_says_so_and_is_not_made_clear(self, tmp_path):
        [row] = CorpusRows.rows("ghostaction-ci", Kit.units(tmp_path, "partial"), scan=Scan())
        assert row["content_complete"] is False

    def test_a_scan_that_fails_is_a_row_with_no_usable_exit(self, tmp_path):
        def broken(folder):
            raise RuntimeError("the scan stopped")

        [row] = CorpusRows.rows("ghostaction-ci", Kit.units(tmp_path, ""), scan=broken)
        assert row["exit"] == 2 and row["findings"] == [] and row["content_complete"] is False

    def test_a_scanner_that_does_not_import_stops_the_run_and_writes_no_row(self, tmp_path):
        def unimportable(folder):
            raise ImportError("cannot import name 'Gone'")

        with pytest.raises(ImportError):
            CorpusRows.rows("ghostaction-ci", Kit.units(tmp_path, "", "bad"), scan=unimportable)

    def test_no_row_carries_a_name_or_path_from_the_set(self, tmp_path):
        rows = CorpusRows.rows("ghostaction-ci", Kit.units(tmp_path, "bad", ""), scan=Scan())
        assert "cordon-fixture-unit" not in json.dumps(rows) and str(tmp_path) not in json.dumps(
            rows
        )

    def test_the_finding_shape_is_the_one_the_profile_rows_keep(self):
        sys.path.insert(0, str(REPO / "bench" / "tools"))
        from profile_record import ProfileRecord

        f = Finding()
        assert CorpusRows.finding(f) == ProfileRecord.finding_entry(
            f.rule_id,
            f.severity.name,
            f.confidence.name,
            f.category.value,
            f.location.path,
            f.location.line,
            f.detector,
        )


class TestTheRealScanner:
    def test_a_harmless_workflow_is_a_complete_clear_row(self, tmp_path):
        folder = tmp_path / "cordon-fixture-repo"
        (folder / ".github" / "workflows").mkdir(parents=True)
        (folder / ".github" / "workflows" / "ci.yml").write_text(
            "on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hello\n",
            encoding="utf-8",
        )
        [row] = CorpusRows.rows("ghostaction-ci", [folder])
        assert (row["exit"], row["content_complete"]) == (0, True)


class TestTheRun:
    def test_the_run_writes_the_manifest_and_rows_and_prints_counts_only(self, tmp_path, capsys):
        (tmp_path / "set").mkdir()
        folders = Kit.units(tmp_path / "set", "bad", "", "bad")
        listing = tmp_path / "list.txt"
        listing.write_text("\n".join(str(f) for f in folders) + "\n", encoding="utf-8")
        out = tmp_path / "out"
        assert CorpusRows.run("ghostaction-ci", listing, out, scan=Scan()) == 0
        manifest = json.loads(
            (out / "ghostaction-ci" / "manifest.json").read_text(encoding="utf-8")
        )
        rows = [
            json.loads(line)
            for line in (out / "ghostaction-ci" / "rows.jsonl")
            .read_text(encoding="utf-8")
            .splitlines()
        ]
        assert manifest["units"] == 3 and len(rows) == 3
        printed = capsys.readouterr().out
        assert "units 3" in printed and "exit-blocked 2" in printed
        assert "cordon-fixture-unit" not in printed and str(tmp_path) not in printed
