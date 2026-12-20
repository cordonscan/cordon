"""The scheduled dataset export over constructed retained-export rows: each due area gets its three lists, eval never changes
once written, an area that is not due is left alone, and only labelled releases with a family enter.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from bench.cdi.export import DatasetExport
from bench.cdi.export_schedule import ExportSchedule

NOW = datetime(2026, 12, 20, 6, 0, tzinfo=UTC)
CUT = "2026-12-01"


class Rows:
    @staticmethod
    def family(in_eval: bool, start: int = 0) -> str:
        """A family name that falls in (or out of) the eval bucket."""
        n = start
        while DatasetExport.eval_family(f"fam-{n}") is not in_eval:
            n += 1
        return f"fam-{n}"

    @staticmethod
    def row(n: int, ecosystem: str = "npm", day: str = "2026-11-10", state: str = "confirmed_malicious",
            tier: str = "confirmed") -> dict:  # fmt: skip
        return {
            "ecosystem": ecosystem,
            "name": f"cordon-fixture-unit-{n}",
            "version": "1.0.0",
            "sha256": f"{n:064x}",
            "retained_at": f"{day}T08:00:00+00:00",
            "state": state,
            "tier": tier,
            "file": f"{ecosystem}/{n:064x}.tgz",
        }

    @staticmethod
    def write(tmp_path: Path, rows: list[dict]) -> Path:
        path = tmp_path / "manifest.jsonl"
        path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        return path

    @staticmethod
    def lists(out: Path, area: str) -> dict[str, list[str]]:
        return {
            name: json.loads((out / area / f"{name}.json").read_text(encoding="utf-8"))[
                "artifacts"
            ]
            for name in ("train", "eval", "fresh")
        }


class TestEachDueAreaGetsItsLists:
    def test_the_three_lists_are_written_for_each_area_with_units(
        self, tmp_path: Path
    ) -> None:
        train, held = Rows.family(False), Rows.family(True)
        rows = [
            Rows.row(1),
            Rows.row(2),
            Rows.row(3, day="2026-12-05"),
            Rows.row(4, ecosystem="pypi"),
        ]
        families = {
            f"{1:064x}": train,
            f"{2:064x}": held,
            f"{3:064x}": train,
            f"{4:064x}": train,
        }
        out = tmp_path / "out"
        result = ExportSchedule(out, NOW).run(Rows.write(tmp_path, rows), families, CUT)
        assert Rows.lists(out, "npm") == {
            "train": [f"{1:064x}"],
            "eval": [f"{2:064x}"],
            "fresh": [f"{3:064x}"],
        }
        assert Rows.lists(out, "pypi")["train"] == [f"{4:064x}"]
        assert result["exported"]["npm"] == {
            "train": 1,
            "eval": 1,
            "fresh": 1,
            "excluded": 0,
        }
        assert (
            json.loads((out / "npm" / "run.json").read_text(encoding="utf-8"))["ran_at"]
            == NOW.isoformat()
        )

    def test_what_it_returns_holds_counts_only(self, tmp_path: Path) -> None:
        rows = [Rows.row(1)]
        result = ExportSchedule(tmp_path / "out", NOW).run(
            Rows.write(tmp_path, rows), {f"{1:064x}": "fam-x"}, CUT
        )
        text = json.dumps(result)
        assert f"{1:064x}" not in text and "fam-x" not in text


class TestEvalIsFrozenAcrossScheduledRuns:
    def test_a_later_due_run_with_new_units_never_changes_eval(
        self, tmp_path: Path
    ) -> None:
        held = Rows.family(True)
        out = tmp_path / "out"
        first = [Rows.row(1), Rows.row(2)]
        families = {f"{1:064x}": held, f"{2:064x}": Rows.family(False)}
        ExportSchedule(out, NOW).run(Rows.write(tmp_path, first), families, CUT)
        before = Rows.lists(out, "npm")["eval"]
        later = [*first, Rows.row(5), Rows.row(6)]
        families |= {f"{5:064x}": held, f"{6:064x}": Rows.family(True, start=1000)}
        result = ExportSchedule(out, NOW + timedelta(days=7)).run(
            Rows.write(tmp_path, later), families, CUT
        )
        assert Rows.lists(out, "npm")["eval"] == before == [f"{1:064x}"]
        assert result["exported"]["npm"]["excluded"] == 2


class TestTheSchedule:
    def test_an_area_that_is_not_due_is_left_alone(self, tmp_path: Path) -> None:
        out = tmp_path / "out"
        families = {
            f"{1:064x}": Rows.family(False),
            f"{2:064x}": Rows.family(False, start=500),
        }
        ExportSchedule(out, NOW).run(Rows.write(tmp_path, [Rows.row(1)]), families, CUT)
        result = ExportSchedule(out, NOW + timedelta(days=3)).run(
            Rows.write(tmp_path, [Rows.row(1), Rows.row(2)]), families, CUT
        )
        assert "npm" in result["not_due"] and "npm" not in result["exported"]
        assert Rows.lists(out, "npm")["train"] == [f"{1:064x}"]

    def test_an_area_is_due_again_after_its_days(self, tmp_path: Path) -> None:
        out = tmp_path / "out"
        ExportSchedule(out, NOW).run(
            Rows.write(tmp_path, [Rows.row(1)]), {f"{1:064x}": "fam-x"}, CUT
        )
        assert ExportSchedule(out, NOW + timedelta(days=7)).due("npm")
        assert not ExportSchedule(out, NOW + timedelta(days=6, hours=23)).due("npm")

    def test_an_area_the_schedule_does_not_hold_is_counted_and_not_exported(
        self, tmp_path: Path
    ) -> None:
        out = tmp_path / "out"
        result = ExportSchedule(out, NOW).run(
            Rows.write(tmp_path, [Rows.row(1, ecosystem="not-an-area")]),
            {f"{1:064x}": "fam-x"},
            CUT,
        )
        assert result["unscheduled"] == 1 and not (out / "not-an-area").exists()


class TestOnlyLabelledReleasesWithAFamilyEnter:
    def test_silver_and_unlabelled_releases_never_enter(self, tmp_path: Path) -> None:
        rows = [
            Rows.row(1, tier="silver"),
            Rows.row(2, state="", tier=""),
            Rows.row(3, state="benign"),
        ]
        families = {f"{n:064x}": Rows.family(False) for n in (1, 2, 3)}
        out = tmp_path / "out"
        ExportSchedule(out, NOW).run(Rows.write(tmp_path, rows), families, CUT)
        assert Rows.lists(out, "npm") == {"train": [], "eval": [], "fresh": []}

    def test_a_labelled_release_with_no_family_is_counted_and_kept_out_of_every_list(
        self, tmp_path: Path
    ) -> None:
        out = tmp_path / "out"
        result = ExportSchedule(out, NOW).run(
            Rows.write(tmp_path, [Rows.row(1), Rows.row(2)]),
            {f"{1:064x}": "fam-x"},
            CUT,
        )
        assert result["no_family"] == 1
        assert f"{2:064x}" not in json.dumps(Rows.lists(out, "npm"))

    def test_the_command_prints_counts_only(self, tmp_path: Path, capsys) -> None:
        manifest = Rows.write(tmp_path, [Rows.row(1)])
        families = tmp_path / "families.json"
        families.write_text(json.dumps({f"{1:064x}": "fam-x"}), encoding="utf-8")
        code = ExportSchedule.main(
            ["--manifest", str(manifest), "--families", str(families), "--out", str(tmp_path / "out"),
             "--fresh-after", CUT, "--now", NOW.isoformat()]
        )  # fmt: skip
        printed = capsys.readouterr().out
        assert (
            code == 0
            and json.loads(printed)["exported"]["npm"]["train"]
            + json.loads(printed)["exported"]["npm"]["eval"]
            == 1
        )
        assert f"{1:064x}" not in printed and "fam-x" not in printed
