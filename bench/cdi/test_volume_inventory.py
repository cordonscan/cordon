"""The storage inventory, over fixture volume names only: every present volume has exactly one of the six classes, and a
delete list is refused whole unless that holds and every volume on it may be deleted."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from bench.cdi.volume_inventory import SCHEMA, VolumeInventory

ENTRIES = [
    {"name": "fixture-malware-bytes", "class": "keep_forever"},
    {"name": "fixture-round-copy", "class": "derived"},
    {"name": "fixture-regression-npm", "class": "regression"},
    {"name": "fixture-scan-results", "class": "archive_then_free", "archived": False},
    {"name": "fixture-scratch", "class": "free"},
    {"name": "fixture-other-team", "class": "not_ours"},
]
PRESENT = [e["name"] for e in ENTRIES]


class TestEveryVolumeHasExactlyOneClass:
    def test_an_inventory_that_classes_every_present_volume_once_has_no_problem(self) -> None:
        assert VolumeInventory.problems(ENTRIES, PRESENT) == []

    def test_a_present_volume_with_no_class_is_found(self) -> None:
        found = VolumeInventory.problems(ENTRIES, [*PRESENT, "fixture-unlisted"])
        assert found == ["fixture-unlisted: present but has no class"]

    def test_a_volume_listed_twice_has_more_than_one_class_even_when_they_agree(self) -> None:
        twice = [*ENTRIES, {"name": "fixture-scratch", "class": "free"}]
        assert VolumeInventory.problems(twice, PRESENT) == [
            "fixture-scratch: listed 2 times, so it has more than one class"
        ]

    def test_a_class_that_is_not_one_of_the_six_is_found(self) -> None:
        odd = [*ENTRIES[:-1], {"name": "fixture-other-team", "class": "maybe"}]
        assert VolumeInventory.problems(odd, PRESENT) == ["fixture-other-team: class 'maybe' is not one of the six"]


class TestNothingIsDeletedOnAPartialAnswer:
    def test_derived_and_free_volumes_may_be_deleted(self) -> None:
        answer = VolumeInventory.deletion(ENTRIES, PRESENT, ["fixture-round-copy", "fixture-scratch"])
        assert answer == {"allowed": True, "refusals": []}

    @pytest.mark.parametrize("name", ["fixture-malware-bytes", "fixture-regression-npm", "fixture-other-team"])
    def test_a_kept_volume_refuses_the_whole_list(self, name: str) -> None:
        answer = VolumeInventory.deletion(ENTRIES, PRESENT, ["fixture-scratch", name])
        assert answer["allowed"] is False and len(answer["refusals"]) == 1

    def test_scan_results_are_deleted_only_once_their_archive_is_recorded(self) -> None:
        wanted = ["fixture-scan-results"]
        assert VolumeInventory.deletion(ENTRIES, PRESENT, wanted)["allowed"] is False
        archived = [{**e, "archived": True} if e["name"] == wanted[0] else e for e in ENTRIES]
        assert VolumeInventory.deletion(archived, PRESENT, wanted)["allowed"] is True

    def test_any_volume_without_exactly_one_class_refuses_every_deletion(self) -> None:
        answer = VolumeInventory.deletion(ENTRIES, [*PRESENT, "fixture-unlisted"], ["fixture-scratch"])
        assert answer["allowed"] is False

    def test_a_name_not_in_the_inventory_is_refused(self) -> None:
        answer = VolumeInventory.deletion(ENTRIES, PRESENT, ["fixture-unknown"])
        assert answer == {"allowed": False, "refusals": ["fixture-unknown: not in the inventory"]}


class TestTheCommand:
    @staticmethod
    def files(tmp_path: Path, entries: list[dict], present: list[str], wanted: list[str] | None) -> list[str]:
        inventory = tmp_path / "volume-inventory.json"
        inventory.write_text(json.dumps({"schema": SCHEMA, "volumes": entries}), encoding="utf-8")
        (tmp_path / "present.txt").write_text("\n".join(present) + "\n", encoding="utf-8")
        argv = ["--inventory", str(inventory), "--present", str(tmp_path / "present.txt")]
        if wanted is not None:
            (tmp_path / "delete.txt").write_text("\n".join(wanted) + "\n", encoding="utf-8")
            argv += ["--delete", str(tmp_path / "delete.txt")]
        return argv

    def test_the_check_exits_non_zero_on_a_volume_with_no_class(self, tmp_path: Path, capsys) -> None:
        code = VolumeInventory.main(self.files(tmp_path, ENTRIES, [*PRESENT, "fixture-unlisted"], None))
        assert code == 1 and json.loads(capsys.readouterr().out)["problems"]

    def test_a_refused_delete_list_exits_non_zero(self, tmp_path: Path) -> None:
        assert VolumeInventory.main(self.files(tmp_path, ENTRIES, PRESENT, ["fixture-malware-bytes"])) == 1

    def test_an_allowed_delete_list_exits_zero(self, tmp_path: Path) -> None:
        assert VolumeInventory.main(self.files(tmp_path, ENTRIES, PRESENT, ["fixture-scratch"])) == 0

    def test_an_inventory_of_another_schema_is_refused(self, tmp_path: Path) -> None:
        argv = self.files(tmp_path, ENTRIES, PRESENT, None)
        Path(argv[1]).write_text(json.dumps({"schema": "other/0", "volumes": ENTRIES}), encoding="utf-8")
        with pytest.raises(ValueError, match="volume-inventory/1"):
            VolumeInventory.main(argv)
