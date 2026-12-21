"""The refit's measurement tools give the numbers they print: the per-file record, the profile vector under any limits computed offline, and the sealed assertion.

```
  scan ─► record: [size, flags, code, labels, download, reach] per file ─► offline(files, bytes, files) ─► the profile vector under those limits
  non-sealed list ─► sealed_assert: a unit of the malicious dev pool outside the list refuses the run (exit 2)
```
Synthetic files and names only: no sample, no corpus.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from typing import ClassVar

from support import ROOT as REPO

TOOLS = REPO / "bench" / "tools"
sys.path.insert(0, str(TOOLS))

from profile_offline import ProfileOffline as off  # noqa: E402
from profile_record import ProfileRecord as rec  # noqa: E402
from sealed_assert import SealedAssert as sealed  # noqa: E402
from sealed_schema import SealedSchema as schema  # noqa: E402

INSTALL, IMPORT, AGENT, CLOSURE = 1, 2, 4, 8


class Entry:
    @staticmethod
    def of(size=10, flags=INSTALL, code=1, labels=("net",), download=0, reach=()):
        return rec.file_entry(size, flags, code, labels, download, reach)


class TestTheProfileUnderLimits:
    def test_a_file_over_the_size_limit_is_not_read_and_does_not_count(self):
        files = [Entry.of(size=101), Entry.of(size=100)]
        assert off.offline(files, 100, 50)["install_files"] == 1.0

    def test_a_file_exactly_at_the_size_limit_is_read(self):
        assert off.offline([Entry.of(size=100)], 100, 50)["install_files"] == 1.0

    def test_the_file_count_limit_stops_a_place_after_that_many_files(self):
        files = [Entry.of(labels=(f"c{i}",)) for i in range(5)]
        vector = off.offline(files, 1_000, 3)
        assert vector["install_files"] == 3.0
        assert vector["install_capabilities"] == 3.0
        assert "install_can_c3" not in vector

    def test_files_over_the_size_limit_do_not_use_up_the_count(self):
        files = [Entry.of(size=500, labels=("big",)), Entry.of(labels=("small",))]
        vector = off.offline(files, 100, 1)
        assert vector["install_can_small"] == 1.0 and "install_can_big" not in vector

    def test_a_file_in_two_places_is_read_in_each(self):
        vector = off.offline([Entry.of(flags=INSTALL | IMPORT, labels=("net",))], 100, 50)
        assert (
            vector["install_can_net"] == vector["import_can_net"] == 1.0
            and vector["agent_files"] == 0.0
        )

    def test_a_download_adds_the_capability_and_a_file_without_labels_adds_none(self):
        vector = off.offline(
            [Entry.of(labels=("net",), download=1), Entry.of(labels=None, download=1)], 100, 50
        )
        assert vector["install_files"] == 2.0 and vector["install_capabilities"] == 2.0
        assert vector["install_can_runs_download"] == 1.0

    def test_a_file_in_no_place_changes_nothing(self):
        assert off.offline([Entry.of(flags=0)], 100, 50)["install_files"] == 0.0

    def test_reached_flow_suffixes_come_from_readable_code_within_the_limits(self):
        files = [
            Entry.of(flags=CLOSURE, code=0, reach=["a"]),
            Entry.of(flags=CLOSURE, size=500, reach=["b"]),
            Entry.of(flags=CLOSURE, reach=["c"]),
        ]
        vector = off.offline(files, 100, 50)
        assert (
            vector["closure_c"] == 1.0 and "closure_a" not in vector and "closure_b" not in vector
        )

    def test_the_reached_flow_file_limit_counts_only_files_it_could_read(self):
        files = [
            Entry.of(flags=IMPORT, code=0, reach=["a"]),
            Entry.of(flags=IMPORT, reach=["b"]),
            Entry.of(flags=IMPORT, reach=["c"]),
        ]
        vector = off.offline(files, 100, 1)
        assert vector["import_b"] == 1.0 and "import_c" not in vector

    def test_raising_the_limits_never_loses_a_capability(self):
        files = [Entry.of(size=s, labels=(f"c{s}",)) for s in (10, 200, 3000)]
        small, large = off.offline(files, 100, 50), off.offline(files, 100_000, 50)
        assert set(small) <= set(large) and large["install_capabilities"] == 3.0


class TestTheDigest:
    def test_it_covers_only_the_profile_features_and_ignores_the_rest(self):
        assert off.digest({"install_files": 1.0, "n_files": 9.0}) == off.digest(
            {"install_files": 1.0}
        )

    def test_it_changes_with_a_value_and_does_not_depend_on_order(self):
        a = off.digest({"install_files": 1.0, "agent_files": 2.0})
        assert a == off.digest({"agent_files": 2.0, "install_files": 1.0})
        assert a != off.digest({"install_files": 1.0, "agent_files": 3.0})

    def test_it_is_twelve_hex_characters_of_the_sorted_pairs(self):
        expected = hashlib.sha1(
            json.dumps([["install_files", 1.0]]).encode(), usedforsecurity=False
        ).hexdigest()[:12]
        assert off.digest({"install_files": 1.0}) == expected


class TestTheFileRecord:
    def test_the_flag_bits_are_install_import_agent_closure(self):
        places = {"install": {"a"}, "import": {"a", "b"}, "agent": {"c"}, "closure": {"a", "c"}}
        assert [rec.flag_bits(p, places) for p in "abcd"] == [1 + 2 + 8, 2, 4 + 8, 0]

    def test_an_entry_sorts_labels_and_reach_and_writes_flags_as_numbers(self):
        assert rec.file_entry(5, 3, True, {"b", "a"}, "yes", ["y", "x", "x"]) == [
            5,
            3,
            1,
            ["a", "b"],
            1,
            ["x", "y"],
        ]

    def test_no_labels_stay_none_and_an_empty_set_stays_empty(self):
        assert rec.file_entry(5, 1, False, None, 0, [])[3] is None
        assert rec.file_entry(5, 1, False, set(), 0, [])[3] == []

    def test_the_entry_survives_a_round_trip_through_json_unchanged(self):
        row = Entry.of(labels=("b", "a"), reach=["z"])
        assert json.loads(json.dumps(row)) == row

    def test_the_limits_of_the_record_are_the_engines_and_the_measurement_tree_s(self):
        assert rec.LEGACY == (1_000_000, 50) and rec.RAISED == (16_777_216, 10_000)

    def test_the_legacy_vector_of_a_file_over_a_million_bytes_does_not_hold_it(self):
        files = [Entry.of(size=1_000_001), Entry.of(size=1_000_000, labels=("fs",))]
        assert (
            off.offline(files, *rec.LEGACY)["install_can_fs"] == 1.0
            and off.offline(files, *rec.LEGACY)["install_files"] == 1.0
        )
        assert off.offline(files, *rec.RAISED)["install_files"] == 2.0


class TestWhichUnitsAShardScans:
    PATHS: ClassVar[dict[str, str]] = {f"u{i}": f"/p/{i}" for i in range(10)}

    def test_all_n_takes_the_first_n_by_the_sha1_of_the_key(self):
        order = sorted(
            self.PATHS, key=lambda k: hashlib.sha1(k.encode(), usedforsecurity=False).hexdigest()
        )
        assert (
            rec.pick(self.PATHS, "ALL:4.txt") == order[:4]
            and rec.pick(self.PATHS, "ALL:4") == order[:4]
        )

    def test_a_key_file_keeps_known_units_in_its_order(self, tmp_path):
        keys = tmp_path / "keys.txt"
        keys.write_text("u3\n\nnope\nu1\n", encoding="utf-8")
        assert rec.pick(self.PATHS, str(keys)) == ["u3", "u1"]

    def test_the_all_form_is_read_from_the_name_the_command_gives_with_its_folder(self):
        """The command is run with `/out/ALL:4.txt`: the folder must not hide the form (a regression of the first move into bench/tools)."""
        assert rec.pick(self.PATHS, "/out/ALL:4.txt") == rec.pick(self.PATHS, "ALL:4")

    def test_a_key_file_in_a_folder_named_all_is_still_a_key_file(self, tmp_path):
        # Windows refuses ':' in a name, so there no folder can look like the form; the nearest is used.
        folder = tmp_path / ("ALL_x" if sys.platform == "win32" else "ALL:x")
        folder.mkdir()
        (folder / "keys.txt").write_text("u2\n", encoding="utf-8")
        assert rec.pick(self.PATHS, str(folder / "keys.txt")) == ["u2"]

    def test_a_limit_cuts_the_list(self):
        assert len(rec.pick(self.PATHS, "ALL:8", 3)) == 3

    def test_the_shards_are_disjoint_and_together_every_unit(self):
        wanted = rec.pick(self.PATHS, "ALL:10")
        parts = [rec.shard_of(wanted, s, 3) for s in range(3)]
        assert (
            sorted(k for part in parts for k in part) == sorted(wanted)
            and sum(len(p) for p in parts) == 10
        )
        assert parts[1] == wanted[1::3]


class TestTheSealedAssertion:
    def lines(self, *files):
        return [json.dumps({"file": f}) for f in files] + ["", "  "]

    def test_the_list_holds_each_file_and_its_basename(self):
        assert sealed.listed_names(self.lines("/a/b/u1", "u2")) == {"/a/b/u1", "u1", "u2"}

    def test_a_unit_outside_the_list_is_reported_by_key_or_basename(self):
        listed = sealed.listed_names(self.lines("/x/u1"))
        assert sealed.outside(["u1", "/q/u1", "u9"], listed) == ["u9"]

    def test_a_row_without_a_file_does_not_list_a_unit(self):
        assert (
            sealed.outside(["None"], sealed.listed_names(["{}"])) == []
        )  # the harness never keys a unit "None"

    def test_the_dev_pool_must_be_listed_and_the_legitimate_sets_only_counted(self):
        assert sealed.MUST_BE_LISTED == ("DEVMAL",) and set(sealed.SETS) >= set(
            sealed.MUST_BE_LISTED
        )

    def test_the_command_refuses_with_status_2_when_a_dev_pool_unit_is_outside_the_list(
        self, tmp_path
    ):
        lever = tmp_path / "lp"
        lever.mkdir()
        (lever / "lever_pair.py").write_text(
            "class Harness:\n"
            "    @staticmethod\n"
            "    def units(name, which):\n"
            "        return [{'k': 'in1'}, {'k': 'out1'}] if name == 'DEVMAL' else [{'k': 'in1'}]\n",
            encoding="utf-8",
        )
        listed = tmp_path / "list.jsonl"
        listed.write_text(json.dumps({"file": "in1"}) + "\n", encoding="utf-8")
        runner = tmp_path / "run.py"
        runner.write_text(
            f"import sys\nsys.path.insert(0, {str(TOOLS)!r})\nimport sealed_assert\n"
            f"sealed_assert.sys.path[:0] = [{str(lever)!r}]\nsealed_assert.SealedAssert.main()\n",
            encoding="utf-8",
        )
        done = subprocess.run(
            [sys.executable, str(runner), str(listed)], capture_output=True, text=True, check=False
        )
        assert done.returncode == 2
        assert (
            "SET DEVMAL UNITS 2 IN THE NON SEALED LIST 1 NOT IN IT 1" in done.stdout
            and "REFUSED" in done.stdout
        )
        listed.write_text(
            json.dumps({"file": "in1"}) + "\n" + json.dumps({"file": "out1"}) + "\n",
            encoding="utf-8",
        )
        done = subprocess.run(
            [sys.executable, str(runner), str(listed)], capture_output=True, text=True, check=False
        )
        assert done.returncode == 0 and "NOT IN IT 0" in done.stdout


class TestTheListShape:
    def test_it_counts_rows_and_labels_fields_in_upper_case(self):
        count, names = schema.shape(['{"file": "a", "Odd-Name": 1}', '{"file": "b"}', ""])
        assert count == 2 and names == {"FILE": 2, "ODD": 1}

    def test_it_reads_only_the_first_200_rows_for_fields_but_counts_all(self):
        count, names = schema.shape(['{"file": "a"}'] * 250)
        assert count == 250 and names == {"FILE": 200}

    def test_a_row_that_is_not_an_object_has_no_fields(self):
        assert schema.shape(["[1, 2]"]) == (1, {})


class TestWhatTheRecorderKeepsOfAFinding:
    def test_a_finding_keeps_the_seven_things_the_census_reads_in_lower_case(self):
        assert rec.finding_entry(
            "SUSPECT.X.001", "HIGH", "MEDIUM", "suspicious", "a/b.js", 12, "capability"
        ) == [
            "SUSPECT.X.001",
            "high",
            "medium",
            "suspicious",
            "a/b.js",
            12,
            "capability",
        ]

    def test_a_missing_line_or_detector_is_kept_as_zero_and_empty(self):
        assert rec.finding_entry("R", "LOW", "LOW", "benign", "p", None, None)[5:] == [0, ""]

    def test_the_entry_survives_a_round_trip_through_json(self):
        entry = rec.finding_entry("R", "LOW", "LOW", "benign", "p", 3, "d")
        assert json.loads(json.dumps(entry)) == entry

    def test_the_shipped_limits_are_labelled_shipped_and_any_other_raised_with_both_values(self):
        assert rec.limits_id(1_000_000, 50) == "shipped"
        assert rec.limits_id(*rec.RAISED) == "raised-16777216-10000"
        assert rec.limits_id(1_000_000, 51) == "raised-1000000-51"
        assert rec.limits_id(1_000_001, 50) == "raised-1000001-50"
