"""The seal log: each look at a sealed or held set is one hash-chained line, the chain refuses any change after the fact, a set not
re-sealed in 90 days is overdue, and the gate scores a held or sealed set only with its look recorded."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from bench.cdi.gate import Gate
from bench.cdi.seal_log import SealLog, SealLogRefused
from bench.cdi.test_gate import BEN_CLEAN, MAL, GateKit

from support import ROOT

NOW = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)
SEED = ROOT / "bench" / "cdi" / "seal_seed.json"


class LogKit:
    @staticmethod
    def add(
        log: Path,
        kind: str,
        name: str = "held-a",
        at: str = "2026-12-01T00:00:00+00:00",
        ref: str = "run-1",
    ) -> dict:
        return SealLog.append(
            log, kind=kind, set_name=name, at=at, who="test", why="a test entry", ref=ref
        )

    @staticmethod
    def sealed(tmp_path: Path, at: str = "2026-12-01T00:00:00+00:00") -> Path:
        log = tmp_path / "seal-log.jsonl"
        LogKit.add(log, "seal", at=at, ref="seal-1")
        return log

    @staticmethod
    def lines(log: Path) -> list[str]:
        return log.read_text(encoding="utf-8").splitlines()


class TestTheChain:
    def test_entries_follow_each_other_and_the_chain_holds(self, tmp_path: Path) -> None:
        log = LogKit.sealed(tmp_path)
        LogKit.add(log, "look")
        LogKit.add(log, "look", ref="run-2")
        assert [e["n"] for e in SealLog.read(log)] == [1, 2, 3]
        assert SealLog.verify(log) == []

    def test_an_entry_changed_after_it_was_written_breaks_the_chain(self, tmp_path: Path) -> None:
        log = LogKit.sealed(tmp_path)
        LogKit.add(log, "look")
        lines = LogKit.lines(log)
        entry = json.loads(lines[1])
        entry["ref"] = "another-run"
        log.write_text("\n".join([lines[0], json.dumps(entry)]) + "\n", encoding="utf-8")
        assert any("changed after it was written" in p for p in SealLog.verify(log))

    def test_a_look_taken_out_of_the_middle_breaks_it_too(self, tmp_path: Path) -> None:
        log = LogKit.sealed(tmp_path)
        for run in ("run-1", "run-2", "run-3"):
            LogKit.add(log, "look", ref=run)
        lines = LogKit.lines(log)
        log.write_text("\n".join([lines[0], lines[1], lines[3]]) + "\n", encoding="utf-8")
        problems = SealLog.verify(log)
        assert any("does not follow" in p for p in problems) and any(
            "is numbered" in p for p in problems
        )

    def test_two_entries_swapped_break_it(self, tmp_path: Path) -> None:
        log = LogKit.sealed(tmp_path)
        LogKit.add(log, "look", ref="run-1")
        LogKit.add(log, "look", ref="run-2")
        lines = LogKit.lines(log)
        log.write_text("\n".join([lines[0], lines[2], lines[1]]) + "\n", encoding="utf-8")
        assert SealLog.verify(log)

    def test_nothing_is_added_to_a_log_whose_chain_is_broken(self, tmp_path: Path) -> None:
        log = LogKit.sealed(tmp_path)
        LogKit.add(log, "look")
        log.write_text(LogKit.lines(log)[1] + "\n", encoding="utf-8")
        with pytest.raises(SealLogRefused, match="chain is broken"):
            LogKit.add(log, "look", ref="run-9")

    def test_a_line_that_is_not_an_entry_is_refused_not_skipped(self, tmp_path: Path) -> None:
        log = LogKit.sealed(tmp_path)
        log.write_text(log.read_text(encoding="utf-8") + '{"set": "x"}\n', encoding="utf-8")
        assert any("not a seal log entry" in p for p in SealLog.verify(log))


class TestWhatAnEntryMayHold:
    @pytest.mark.parametrize(
        ("field", "value", "message"),
        [
            ("kind", "peek", "kind is one of"),
            ("set_name", "Held A", "short lower-case label"),
            ("why", "two\nlines", "one line"),
            ("ref", "x" * 161, "one line"),
            ("at", "2026-12-01T00:00:00", "UTC offset"),
        ],
    )
    def test_an_entry_that_is_not_a_label_a_line_and_a_dated_time_is_refused(
        self, tmp_path: Path, field: str, value: str, message: str
    ) -> None:
        entry = {
            "kind": "look",
            "set_name": "held-a",
            "at": "2026-12-01T00:00:00+00:00",
            "who": "t",
            "why": "w",
            "ref": "r",
        }
        entry[field] = value
        with pytest.raises(SealLogRefused, match=message):
            SealLog.append(tmp_path / "log.jsonl", **entry)


class TestLooksAndTheReSeal:
    def test_the_looks_at_a_set_are_counted_apart_from_another_set(self, tmp_path: Path) -> None:
        log = LogKit.sealed(tmp_path)
        LogKit.add(log, "look")
        LogKit.add(log, "look", ref="run-2")
        LogKit.add(log, "seal", name="held-b", ref="seal-b")
        LogKit.add(log, "look", name="held-b", ref="run-3")
        assert (SealLog.looks(log, "held-a"), SealLog.looks(log, "held-b")) == (2, 1)
        assert SealLog.looked_for(log, "held-a", "run-2") and not SealLog.looked_for(
            log, "held-b", "run-2"
        )

    def test_a_set_sealed_ninety_days_ago_is_not_overdue_and_a_day_later_it_is(
        self, tmp_path: Path
    ) -> None:
        log = LogKit.sealed(tmp_path, at=(NOW - timedelta(days=90)).isoformat())
        assert SealLog.overdue(log, NOW) == []
        assert SealLog.overdue(log, NOW + timedelta(days=1)) == ["held-a"]

    def test_a_reseal_starts_the_ninety_days_again(self, tmp_path: Path) -> None:
        log = LogKit.sealed(tmp_path, at="2026-06-01T00:00:00+00:00")
        assert SealLog.overdue(log, NOW) == ["held-a"]
        LogKit.add(log, "reseal", at="2026-12-01T00:00:00+00:00", ref="reseal-1")
        assert SealLog.overdue(log, NOW) == []

    def test_a_look_does_not_count_as_a_seal(self, tmp_path: Path) -> None:
        log = tmp_path / "log.jsonl"
        LogKit.add(log, "look", at="2026-12-08T00:00:00+00:00")
        assert SealLog.overdue(log, NOW) == ["held-a"]

    def test_the_status_says_the_looks_the_last_seal_and_whether_it_is_overdue(
        self, tmp_path: Path
    ) -> None:
        log = LogKit.sealed(tmp_path)
        LogKit.add(log, "look")
        assert SealLog.status(log, NOW) == {
            "held-a": {"looks": 1, "last_sealed": "2026-12-01T00:00:00+00:00", "overdue": False}
        }


class TestTheSeed:
    def test_the_reviewed_table_seeds_an_empty_log_and_the_chain_holds(
        self, tmp_path: Path
    ) -> None:
        log = tmp_path / "log.jsonl"
        assert SealLog.seed(log, SEED) == 15
        assert SealLog.verify(log) == []

    def test_it_holds_the_two_looks_the_document_records_and_no_other(self, tmp_path: Path) -> None:
        log = tmp_path / "log.jsonl"
        SealLog.seed(log, SEED)
        counts = {
            name: row["looks"] for name, row in SealLog.status(log, NOW).items() if row["looks"]
        }
        assert counts == {"npm-malware-held": 1, "npm-mcp-malicious-sealed": 1}

    def test_no_set_in_it_is_overdue_on_the_day_it_was_written(self, tmp_path: Path) -> None:
        log = tmp_path / "log.jsonl"
        SealLog.seed(log, SEED)
        assert SealLog.overdue(log, NOW) == []

    def test_the_sets_the_document_names_without_a_date_are_in_it_sealed_at_the_seed_date(
        self, tmp_path: Path
    ) -> None:
        log = tmp_path / "log.jsonl"
        SealLog.seed(log, SEED)
        status = SealLog.status(log, NOW)
        for name in ("pypi-half-b", "pypi-held-out", "g6-800", "skills-held-half"):
            assert status[name] == {
                "looks": 0,
                "last_sealed": "2026-12-09T00:00:00+00:00",
                "overdue": False,
            }

    def test_it_is_seeded_once_a_log_with_entries_is_refused(self, tmp_path: Path) -> None:
        log = LogKit.sealed(tmp_path)
        with pytest.raises(SealLogRefused, match="seeded once"):
            SealLog.seed(log, SEED)


class TestTheCommandLine:
    def test_look_records_status_reads_and_check_fails_on_an_overdue_set(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        log = str(LogKit.sealed(tmp_path, at="2026-01-01T00:00:00+00:00"))
        assert (
            SealLog.main(
                ["look", "--log", log, "--set", "held-a", "--who", "t", "--why", "w", "--ref", "r1"]
            )
            == 0
        )
        assert json.loads(capsys.readouterr().out)["n"] == 2
        assert SealLog.main(["check", "--log", log]) == 1
        assert json.loads(capsys.readouterr().out)["overdue"] == ["held-a"]

    def test_a_refused_entry_exits_two_and_says_why(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        log = str(tmp_path / "log.jsonl")
        assert (
            SealLog.main(
                [
                    "look",
                    "--log",
                    log,
                    "--set",
                    "Bad Name",
                    "--who",
                    "t",
                    "--why",
                    "w",
                    "--ref",
                    "r",
                ]
            )
            == 2
        )
        assert "short lower-case label" in json.loads(capsys.readouterr().out)["refused"]


class TestTheGateScoresAHeldSetOnlyWithItsLook:
    @staticmethod
    def run(tmp_path: Path, log: Path | None, run: str = "run-1", **extra) -> dict:
        spec = GateKit.spec(
            tmp_path, {"m1": (1, MAL, 1.0), "m2": (1, MAL, 1.0)}, BEN_CLEAN, **extra
        )
        spec["sets"][0].update(name="held-a", split="held")
        if log is not None:
            spec["seal_log"] = {"path": str(log), "run": run}
        spec["now"] = NOW.isoformat()
        return Gate.evaluate(spec)[1]

    def test_a_look_recorded_for_this_run_passes_and_the_look_count_is_stated(
        self, tmp_path: Path
    ) -> None:
        log = LogKit.sealed(tmp_path)
        LogKit.add(log, "look", ref="run-1")
        gate = self.run(tmp_path, log)["gates"]["sealed_looks"]
        assert gate["result"] == "pass" and "held-a 1" in gate["reason"]

    def test_a_held_set_scored_with_no_look_for_this_run_is_refused(self, tmp_path: Path) -> None:
        log = LogKit.sealed(tmp_path)
        LogKit.add(log, "look", ref="run-0")
        gate = self.run(tmp_path, log)["gates"]["sealed_looks"]
        assert gate["result"] == "fail" and "no look is recorded for run run-1" in gate["reason"]

    def test_a_held_set_scored_with_no_log_at_all_is_refused(self, tmp_path: Path) -> None:
        gate = self.run(tmp_path, None)["gates"]["sealed_looks"]
        assert gate["result"] == "fail" and "no seal log" in gate["reason"]

    def test_a_broken_chain_is_refused(self, tmp_path: Path) -> None:
        log = LogKit.sealed(tmp_path)
        LogKit.add(log, "look", ref="run-1")
        log.write_text(LogKit.lines(log)[1] + "\n", encoding="utf-8")
        gate = self.run(tmp_path, log)["gates"]["sealed_looks"]
        assert gate["result"] == "fail" and "chain is broken" in gate["reason"]

    def test_a_set_not_resealed_in_ninety_days_is_refused(self, tmp_path: Path) -> None:
        log = LogKit.sealed(tmp_path, at="2026-06-01T00:00:00+00:00")
        LogKit.add(log, "look", ref="run-1")
        gate = self.run(tmp_path, log)["gates"]["sealed_looks"]
        assert gate["result"] == "fail" and "not re-sealed within 90 days: held-a" in gate["reason"]

    def test_a_run_that_scores_no_held_or_sealed_set_needs_no_log(self, tmp_path: Path) -> None:
        spec = GateKit.spec(tmp_path, {"m1": (1, MAL, 1.0), "m2": (1, MAL, 1.0)}, BEN_CLEAN)
        assert Gate.evaluate(spec)[1]["gates"]["sealed_looks"]["result"] == "not_applicable"
