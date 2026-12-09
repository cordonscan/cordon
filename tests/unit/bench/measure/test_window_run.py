"""The window driver reads a captured window's units, prints the recall counts of the window report, and prints counts only."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from support import ROOT as REPO

sys.path.insert(0, str(REPO))

from bench.cdi.window import RescoreRefused
from bench.cdi.window_run import WindowRun

NAMES = {"unit-secret-name", "ClassSecretName", "family-secret"}


class Units:
    @staticmethod
    def row(unit: str, by: list[str], caught: str, **more: Any) -> dict[str, Any]:
        return {"unit": unit, "labelled_by": by, "caught_by": caught, **more}

    @staticmethod
    def window() -> list[dict[str, Any]]:
        return [
            Units.row(
                "unit-secret-name",
                ["upstream"],
                "content_human",
                attack_class="ClassSecretName",
                first_of_family=True,
            ),
            Units.row(
                "b",
                ["readers"],
                "content_learned",
                attack_class="ClassSecretName",
                first_of_family=False,
                label_delay_days=2,
                caught_without_machine=False,
                hours_to_catch=5,
                watched_hours=100,
            ),
            Units.row("c", ["upstream"], "advisory", attack_class="other", watched_hours=30),
            Units.row("d", ["upstream"], "none", attack_class="other", watched_hours=200),
            Units.row("e", ["teacher"], "none"),
            Units.row("f", ["teacher"], "content_human"),
            Units.row("g", [], "none"),
        ]

    @staticmethod
    def write(path: Path, rows: list[dict[str, Any]]) -> Path:
        path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        return path

    @staticmethod
    def measure(rows: list[dict[str, Any]] | None = None, **more: Any) -> dict[str, Any]:
        units = WindowRun.read(str(Units.write(Path(more.pop("where")), rows or Units.window())))
        return WindowRun.measure(
            units,
            head="abc1234",
            facts_version="f1",
            ecosystem="npm",
            starts_on="2026-11-01",
            ends_on="2026-11-07",
            **more,
        )


class TestTheCounts:
    def test_the_denominator_is_the_confirmed_units_and_the_teacher_only_ones_are_counted_apart(
        self, tmp_path: Path
    ) -> None:
        record = Units.measure(where=tmp_path / "w.jsonl")
        assert record["units"] == 7 and record["denominator"] == 4
        assert record["teacher_only"] == {"excluded": 2, "already_blocked": 1, "new_learning": 1}
        assert record["unlabelled_unknown"] == 1

    def test_content_recall_and_advisory_catches_stand_apart_and_the_machine_share_excludes_advisories(
        self, tmp_path: Path
    ) -> None:
        record = Units.measure(where=tmp_path / "w.jsonl")
        assert (record["content_recall"]["k"], record["content_recall"]["n"]) == (2, 4)
        assert (record["advisory_catches"]["k"], record["advisory_catches"]["n"]) == (1, 4)
        assert (record["machine_share"]["k"], record["machine_share"]["n"]) == (1, 2)
        assert record["advisory_counts_as_learning"] is False

    def test_the_first_of_a_family_is_apart_from_its_siblings(self, tmp_path: Path) -> None:
        record = Units.measure(where=tmp_path / "w.jsonl")
        assert (record["first_of_family_recall"]["k"], record["first_of_family_recall"]["n"]) == (
            1,
            1,
        )
        assert (record["sibling_recall"]["k"], record["sibling_recall"]["n"]) == (1, 1)
        assert record["family_position_unknown"] == 2

    def test_a_class_the_training_set_lacks_is_counted_as_new(self, tmp_path: Path) -> None:
        record = Units.measure(where=tmp_path / "w.jsonl", train_classes=frozenset({"other"}))
        assert record["classes"] == 2 and record["new_classes"] == 1

    def test_with_no_training_classes_nothing_is_flagged(self, tmp_path: Path) -> None:
        assert Units.measure(where=tmp_path / "w.jsonl")["new_classes"] == 0

    def test_an_empty_window_has_no_recall_not_a_zero(self, tmp_path: Path) -> None:
        record = Units.measure([Units.row("e", ["teacher"], "none")], where=tmp_path / "w.jsonl")
        assert record["denominator"] == 0 and record["content_recall"] is None

    def test_the_label_delay_and_the_never_captured_share_are_recorded(
        self, tmp_path: Path
    ) -> None:
        record = Units.measure(where=tmp_path / "w.jsonl", never_captured=3)
        assert record["label_delay_n"] == 1 and record["label_delay_median_days"] == 2
        assert record["never_captured"] == 3 and record["never_captured_share"] == pytest.approx(
            0.3
        )

    def test_the_directory_of_files_is_read_in_name_order(self, tmp_path: Path) -> None:
        rows = Units.window()
        Units.write(tmp_path / "b.jsonl", rows[3:])
        Units.write(tmp_path / "a.jsonl", rows[:3])
        assert [u.unit for u in WindowRun.read(str(tmp_path))] == [r["unit"] for r in rows]


class TestAFrozenWindow:
    def test_the_same_head_and_facts_score_it_again(self, tmp_path: Path) -> None:
        first = Units.measure(where=tmp_path / "w.jsonl")
        again = Units.measure(where=tmp_path / "w.jsonl", frozen=first["frozen"])
        assert again["frozen"] == first["frozen"]

    def test_a_later_head_is_refused(self, tmp_path: Path) -> None:
        first = Units.measure(where=tmp_path / "w.jsonl")
        units = WindowRun.read(str(tmp_path / "w.jsonl"))
        with pytest.raises(RescoreRefused):
            WindowRun.measure(
                units,
                head="later",
                facts_version="f1",
                ecosystem="npm",
                starts_on="a",
                ends_on="b",
                frozen=first["frozen"],
            )


class TestWhatLeavesTheProcess:
    def test_only_counts_are_printed_and_written(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        Units.write(tmp_path / "w.jsonl", Units.window())
        code = WindowRun.main(
            [
                "--units",
                str(tmp_path / "w.jsonl"),
                "--out",
                str(tmp_path / "o"),
                "--head",
                "abc1234",
                "--facts-version",
                "f1",
                "--ecosystem",
                "npm",
                "--starts-on",
                "2026-11-01",
                "--ends-on",
                "2026-11-07",
            ]
        )
        printed = capsys.readouterr().out
        written = (tmp_path / "o" / "window_run.json").read_text(encoding="utf-8")
        assert code == 0
        assert not any(name in printed or name in written for name in NAMES)
        assert json.loads(printed)["denominator"] == 4

    def test_a_later_head_prints_a_refusal_and_exits_two(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        Units.write(tmp_path / "w.jsonl", Units.window())
        args = [
            "--units",
            str(tmp_path / "w.jsonl"),
            "--out",
            str(tmp_path / "o"),
            "--facts-version",
            "f1",
            "--ecosystem",
            "npm",
            "--starts-on",
            "a",
            "--ends-on",
            "b",
        ]
        assert WindowRun.main([*args, "--head", "one"]) == 0
        capsys.readouterr()
        code = WindowRun.main(
            [*args, "--head", "two", "--frozen", str(tmp_path / "o" / "window_run.json")]
        )
        assert code == 2 and json.loads(capsys.readouterr().out) == {
            "kind": "WindowRun",
            "refused": "rescore",
        }


class TestTheRecordABackendReads:
    """LL-95: the record names its ecosystem and carries a digest of itself, so a reader can file it and check it, and the time to
    catch has its 90th percentile beside the median."""

    def test_it_names_its_ecosystem_and_its_schema_version(self, tmp_path: Path) -> None:
        record = Units.measure(where=tmp_path / "w.jsonl")
        assert (record["ecosystem"], record["schema_version"], record["kind"]) == (
            "npm",
            "1.0.0",
            "WindowRun",
        )

    def test_its_digest_is_the_digest_of_the_rest_of_it(self, tmp_path: Path) -> None:
        record = Units.measure(where=tmp_path / "w.jsonl")
        assert (
            record["record_digest"] == WindowRun.digest(record)
            and len(record["record_digest"]) == 64
        )

    def test_a_changed_figure_no_longer_matches_its_digest(self, tmp_path: Path) -> None:
        record = Units.measure(where=tmp_path / "w.jsonl")
        record["units"] += 1
        assert record["record_digest"] != WindowRun.digest(record)

    def test_the_90th_percentile_is_where_nine_in_ten_are_caught_and_none_when_they_are_not(
        self,
    ) -> None:
        from bench.cdi.window import TimeToCatch, WindowUnit

        def unit(name: str, caught: float | None) -> WindowUnit:
            return WindowUnit(
                name,
                frozenset({"upstream"}),
                "content_human",
                hours_to_catch=caught,
                watched_hours=100.0,
            )

        every_hour = [unit(f"u{n}", float(n)) for n in range(1, 11)]
        assert (
            TimeToCatch.quantile(every_hour, 0.5) == 5.0
            and TimeToCatch.quantile(every_hour, 0.9) == 9.0
        )
        half_missing = [unit(f"c{n}", float(n)) for n in range(1, 6)] + [
            unit(f"x{n}", None) for n in range(5)
        ]
        assert TimeToCatch.quantile(half_missing, 0.9) is None

    SEED = "11" * 32

    def signed(self, tmp_path: Path) -> dict[str, Any]:
        # Signing is done where the loop publishes, which has the pinned `cryptography`; a runner without it (a Python
        # the wheel is not built for yet) skips the signed cases, and the unsigned ones still run.
        pytest.importorskip("cryptography")
        Units.write(tmp_path / "w.jsonl", Units.window())
        (tmp_path / "key").write_text(self.SEED, encoding="utf-8")
        code = WindowRun.main(
            [
                "--units",
                str(tmp_path / "w.jsonl"),
                "--out",
                str(tmp_path / "o"),
                "--head",
                "abc1234",
                "--facts-version",
                "f1",
                "--ecosystem",
                "npm",
                "--starts-on",
                "2026-11-01",
                "--ends-on",
                "2026-11-07",
                "--sign-key",
                str(tmp_path / "key"),
            ]
        )
        assert code == 0
        return json.loads((tmp_path / "o" / "window_run.json").read_text(encoding="utf-8"))

    def test_signed_with_a_key_it_is_a_gate_decisions_signature_over_the_record(
        self, tmp_path: Path
    ) -> None:
        from bench.cdi.gate import Gate

        record = self.signed(tmp_path)
        assert Gate.trusted_decision(record, [record["signature"]["public"]])
        assert not Gate.trusted_decision(record, ["00" * 32])

    def test_the_signature_is_not_part_of_the_digest_it_covers(self, tmp_path: Path) -> None:
        record = self.signed(tmp_path)
        assert record["record_digest"] == WindowRun.digest(record)

    def test_a_signed_record_that_was_changed_no_longer_verifies(self, tmp_path: Path) -> None:
        from bench.cdi.gate import Gate

        record = self.signed(tmp_path)
        record["units"] += 1
        assert not Gate.trusted_decision(record, [record["signature"]["public"]])

    def test_without_a_key_the_record_carries_no_signature(self, tmp_path: Path) -> None:
        assert "signature" not in Units.measure(where=tmp_path / "w.jsonl")

    def test_the_record_carries_it(self, tmp_path: Path) -> None:
        record = Units.measure(where=tmp_path / "w.jsonl")
        assert "p90_hours_to_catch" in record


class TestTheMachineShareAndTheTimeToCatch:
    def test_a_learned_catch_counts_as_machine_made_only_when_the_human_rules_alone_miss_it(
        self, tmp_path: Path
    ) -> None:
        rows = [
            Units.row("a", ["upstream"], "content_learned", caught_without_machine=False),
            Units.row("b", ["upstream"], "content_learned", caught_without_machine=True),
            Units.row("c", ["upstream"], "content_learned"),
            Units.row("d", ["upstream"], "content_human"),
        ]
        record = Units.measure(rows, where=tmp_path / "w.jsonl")
        assert (record["machine_share"]["k"], record["machine_share"]["n"]) == (1, 4)
        assert record["machine_share_unmeasured"] == 1

    def test_the_catches_within_a_day_and_a_week_are_counted_among_the_units_watched_that_long(
        self, tmp_path: Path
    ) -> None:
        record = Units.measure(where=tmp_path / "w.jsonl")
        assert record["watched"] == 3
        assert (record["within_24h"]["k"], record["within_24h"]["n"]) == (1, 3)
        assert (record["within_7d"]["k"], record["within_7d"]["n"]) == (1, 2)
        assert (
            record["uncaught_at_end_of_watch"]["k"],
            record["uncaught_at_end_of_watch"]["n"],
        ) == (2, 3)


class TestTheRecallAgainstEachVersionsBaseline:
    """LL-102: `window_run --releases` tells the recall on the first malicious version of each package and on the later ones apart, each against its
    last established-clean version, and counts the versions with no such baseline on their own."""

    PACKAGE = "package-secret-name"

    @staticmethod
    def release(
        package: str, order: int, label: str, *, established: bool = False, caught: bool = False
    ) -> dict[str, Any]:
        return {
            "package": package,
            "version": f"{order}.0.0",
            "order": order,
            "label": label,
            "established": established,
            "caught": caught,
        }

    @staticmethod
    def run(
        tmp_path: Path, releases: list[dict[str, Any]] | None, capsys: pytest.CaptureFixture[str]
    ) -> tuple[dict[str, Any], str]:
        Units.write(tmp_path / "w.jsonl", Units.window())
        args = [
            "--units",
            str(tmp_path / "w.jsonl"),
            "--out",
            str(tmp_path / "o"),
            "--head",
            "abc1234",
            "--facts-version",
            "f1",
            "--ecosystem",
            "npm",
            "--starts-on",
            "2026-11-01",
            "--ends-on",
            "2026-11-07",
        ]
        if releases is not None:
            Units.write(tmp_path / "r.jsonl", releases)
            args += ["--releases", str(tmp_path / "r.jsonl")]
        assert WindowRun.main(args) == 0
        printed = capsys.readouterr().out
        return json.loads((tmp_path / "o" / "window_run.json").read_text(encoding="utf-8")), printed

    def test_the_first_malicious_version_and_the_later_ones_are_told_apart(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        rows = [
            self.release(self.PACKAGE, 1, "clean", established=True),
            self.release(self.PACKAGE, 2, "malicious", caught=True),
            self.release(self.PACKAGE, 3, "malicious", caught=False),
            self.release(self.PACKAGE, 4, "malicious", caught=True),
        ]
        record, _ = self.run(tmp_path, rows, capsys)
        told = record["release_recall"]
        assert (told["first_malicious"]["k"], told["first_malicious"]["n"]) == (1, 1)
        assert (told["later_malicious"]["k"], told["later_malicious"]["n"]) == (1, 2)
        assert told["without_baseline"] == 0

    def test_a_package_with_no_established_clean_version_has_its_malicious_ones_counted_apart(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        rows = [
            self.release("orphan", 1, "clean", established=False),
            self.release("orphan", 2, "malicious", caught=True),
        ]
        told = self.run(tmp_path, rows, capsys)[0]["release_recall"]
        assert told["without_baseline"] == 1
        assert told["first_malicious"] is None and told["later_malicious"] is None

    def test_without_releases_the_record_says_none_were_given(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert self.run(tmp_path, None, capsys)[0]["release_recall"] is None

    def test_no_package_name_is_printed_or_written(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        rows = [
            self.release(self.PACKAGE, 1, "clean", established=True),
            self.release(self.PACKAGE, 2, "malicious"),
        ]
        record, printed = self.run(tmp_path, rows, capsys)
        assert self.PACKAGE not in printed and self.PACKAGE not in json.dumps(record)

    def test_a_label_that_is_not_one_of_the_three_is_refused(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with pytest.raises(ValueError, match="a label is one of"):
            self.run(tmp_path, [self.release(self.PACKAGE, 1, "probably fine")], capsys)
