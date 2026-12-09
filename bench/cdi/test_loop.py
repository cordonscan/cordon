"""The loop's exactness: only units a pack's patterns match can change, and merging keeps the rest."""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from bench.cdi.discover import Discovery
from bench.cdi.loop import CdiLoop, PackMatch

SHARED = "run: send-marker --to collector.invalid --token placeholder-value"


class LoopKit:
    @staticmethod
    def unit(root: Path, name: str, text: str) -> None:
        path = root / name / ".github" / "workflows"
        path.mkdir(parents=True)
        (path / "ci.yml").write_text(text + "\n", encoding="utf-8")

    @staticmethod
    def pack(tmp_path: Path) -> Path:
        misses = []
        for i in range(3):
            LoopKit.unit(tmp_path / "m", f"m{i}", SHARED)
            misses.append(str(tmp_path / "m" / f"m{i}"))
        text, _ = Discovery.run(
            misses, [], min_support=3, max_rules=5, pack_id="cdi.t", reference="t", paths=[]
        )
        assert text is not None
        path = tmp_path / "rulepack-cdi-t.yaml"
        path.write_text(text, encoding="utf-8")
        return path


class TestTheLoop:
    def test_only_units_the_pack_matches_are_touched(self, tmp_path: Path) -> None:
        pack = LoopKit.pack(tmp_path)
        LoopKit.unit(tmp_path / "s", "hit", SHARED)
        LoopKit.unit(tmp_path / "s", "miss", "run: echo nothing to see in this step")
        assert PackMatch.units(pack, tmp_path / "s", ["hit", "miss"]) == ["hit"]

    def test_merging_replaces_the_rescanned_rows_and_keeps_the_rest(self, tmp_path: Path) -> None:
        off = tmp_path / "off.jsonl"
        off.write_text(
            "".join(json.dumps({"file": f, "exit": 0}) + "\n" for f in ("a", "b")), encoding="utf-8"
        )
        fresh = tmp_path / "fresh.jsonl"
        fresh.write_text(json.dumps({"file": "g/b", "exit": 1}) + "\n", encoding="utf-8")
        out = tmp_path / "on.jsonl"
        CdiLoop.merged(off, fresh, out, prefix="g/")
        rows = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
        assert rows == [{"file": "a", "exit": 0}, {"file": "b", "exit": 1}]

    def test_a_supplied_pack_skips_discovery_and_is_gated_the_same(self, tmp_path: Path) -> None:
        pack = LoopKit.pack(tmp_path)
        LoopKit.unit(tmp_path / "s", "quiet", "run: echo nothing to see in this step")
        off = tmp_path / "off.jsonl"
        off.write_text(
            json.dumps({"file": "quiet", "exit": 0, "seconds": 1.0}) + "\n", encoding="utf-8"
        )
        config = {
            "root": str(tmp_path / "s"),
            "tools": str(tmp_path / "no-tools"),
            "pack": str(pack),
            "pack_id": "cdi.t",
            "sets": [
                {
                    "name": "benign",
                    "kind": "benign",
                    "area": "actions",
                    "split": "work",
                    "off": str(off),
                }
            ],
        }
        result = CdiLoop.run(config, tmp_path / "work", None)
        report = json.loads(
            (tmp_path / "work" / "discovery_report.json").read_text(encoding="utf-8")
        )
        assert report["kind"] == "SuppliedPack"
        # No reach listing configured: the gate refuses a pack it cannot see the reach of.
        assert result["gates"]["reach"]["result"] == "fail"
        assert result["rescanned"] == {"benign": {"units": 1, "matched_and_rescanned": 0}}
        assert (tmp_path / "work" / "promotion_decision.json").is_file()

    def test_reach_counts_matches_in_every_listed_area(self, tmp_path: Path) -> None:
        pack = LoopKit.pack(tmp_path)
        LoopKit.unit(tmp_path / "r", "hit", SHARED)
        LoopKit.unit(tmp_path / "r", "quiet", "run: echo nothing to see in this step")
        listing = tmp_path / "npm.txt"
        listing.write_text("hit\nquiet\n", encoding="utf-8")
        reach = PackMatch.reach(
            pack, [{"area": "npm", "root": str(tmp_path / "r"), "listing": str(listing)}], 2
        )
        assert (reach["npm"]["units"], reach["npm"]["matched"], reach["npm"]["examples"]) == (
            2,
            1,
            ["hit"],
        )

    def test_a_rule_scoped_to_workflows_does_not_reach_other_files(self, tmp_path: Path) -> None:
        misses = []
        for i in range(3):
            LoopKit.unit(tmp_path / "m", f"m{i}", SHARED)
            misses.append(str(tmp_path / "m" / f"m{i}"))
        text, _ = Discovery.run(
            misses,
            [],
            min_support=3,
            max_rules=5,
            pack_id="cdi.t",
            reference="t",
            paths=["**/.github/workflows/*.yml"],
        )
        pack = tmp_path / "rulepack-cdi-t.yaml"
        pack.write_text(text or "", encoding="utf-8")
        (tmp_path / "r" / "readme").mkdir(parents=True)
        (tmp_path / "r" / "readme" / "README.md").write_text(SHARED + "\n", encoding="utf-8")
        LoopKit.unit(tmp_path / "r", "wf", SHARED)
        assert PackMatch.units(pack, tmp_path / "r", ["readme", "wf"]) == ["wf"]


NOW = "2026-12-08T12:00:00+00:00"


class StagedKit:
    """A candidate run through `CdiLoop.run`, the loop's real entry point, with what each stage is given."""

    @staticmethod
    def drill(tmp_path: Path, *, days_ago: int = 1, applied: float = 120.0) -> str:
        at = datetime.fromisoformat(NOW) - timedelta(days=days_ago)
        path = tmp_path / "drill.json"
        path.write_text(
            json.dumps({"at": at.isoformat(), "applied_seconds": applied}), encoding="utf-8"
        )
        return str(path)

    @staticmethod
    def run(
        tmp_path: Path,
        *,
        matching: int = 0,
        listed: int | None = 1000,
        drill: str | None = None,
        misses: bool = True,
        quoted: bool = False,
        **stage_rates: dict[str, int],
    ) -> tuple[dict, dict]:
        pack = LoopKit.pack(tmp_path)
        miss_units = [str(tmp_path / "m" / f"m{i}") for i in range(3)]
        if quoted:
            # a pack whose catch is a quoted literal: the same literal spelled with escapes is not caught
            text = pack.read_text(encoding="utf-8")
            text = re.sub(
                r"- 'run:.*'\n    tests", "- '\"collector\\\\.invalid\"'\n    tests", text
            )
            text = text.replace(
                "- 'run: send-marker --to collector.invalid --token placeholder-value'",
                "- 'x = \"collector.invalid\"'",
            )
            pack.write_text(text, encoding="utf-8")
            miss_units = []
            for i in range(3):
                LoopKit.unit(tmp_path / "q", f"q{i}", 'host = "collector.invalid"')
                miss_units.append(str(tmp_path / "q" / f"q{i}"))
        LoopKit.unit(tmp_path / "s", "quiet", "run: echo nothing to see in this step")
        off = tmp_path / "off.jsonl"
        off.write_text(
            json.dumps({"file": "quiet", "exit": 0, "seconds": 1.0}) + "\n", encoding="utf-8"
        )
        config: dict = {
            "root": str(tmp_path / "s"),
            "tools": str(tmp_path / "no-tools"),
            "pack": str(pack),
            "pack_id": "cdi.t",
            "now": NOW,
            "sets": [
                {
                    "name": "benign",
                    "kind": "benign",
                    "area": "actions",
                    "split": "work",
                    "off": str(off),
                }
            ],
            **stage_rates,
        }
        if misses:
            listing_of_misses = tmp_path / "misses.txt"
            listing_of_misses.write_text("\n".join(miss_units) + "\n", encoding="utf-8")
            config["misses"] = str(listing_of_misses)
        if listed is not None:
            names = []
            for i in range(listed):
                name = f"u{i}"
                LoopKit.unit(
                    tmp_path / "r", name, SHARED if i < matching else "run: echo quiet step"
                )
                names.append(name)
            listing = tmp_path / "actions.txt"
            listing.write_text("\n".join(names) + "\n", encoding="utf-8")
            config["reach"] = [
                {"area": "actions", "root": str(tmp_path / "r"), "listing": str(listing)}
            ]
        if drill is not None:
            config["drill"] = drill
        result = CdiLoop.run(config, tmp_path / "work", None)
        run = json.loads((tmp_path / "work" / "evaluation_run.json").read_text(encoding="utf-8"))
        return result, run["metrics"]["stages"]


class TestACandidateRunThroughTheLoopIsStoppedAtEachStage:
    def test_a_pack_that_matches_many_benign_units_is_stopped_at_the_pretest(
        self, tmp_path: Path
    ) -> None:
        result, stages = StagedKit.run(tmp_path, matching=40, drill=StagedKit.drill(tmp_path))
        assert stages["stopped_at"] == "pretest" and stages["passed"] == []
        assert result["gates"]["stages"]["result"] == "fail"
        assert result["outcome"] == "reject"

    def test_a_pack_the_gate_refuses_is_stopped_at_the_gate(self, tmp_path: Path) -> None:
        result, stages = StagedKit.run(tmp_path, listed=None, drill=StagedKit.drill(tmp_path))
        assert stages["stopped_at"] == "gate"
        assert "reach" in stages["reason"]
        assert result["outcome"] == "reject"

    def test_a_pack_that_blocks_too_much_in_shadow_is_stopped_there(self, tmp_path: Path) -> None:
        result, stages = StagedKit.run(
            tmp_path, drill=StagedKit.drill(tmp_path), shadow={"blocked": 50, "units": 1000}
        )
        assert (stages["stopped_at"], stages["passed"]) == ("shadow", ["pretest", "gate"])
        assert result["outcome"] == "reject"

    def test_a_pack_the_devices_would_roll_back_is_stopped_at_the_rollback(
        self, tmp_path: Path
    ) -> None:
        result, stages = StagedKit.run(
            tmp_path,
            drill=StagedKit.drill(tmp_path),
            shadow={"blocked": 2, "units": 1000},
            rollback={"blocked": 30, "units": 1000},
        )
        assert (stages["stopped_at"], stages["passed"]) == (
            "rollback",
            ["pretest", "gate", "shadow"],
        )
        assert result["outcome"] == "reject"

    def test_a_pack_with_no_drill_on_record_is_stopped_at_the_drill(self, tmp_path: Path) -> None:
        result, stages = StagedKit.run(tmp_path)
        assert (stages["stopped_at"], stages["passed"]) == ("drill", ["pretest", "gate"])
        assert "no kill-switch drill" in stages["reason"]
        assert result["outcome"] == "reject"

    def test_a_pack_with_a_stale_drill_is_stopped_at_the_drill(self, tmp_path: Path) -> None:
        _, stages = StagedKit.run(tmp_path, drill=StagedKit.drill(tmp_path, days_ago=90))
        assert stages["stopped_at"] == "drill" and "days old" in stages["reason"]

    def test_a_pack_with_a_slow_drill_is_stopped_at_the_drill(self, tmp_path: Path) -> None:
        _, stages = StagedKit.run(tmp_path, drill=StagedKit.drill(tmp_path, applied=7200))
        assert stages["stopped_at"] == "drill" and "took" in stages["reason"]

    def test_a_clean_pack_with_a_fresh_fast_drill_passes_every_stage_and_is_handed_off(
        self, tmp_path: Path
    ) -> None:
        result, stages = StagedKit.run(
            tmp_path,
            drill=StagedKit.drill(tmp_path),
            shadow={"blocked": 2, "units": 1000},
            rollback={"blocked": 1, "units": 1000},
        )
        assert stages["stopped_at"] is None
        assert stages["passed"] == ["pretest", "gate", "shadow", "rollback", "drill"]
        assert result["gates"]["stages"]["result"] == "pass"
        assert result["gates"]["adversarial"]["result"] == "pass"
        assert result["outcome"] == "shadow"
        assert (tmp_path / "work" / "promotion" / "decision.json").is_file()


class TestTheAdversarialGateIsInTheLoop:
    """SI-G5: `CdiLoop.run` rewrites the texts a pack was made from, in memory, and rejects a pack that loses its catch."""

    def test_a_pack_whose_quoted_literal_a_re_encoding_hides_is_rejected(
        self, tmp_path: Path
    ) -> None:
        result, _ = StagedKit.run(tmp_path, quoted=True, drill=StagedKit.drill(tmp_path))
        gate = result["gates"]["adversarial"]
        assert gate["result"] == "fail" and "reencode" in gate["reason"]
        assert result["outcome"] == "reject"

    def test_a_pack_given_no_miss_text_to_rewrite_is_rejected(self, tmp_path: Path) -> None:
        result, _ = StagedKit.run(tmp_path, misses=False, drill=StagedKit.drill(tmp_path))
        gate = result["gates"]["adversarial"]
        assert gate["result"] == "fail" and "no miss units" in gate["reason"]
        assert result["outcome"] == "reject"

    def test_a_pack_that_keeps_its_catch_under_every_transform_passes(self, tmp_path: Path) -> None:
        result, _ = StagedKit.run(tmp_path, drill=StagedKit.drill(tmp_path))
        assert result["gates"]["adversarial"]["result"] == "pass"
        assert "3 texts" in result["gates"]["adversarial"]["reason"]

    def test_nothing_is_written_to_the_miss_units(self, tmp_path: Path) -> None:
        StagedKit.run(tmp_path, drill=StagedKit.drill(tmp_path))
        files = [p for p in (tmp_path / "m").rglob("*") if p.is_file()]
        assert len(files) == 3
        assert {p.read_text(encoding="utf-8") for p in files} == {SHARED + "\n"}


class TimedKit:
    """A paired rescan through `CdiLoop.run` with a stand-in for the rescan tool whose scan times the test sets."""

    TOOL = (
        "import json, os, sys\n"
        "listing, out = sys.argv[1], sys.argv[2]\n"
        "side = 'CANDIDATE' if 'EXTRA_RULES' in os.environ else 'BASE'\n"
        "seconds = float(os.environ[side + '_SECONDS'])\n"
        "rows = [{'file': u, 'exit': 0, 'seconds': seconds, 'content_complete': True, 'findings': []}\n"
        "        for u in open(listing).read().split()]\n"
        "open(out, 'w').write(''.join(json.dumps(r) + '\\n' for r in rows))\n"
    )

    @staticmethod
    def run(
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        base: float,
        candidate: float,
        *,
        stated_load: bool = True,
    ) -> dict:
        monkeypatch.setenv("BASE_SECONDS", str(base))
        monkeypatch.setenv("CANDIDATE_SECONDS", str(candidate))
        pack = LoopKit.pack(tmp_path)
        LoopKit.unit(tmp_path / "s", "hit", SHARED)
        (tmp_path / "tools").mkdir()
        (tmp_path / "tools" / "rescan_sample.py").write_text(TimedKit.TOOL, encoding="utf-8")
        off = tmp_path / "off.jsonl"
        off.write_text(
            json.dumps({"file": "hit", "exit": 0, "seconds": 1.0}) + "\n", encoding="utf-8"
        )
        config: dict = {
            "root": str(tmp_path / "s"),
            "tools": str(tmp_path / "tools"),
            "pack": str(pack),
            "pack_id": "cdi.t",
            "workers": 2,
            "timeout_seconds": 300,
            "sets": [
                {
                    "name": "benign",
                    "kind": "benign",
                    "area": "actions",
                    "split": "work",
                    "off": str(off),
                }
            ],
        }
        if stated_load:
            config.update({"memory_mib": 4096, "cpu_limit": 2})
        return CdiLoop.run(config, tmp_path / "work", None)


class TestTheScanTimeIsInTheLoop:
    """LL-103: `CdiLoop.run` times the paired rescan from the scans themselves, at equal load, and gates the ratio of the sums."""

    def test_a_candidate_that_makes_scans_twice_as_slow_fails_the_timing_gate(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        result = TimedKit.run(tmp_path, monkeypatch, 1.0, 2.0)
        gate = result["gates"]["timing"]
        assert gate["result"] == "fail" and "2.00 times as long" in gate["reason"]
        assert result["outcome"] == "reject"

    def test_a_candidate_as_fast_as_the_base_passes_it(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        gate = TimedKit.run(tmp_path, monkeypatch, 1.0, 1.0)["gates"]["timing"]
        assert gate["result"] == "pass" and "1.00" in gate["reason"]

    def test_a_candidate_inside_the_allowed_ratio_passes_it(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert TimedKit.run(tmp_path, monkeypatch, 1.0, 1.05)["gates"]["timing"]["result"] == "pass"

    def test_a_run_that_does_not_state_its_load_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        gate = TimedKit.run(tmp_path, monkeypatch, 1.0, 1.0, stated_load=False)["gates"]["timing"]
        assert gate["result"] == "fail" and "equal load" in gate["reason"]

    def test_a_candidate_that_times_a_unit_out_fails_it(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        gate = TimedKit.run(tmp_path, monkeypatch, 1.0, 400.0)["gates"]["timing"]
        assert gate["result"] == "fail" and "hit the timeout" in gate["reason"]

    def test_a_scan_time_that_is_not_a_positive_number_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        gate = TimedKit.run(tmp_path, monkeypatch, 0.0, 1.0)["gates"]["timing"]
        assert gate["result"] == "fail" and "positive" in gate["reason"]
