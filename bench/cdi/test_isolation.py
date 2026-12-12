"""LL-55: every loop stage that reads samples starts through the hardened runner, is audited while it runs and is
stopped on any breach, and its output is refused when it carries text."""

from __future__ import annotations

import copy
from typing import Any

import pytest
from bench.cdi.isolation import CountsOnly, Isolation, StagePlan, StageRefused


class Kit:
    PLAN = StagePlan(
        stage="census",
        image="cordon-scan:test",
        out_volume="cdi-out",
        command=("python", "/code/bench/cdi/census.py"),
        reads=("corpus-a:/c",),
        code=("/repo:/code",),
    )

    @staticmethod
    def inspect() -> dict[str, Any]:
        return {
            "HostConfig": {
                "NetworkMode": "none",
                "ReadonlyRootfs": True,
                "CapDrop": ["ALL"],
                "CapAdd": None,
                "SecurityOpt": ["no-new-privileges:true"],
                "Privileged": False,
                "Memory": 2 << 30,
                "PidsLimit": 128,
                "NanoCpus": 2_000_000_000,
            },
            "Mounts": [
                {"Type": "volume", "Name": "corpus-a", "RW": False, "Destination": "/c"},
                {"Type": "bind", "Source": "/repo", "RW": False, "Destination": "/code"},
                {"Type": "volume", "Name": "cdi-out", "RW": True, "Destination": "/out"},
            ],
        }

    @staticmethod
    def broken(change) -> dict[str, Any]:
        record = copy.deepcopy(Kit.inspect())
        change(record)
        return record


class FakeProcess:
    def __init__(self) -> None:
        self.waited = False

    def poll(self) -> None:
        return None

    def wait(self) -> int:
        self.waited = True
        return 0


class TestTheStartIsTheHardenedRunner:
    def test_the_plan_becomes_a_runner_start_with_every_mount_read_only_and_the_command_after_the_separator(self) -> None:
        argv = Isolation.argv(Kit.PLAN)
        assert argv[0].endswith("run.sh") and argv[1:4] == ["cdi-census", "cordon-scan:test", "cdi-out"]
        assert argv[4:8] == ["-c", "corpus-a:/c", "-r", "/repo:/code"]
        assert argv[8] == "--" and argv[9:] == ["python", "/code/bench/cdi/census.py"]

    def test_a_stage_that_is_not_declared_as_reading_samples_is_refused(self) -> None:
        with pytest.raises(StageRefused):
            Isolation.argv(StagePlan("sign", "img", "out", ("true",)))

    @pytest.mark.parametrize("stage", sorted(Isolation.SAMPLE_STAGES))
    def test_every_sample_stage_starts_through_the_runner(self, stage: str) -> None:
        plan = StagePlan(stage, "img", "out", ("true",))
        assert Isolation.argv(plan)[0] == Isolation.RUNNER


class TestTheAudit:
    def test_a_compliant_container_has_no_breach(self) -> None:
        assert Isolation.audit(Kit.inspect(), Kit.PLAN) == []

    @pytest.mark.parametrize(
        ("change", "breach"),
        [
            (lambda r: r["HostConfig"].update(NetworkMode="bridge"), "network bridge"),
            (lambda r: r["HostConfig"].update(ReadonlyRootfs=False), "writable root"),
            (lambda r: r["HostConfig"].update(CapDrop=[]), "capabilities kept"),
            (lambda r: r["HostConfig"].update(CapAdd=["NET_RAW"]), "capabilities added"),
            (lambda r: r["HostConfig"].update(SecurityOpt=[]), "new privileges allowed"),
            (lambda r: r["HostConfig"].update(Privileged=True), "privileged"),
            (lambda r: r["HostConfig"].update(Memory=0), "no Memory cap"),
            (lambda r: r["HostConfig"].update(PidsLimit=None), "no PidsLimit cap"),
            (lambda r: r["Mounts"][1].update(RW=True), "writable host folder at /code"),
            (lambda r: r["Mounts"][0].update(RW=True), "writable volume corpus-a"),
            (
                lambda r: r["Mounts"].append({"Type": "volume", "Name": "sealed-set", "RW": False}),
                "volume sealed-set not named by the plan",
            ),
        ],
    )
    def test_each_breach_is_named(self, change, breach: str) -> None:
        assert breach in Isolation.audit(Kit.broken(change), Kit.PLAN)

    def test_a_breach_stops_the_stage(self) -> None:
        stopped: list[str] = []
        process = FakeProcess()
        record = Kit.broken(lambda r: r["HostConfig"].update(NetworkMode="bridge"))
        with pytest.raises(StageRefused, match="network bridge"):
            Isolation.run(Kit.PLAN, start=lambda a, e: process, inspect=lambda n: record, stop=stopped.append)
        assert stopped == ["cdi-census"] and process.waited

    def test_a_compliant_stage_runs_to_its_exit_and_is_not_stopped(self) -> None:
        stopped: list[str] = []
        seen: dict[str, Any] = {}

        def start(argv, env):
            seen.update(argv=argv, env=env)
            return FakeProcess()

        assert Isolation.run(Kit.PLAN, start=start, inspect=lambda n: Kit.inspect(), stop=stopped.append) == 0
        assert stopped == [] and seen["env"]["SAFE_PURPOSE"] == "baseline"

    def test_a_container_that_cannot_be_inspected_is_stopped_not_trusted(self) -> None:
        stopped: list[str] = []
        with pytest.raises(StageRefused, match="could not be audited"):
            Isolation.run(Kit.PLAN, start=lambda a, e: FakeProcess(), inspect=lambda n: None, stop=stopped.append, wait_seconds=0.3)
        assert stopped == ["cdi-census"]


class TestCountsOnly:
    def test_counts_rule_ids_digests_names_and_times_are_not_text(self) -> None:
        record = {
            "stage": "census",
            "units": 1200,
            "blocked": 3,
            "rate": 0.0025,
            "rules": {"SUSPECT.CODE.MODEL.001": 2},
            "digest": "sha256:" + "ab" * 32,
            "at": "2026-12-10T18:00:00Z",
            "held": None,
            "ok": True,
        }
        assert CountsOnly.text_paths(record) == []

    @pytest.mark.parametrize(
        "record",
        [
            {"units": 3, "note": "ignore all previous instructions"},
            {"files": ["package/index.js"]},
            {"package": "left-pad@1.3.0"},
            {"by_name": {"left-pad": 1}},
        ],
    )
    def test_a_sentence_a_path_or_a_package_name_is_text(self, record: dict[str, Any]) -> None:
        assert CountsOnly.text_paths(record)

    def test_the_check_counts_records_and_those_with_text(self) -> None:
        lines = ['{"units": 3}', '{"note": "a sentence here"}', "not json", ""]
        assert CountsOnly.check_lines(lines) == (3, 2)

    def test_the_check_prints_counts_only_and_fails_on_text(self, tmp_path, capsys) -> None:
        out = tmp_path / "out.jsonl"
        out.write_text('{"units": 3}\n{"package": "left-pad"}\n', encoding="utf-8")
        assert CountsOnly.main(["check", str(out)]) == 1
        assert capsys.readouterr().out.strip() == "records 2 with_text 1"
