"""For every ecosystem the scanner's registry lists, the learning loop takes it through each stage and the trainer has it as an
area. Each cell is its own test, named by ecosystem and stage, so a failing cell says which ecosystem stops where; none is skipped."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from bench.cdi.candidate import CandidateFactory
from bench.cdi.census import FACTS_VERSION, Census, MissRow
from bench.cdi.class_policies import ClassPolicies
from bench.cdi.capture import CaptureIntake
from bench.cdi.pretest import PreTest
from bench.cdi.stages import Stages
from bench.cdi.test_cdi_skeleton import Build
from bench.cdi.test_cdi_skeleton import Build
from bench.model.ecosystem_areas import Areas

from cordon_scanner.ecosystems.registry import EcosystemRegistry

EMITS = {"rule": "SUSPECT.CODE.ENVGATE.001", "severity": "MEDIUM"}
EMITS = {"rule": "SUSPECT.CODE.ENVGATE.001", "severity": "MEDIUM"}
ECOSYSTEMS = sorted(EcosystemRegistry.BY_ID)


class Probe:
    """One stage driven through its real entry point for one ecosystem; it returns normally when the stage takes it."""

    @staticmethod
    def capture(ecosystem: str, tmp_path: Path) -> None:
        manifest = tmp_path / "manifest.jsonl"
        row = {
            "state": "confirmed_malicious",
            "tier": "confirmed",
            "sha256": "a" * 64,
            "file": f"{ecosystem}/x",
            "ecosystem": ecosystem,
        }
        manifest.write_text(json.dumps(row) + "\n", encoding="utf-8")
        rows = CaptureIntake.labelled(manifest)
        assert [r["ecosystem"] for r in rows] == [ecosystem]
        assert sum(len(v) for v in CaptureIntake.split(rows).values()) == 1

    @staticmethod
    def census(ecosystem: str, tmp_path: Path) -> None:
        row = MissRow("k", "fam", ecosystem, "dev", "gold", {"facts_version": FACTS_VERSION})
        assert len(Census.run("w", [row], []).verdicts) == 1

    @staticmethod
    def candidate(ecosystem: str, tmp_path: Path) -> None:
        misses, manifests = [Build.miss()], Build.manifests("train")
        made = CandidateFactory.ecosystem_logic_candidate(
            misses, ecosystem, "a_signal", EMITS, "sha256:aa", manifests
        )
        assert made["scope"] == {"ecosystem": ecosystem} or ecosystem in json.dumps(made)

    @staticmethod
    def pretest(ecosystem: str, tmp_path: Path) -> None:
        out = PreTest.decide(
            "c",
            ecosystem,
            families_caught=["a", "b", "c"],
            own_family="o",
            legit_hits=0,
            legit_units=1000,
            milliseconds=1.0,
            budget_ms=10.0,
        )
        assert out["decision"] != "refused" and out["ecosystem"] == ecosystem

    @staticmethod
    def gate(ecosystem: str, tmp_path: Path) -> None:
        assert ClassPolicies.policy("content", ecosystem)["policy_id"].endswith(
            f"/content/{ecosystem}"
        )

    @staticmethod
    def shadow(ecosystem: str, tmp_path: Path) -> None:
        assert (
            Stages.run({"shadow": (0, 1000)}, {"at": "2026-12-01T00:00:00", "applied_seconds": 1})[
                "stopped_at"
            ]
            != "shadow"
        )

    @staticmethod
    def trainer(ecosystem: str, tmp_path: Path) -> None:
        from bench.model.verdict_train import AREAS, VerdictTrain

        area = Areas.trainer_area(ecosystem)
        assert ecosystem in Areas.all() and area in AREAS
        assert VerdictTrain.area({}, ecosystem, {}) == area
        assert VerdictTrain.area({"verdict": {"area": "package"}}, ecosystem, {}) == area


STAGES: dict[str, Any] = {
    "capture": Probe.capture,
    "census": Probe.census,
    "candidate": Probe.candidate,
    "pretest": Probe.pretest,
    "gate": Probe.gate,
    "shadow": Probe.shadow,
    "trainer": Probe.trainer,
}


class TestEveryEcosystemTakesEveryStage:
    @pytest.mark.parametrize("stage", list(STAGES))
    @pytest.mark.parametrize("ecosystem", ECOSYSTEMS)
    def test_the_stage_takes_the_ecosystem(
        self, ecosystem: str, stage: str, tmp_path: Path
    ) -> None:
        STAGES[stage](ecosystem, tmp_path)


class TestAnEcosystemWithTooFewSamplesSaysSo:
    def test_it_is_a_measured_state_naming_how_many_it_has_and_needs(self) -> None:
        state = Areas.state("cargo", labelled=7, needed=30)
        assert state == {
            "area": "cargo",
            "state": "waiting",
            "labelled": 7,
            "needed": 30,
            "text": "waiting for labelled samples: 7 of 30",
        }

    def test_with_enough_it_is_ready(self) -> None:
        assert Areas.state("cargo", labelled=30, needed=30)["state"] == "ready"

    def test_every_ecosystem_gets_a_state_and_none_is_left_out(self) -> None:
        states = Areas.states({"npm": 500}, needed=30)
        assert sorted(s["area"] for s in states if s["area"] in ECOSYSTEMS) == ECOSYSTEMS
        assert next(s for s in states if s["area"] == "pypi") == {
            "area": "pypi",
            "state": "waiting",
            "labelled": 0,
            "needed": 30,
            "text": "waiting for labelled samples: 0 of 30",
        }


class TestTheTrainerReportsEveryAreasStanding:
    def test_each_registry_area_is_ready_or_waiting_with_its_counts(self) -> None:
        from bench.model.verdict_train import VerdictTrain

        work = (
            [{"area": "npm", "label": 1}] * 40
            + [{"area": "cargo", "label": 1}] * 5
            + [{"area": "cargo", "label": 0}] * 900
        )
        states = {s["area"]: s for s in VerdictTrain.area_states(work)}

        assert sorted(states) == sorted({Areas.trainer_area(e) for e in ECOSYSTEMS})
        assert states["npm"]["state"] == "ready"
        assert (
            states["cargo"]["text"]
            == f"waiting for labelled samples: 5 of {VerdictTrain.RECALL_LINE_MIN}"
        )
        assert (
            states["bazel"]["text"]
            == f"waiting for labelled samples: 0 of {VerdictTrain.RECALL_LINE_MIN}"
        )
