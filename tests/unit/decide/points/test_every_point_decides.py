"""Every enforcement point asks the one decision function, through its own entry.

A spy on `Decider.decide` records the point each call was made for; each test drives one point through the entry a user or an agent
reaches it by, and checks that the decision function was asked for that point and that its answer is what the entry acted on. Two points
have no entry in this package beyond the `decide` command: the firewall and the inventory sweep run in the platform and the proxy, and
ask `cordon-scanner decide --point ...` (or the decision service); they are driven through that command here."""

from __future__ import annotations

import argparse
import io
import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cli.main import CommandLine
from cordon_scanner.decide.decision.decider import Decider
from cordon_scanner.decide.points import PointRuntime
from unit.cli.test_cli_decides_like_decide import HOSTILE, Fixture
from unit.cli.test_decide_command import Ask, GateFixture
from unit.cloud.agent.device_runtime.test_device_kill_list import Device


class Spy:
    """Records (point, state) of each `Decider.decide` call, and answers as the real one does."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.calls: list[tuple[str, str]] = []
        real = Decider.decide.__func__  # type: ignore[attr-defined]
        spy = self

        def decide(
            cls: type[Decider], artifact: Any, context: Any, *args: Any, **kwargs: Any
        ) -> Any:
            decision = real(cls, artifact, context, *args, **kwargs)
            spy.calls.append((context.point, decision.state))
            return decision

        monkeypatch.setattr(Decider, "decide", classmethod(decide))

    def points(self) -> set[str]:
        return {point for point, _ in self.calls}


class Spied:
    @pytest.fixture
    def spy(self, monkeypatch: pytest.MonkeyPatch) -> Spy:
        return Spy(monkeypatch)


class TestEachPointReachedByItsOwnEntry(Spied):
    def test_the_cli_point_is_asked_by_scan_and_the_exit_code_follows_it(
        self, spy: Spy, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = Fixture.package(tmp_path / "pkg", HOSTILE)
        monkeypatch.chdir(tmp_path)
        code = CommandLine.main(["scan", str(root), "--offline", "--no-color"])
        assert "cli" in spy.points() and code != 0
        assert ("cli", "BLOCK") in spy.calls

    def test_the_agent_hook_point_is_asked_by_the_hook_and_a_block_is_a_denial(
        self, spy: Spy, tmp_path: Path
    ) -> None:
        store = Device.store(tmp_path, ["pkg:npm/left-pad"])
        answer = Device.install(store)
        assert ("agent_hook", "BLOCK") in spy.calls
        assert answer["permissionDecision"] == "deny"

    def test_an_allow_is_what_lets_the_hook_proceed(self, spy: Spy, tmp_path: Path) -> None:
        answer = Device.install(Device.store(tmp_path, []))
        assert ("agent_hook", "ALLOW") in spy.calls and answer["permissionDecision"] == "allow"

    def test_the_ci_gate_point_is_asked_for_each_artifact_of_a_lock(self, spy: Spy) -> None:
        names = ("a", "b", "c")
        document = GateFixture.question(
            artifacts=[GateFixture.artifact(n) for n in names],
            evidence={GateFixture.artifact(n)["subject_id"]: {"revoked": n == "b"} for n in names},
        )
        code, _ = Ask.run(document, "ci_gate", lock=True)
        assert [p for p, _ in spy.calls] == ["ci_gate"] * 3 and code == 1

    def test_the_deploy_admission_point_is_asked_for_each_image(self, spy: Spy) -> None:
        review = {
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": "u",
                "object": {
                    "kind": "Pod",
                    "spec": {
                        "containers": [{"image": "r.example/a:1"}, {"image": "r.example/b:1"}]
                    },
                },
            },
        }
        document = GateFixture.question(
            review=review, evidence={"r.example/a:1": {}, "r.example/b:1": {"revoked": True}}
        )
        _, out = Ask.run(document, "deploy_admission", admission=True)
        assert [p for p, _ in spy.calls] == ["deploy_admission"] * 2
        assert out["response"]["allowed"] is False


class TestEveryPointThroughTheDecideCommand(Spied):
    @pytest.mark.parametrize("point", PointRuntime.POINTS)
    def test_the_decision_function_is_asked_at_that_point_and_its_answer_is_printed(
        self, spy: Spy, point: str
    ) -> None:
        question = Ask.question(0)
        out = io.StringIO()
        args = argparse.Namespace(point=point, lock=False, release=False)
        from cordon_scanner.cli.commands.decision.decide import DecideCommand

        DecideCommand.run(args, io.StringIO(json.dumps(question)), out)
        printed = json.loads(out.getvalue())
        assert spy.points() == {point}
        assert printed["state"] == spy.calls[-1][1]
