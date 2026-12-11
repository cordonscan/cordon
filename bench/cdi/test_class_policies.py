"""SI-G7: a promotion policy per detector class and channel, each registered with its own digest."""

from __future__ import annotations

from pathlib import Path

import pytest
from bench.cdi.class_policies import AREAS, CLASSES, ClassPolicies, UnknownPair
from bench.cdi.gate import DEFAULT_POLICY, Gate
from bench.cdi.preregistration import REGISTERED, Preregistration, ThresholdChanged
from bench.cdi.test_gate import MAL, GateKit

from cordon_scanner.ecosystems.registry import EcosystemRegistry


class PairKit:
    @staticmethod
    def spec(tmp_path: Path, pair: dict | None, benign: int, **extra) -> dict:
        found = GateKit.spec(
            tmp_path,
            {"m1": (1, MAL, 1.0), "m2": (1, MAL, 1.0)},
            {f"b{i}": (0, [], 1.0) for i in range(5)},
            **extra,
        )
        rows = {f"b{i}": (0, [], 1.0) for i in range(benign)}
        found["sets"][1]["off"] = GateKit.scans(tmp_path / "bo2", rows)
        found["sets"][1]["on"] = GateKit.scans(tmp_path / "bn2", rows)
        if pair is not None:
            found["pair"] = pair
        return found


class TestEveryPairIsRegistered:
    def test_there_is_a_pair_for_every_class_and_area(self) -> None:
        assert (
            len(ClassPolicies.ids())
            == len(CLASSES) * len(AREAS)
            == 4 * (len(EcosystemRegistry.BY_ID) + 3)
        )
        assert set(ClassPolicies.ids()) <= set(REGISTERED)

    @pytest.mark.parametrize("detector_class", CLASSES)
    @pytest.mark.parametrize("area", AREAS)
    def test_a_pair_has_the_values_of_the_base_policy_and_its_own_digest(
        self, detector_class: str, area: str
    ) -> None:
        policy = ClassPolicies.policy(detector_class, area)
        assert policy["policy_id"] == f"gate-policy/2/{detector_class}/{area}"
        assert {k: v for k, v in policy.items() if k != "policy_id"} == {
            k: v for k, v in DEFAULT_POLICY.items() if k != "policy_id"
        }
        assert REGISTERED[policy["policy_id"]] == Preregistration.digest(policy)
        assert Preregistration.check(policy) == REGISTERED[policy["policy_id"]]

    def test_no_two_pairs_share_a_digest(self) -> None:
        digests = [REGISTERED[i] for i in ClassPolicies.ids()]
        assert len(set(digests)) == len(digests)

    def test_a_changed_value_in_one_pair_is_refused(self) -> None:
        policy = ClassPolicies.policy("content", "npm")
        with pytest.raises(ThresholdChanged):
            Preregistration.check({**policy, "benign_ub_bar": policy["benign_ub_bar"] * 2})


class TestTheGateLooksUpThePair:
    def test_the_decision_names_the_pairs_policy(self, tmp_path: Path) -> None:
        pair = {"class": "content", "area": "pypi"}
        _, decision = Gate.evaluate(PairKit.spec(tmp_path, pair, 800))
        assert decision["policy_id"] == "gate-policy/2/content/pypi"

    def test_an_unknown_pair_is_refused(self, tmp_path: Path) -> None:
        for pair in (
            {"class": "content", "area": "nowhere"},
            {"class": "vibes", "area": "npm"},
            {},
        ):
            with pytest.raises(UnknownPair):
                Gate.evaluate(PairKit.spec(tmp_path, pair, 800))

    def test_a_small_set_gives_insufficient_and_shadow_while_a_full_one_still_evaluates(
        self, tmp_path: Path
    ) -> None:
        pair = {"class": "content", "area": "pypi"}
        small = tmp_path / "small"
        small.mkdir()
        full = tmp_path / "full"
        full.mkdir()
        _, few = Gate.evaluate(PairKit.spec(small, pair, 5))
        _, many = Gate.evaluate(PairKit.spec(full, {"class": "policy", "area": "pypi"}, 800))
        assert few["gates"]["benign_bar_evidence"]["result"] == "insufficient"
        assert few["outcome"] == "shadow"
        assert "benign_bar_evidence" not in many["gates"]
        assert many["gates"]["benign_bar"]["result"] == "pass"
        assert many["outcome"] == "shadow"
