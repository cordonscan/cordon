"""SCN-HOLD-REASON-1: a machine-made rule's finding that its shadow pack or the organisation's hold keeps from deciding
comes to the decision lowered, with why. The decision says it: R904 for a rule held at warn or observe, R905 for a rule
in a shadow pack. A finding with no such state is written as before, so every earlier evidence keeps its digest."""

from __future__ import annotations

import pytest

from cordon_scanner.contracts.schema_check import SchemaChecker
from cordon_scanner.contracts.schemas import ContractSchemas
from cordon_scanner.decide.decision.evidence import EvidenceSet, FindingFact
from cordon_scanner.decide.decision.records import DecisionError
from cordon_scanner.decide.decision.v2 import DecisionV2
from unit.decide.decision.test_decider import F


class Lowered:
    """A learned finding as the backend passes it once lowered: the lowest severity and confidence, category policy."""

    @staticmethod
    def finding(rule: str, governed: str | None) -> FindingFact:
        return FindingFact(rule, "low", "low", "policy", path="a.js", line=1, governed=governed)

    @classmethod
    def decide(cls, *findings: FindingFact):
        return F.decide(EvidenceSet(findings=findings))


class TestTheDecisionSaysWhy:
    def test_a_rule_held_at_warn_allows_and_says_it_is_held(self) -> None:
        decision = Lowered.decide(Lowered.finding("LEARNED.NPM.0007", "held:warn"))
        assert decision.state == "ALLOW"
        held = [r for r in decision.explanation.reasons if r.code == "R904"]
        assert len(held) == 1 and held[0].rule_id == "LEARNED.NPM.0007"
        assert dict(held[0].params) == {"mode": "warn", "rule_id": "LEARNED.NPM.0007"}
        assert (
            held[0].text
            == "LEARNED.NPM.0007 is held at warn by the organisation: it decides nothing here"
        )

    def test_a_rule_held_at_observe_says_observe(self) -> None:
        decision = Lowered.decide(Lowered.finding("LEARNED.NPM.0007", "held:observe"))
        assert (
            dict(next(r for r in decision.explanation.reasons if r.code == "R904").params)["mode"]
            == "observe"
        )

    def test_a_shadow_rule_says_it_decides_nothing(self) -> None:
        decision = Lowered.decide(Lowered.finding("LEARNED.PYPI.0002", "shadow"))
        shadow = [r for r in decision.explanation.reasons if r.code == "R905"]
        assert decision.state == "ALLOW" and [r.rule_id for r in shadow] == ["LEARNED.PYPI.0002"]
        assert not any(r.code == "R904" for r in decision.explanation.reasons)

    def test_one_reason_for_each_rule_however_many_findings_it_has(self) -> None:
        decision = Lowered.decide(
            Lowered.finding("LEARNED.A", "held:warn"),
            FindingFact(
                "LEARNED.A", "low", "low", "policy", path="b.js", line=2, governed="held:warn"
            ),
            Lowered.finding("LEARNED.B", "shadow"),
        )
        assert [
            (r.code, r.rule_id) for r in decision.explanation.reasons if r.code in ("R904", "R905")
        ] == [
            ("R904", "LEARNED.A"),
            ("R905", "LEARNED.B"),
        ]

    def test_a_finding_nothing_governs_adds_no_such_reason(self) -> None:
        decision = Lowered.decide(Lowered.finding("LEARNED.NPM.0007", None))
        assert decision.reason_codes == ("R903",)

    def test_the_decision_with_the_reason_is_a_valid_v2_predicate(self) -> None:
        decision = Lowered.decide(Lowered.finding("LEARNED.NPM.0007", "held:warn"))
        assert (
            SchemaChecker.errors(
                ContractSchemas.load("decision-v2"), DecisionV2.predicate(decision)
            )
            == []
        )
        assert DecisionV2.read(DecisionV2.predicate(decision)).reason_codes == decision.reason_codes


class TestTheFinding:
    def test_a_state_it_does_not_know_is_refused(self) -> None:
        with pytest.raises(DecisionError):
            Lowered.finding("LEARNED.X", "held:block")

    def test_with_no_state_it_is_written_as_before(self) -> None:
        assert "governed" not in Lowered.finding("LEARNED.X", None).to_json()
        assert Lowered.finding("LEARNED.X", "shadow").to_json()["governed"] == "shadow"

    def test_it_reads_back_from_json(self) -> None:
        held = Lowered.finding("LEARNED.X", "held:warn")
        assert FindingFact.from_json(held.to_json()) == held
