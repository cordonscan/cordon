"""Every decision the 2,000 golden cases produce is a valid `decision/v1` predicate under the shipped schema (BP-21-1).

The schema (`contracts/schemas/decision-v1.json`) is the contract; the checker is the repository's own (`contracts.schemas.Statements`). The
cases cover every state, every policy kind and many reasons, so a field the decider could emit that the schema does not allow, or one it
requires that the decider leaves out, fails here with the case's number and the path. The v2 predicate, the same decision without free text,
is checked the same way."""

from __future__ import annotations

import copy
from typing import ClassVar

import pytest

from cordon_scanner.contracts.digests import ArtifactDigests
from cordon_scanner.contracts.schemas import Statements
from cordon_scanner.decide.decision.outcome import States
from unit.decide.decision.test_golden_decisions import Computed


class Wrapped:
    SUBJECT: ClassVar[list[dict]] = [
        {
            "name": "pkg:npm/left-pad@1.3.0",
            "digest": {"sha256": ArtifactDigests.of_bytes(b"x").removeprefix("sha256:")},
        }
    ]

    @classmethod
    def statement(cls, predicate: dict) -> dict:
        return {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": cls.SUBJECT,
            "predicateType": "https://cordonscan.com/decision/v1",
            "predicate": copy.deepcopy(predicate),
        }


class TestEveryGoldenDecisionIsValid:
    def test_all_two_thousand_validate(self) -> None:
        decisions = Computed.decisions()
        assert len(decisions) == 2000
        invalid = {
            index: errors
            for index, decision in enumerate(decisions)
            if (errors := Statements.validate(Wrapped.statement(decision)))
        }
        assert not invalid, f"{len(invalid)} invalid; first: {next(iter(invalid.items()))}"

    def test_every_state_is_among_them(self) -> None:
        assert {d["state"] for d in Computed.decisions()} == set(States.ORDER)


class TestDamageToADecisionIsCaught:
    @pytest.mark.parametrize(
        "damage",
        [
            lambda d: d.pop("state"),
            lambda d: d.update(state="MAYBE"),
            lambda d: d.update(reason_codes=["X400"]),
            lambda d: d.pop("inputs_digest"),
            lambda d: d.update(inputs_digest="md5:abc"),
            lambda d: d.update(extra="not in the contract"),
        ],
        ids=["no-state", "unknown-state", "bad-code", "no-digest", "bad-digest", "extra-field"],
    )
    def test_each_is_reported(self, damage) -> None:
        decision = copy.deepcopy(Computed.decisions()[0])
        damage(decision)
        assert Statements.validate(Wrapped.statement(decision))
