"""Row BP-5-19, the CLI half: each R5xx code (below SLSA level, signer, new publisher, release too young, typosquat, registry not
allowed) is produced by `decide` from the evidence the question carries, and a near miss does not produce it.

The cases are the library's own fixtures (`unit.decide.decision.test_reason_code_emission`), serialised into the question the command
reads, so the command and the library are asked the same thing."""

from __future__ import annotations

import argparse
import io
import json
from typing import Any

import pytest

from cordon_scanner.cli.commands.decision.decide import DecideCommand
from cordon_scanner.decide.decision.evidence import ArtifactRef, EvidenceSet, Provenance
from unit.decide.decision.test_reason_code_emission import ARTIFACT, FRESH, Make

CLOCK = "2026-11-19T10:00:00Z"


class Rule:
    @staticmethod
    def when(name: str, field: str, value: str, then: str = "review") -> dict[str, Any]:
        return {"id": name, "tier": "require", "then": then, "when": {field: value}}


CASES: dict[
    str, tuple[list[dict[str, Any]], EvidenceSet, ArtifactRef, EvidenceSet, ArtifactRef]
] = {
    # code: (rules, evidence that gives it, artifact, evidence that does not, artifact)
    "R500": (
        [Rule.when("slsa", "provenance.slsa_level", "<3")],
        EvidenceSet(provenance=Provenance(slsa_level=1)),
        ARTIFACT,
        EvidenceSet(provenance=Provenance(slsa_level=3)),
        ARTIFACT,
    ),
    "R501": (
        [
            {
                "id": "signer",
                "tier": "require",
                "then": "review",
                "require": {"signature.signer": "release@acme.example"},
            }
        ],
        EvidenceSet(provenance=Provenance(slsa_level=3, signer="someone@else.example")),
        ARTIFACT,
        EvidenceSet(provenance=Provenance(slsa_level=3, signer="release@acme.example")),
        ARTIFACT,
    ),
    "R502": (
        [Rule.when("new-publisher", "publisher.age_days", "<30d")],
        EvidenceSet(
            provenance=Provenance(slsa_level=2, publisher_first_seen="2026-11-14T00:00:00Z")
        ),
        ARTIFACT,
        EvidenceSet(
            provenance=Provenance(slsa_level=2, publisher_first_seen="2025-01-01T00:00:00Z")
        ),
        ARTIFACT,
    ),
    "R503": (
        [Rule.when("young", "version.age_days", "<3d")],
        EvidenceSet(),
        FRESH,
        EvidenceSet(),
        ARTIFACT,
    ),
    "R504": (
        [Rule.when("lookalike", "name.lookalike", "present", "block")],
        EvidenceSet(lookalike_of="left-pad"),
        ARTIFACT,
        EvidenceSet(),
        ARTIFACT,
    ),
    "R505": (
        [
            {
                "id": "registries",
                "tier": "require",
                "then": "block",
                "require": {"registry.host": {"in": ["registry.npmjs.org"]}},
            }
        ],
        EvidenceSet(),
        ArtifactRef.from_json({**ARTIFACT.to_json(), "registry": "npm.mirror.example"}),
        EvidenceSet(),
        ArtifactRef.from_json({**ARTIFACT.to_json(), "registry": "registry.npmjs.org"}),
    ),
}


class Through:
    @staticmethod
    def codes(
        rules: list[dict[str, Any]], evidence: EvidenceSet, artifact: ArtifactRef
    ) -> list[str]:
        question = {
            "policy": Make.policy(rules).to_json(),
            "artifact": artifact.to_json(),
            "evidence": evidence.to_json(),
            "clock": CLOCK,
            "context": {"environment": "production", "scope_path": ["acme"]},
        }
        out = io.StringIO()
        args = argparse.Namespace(point="cli", lock=False, release=False, admission=False)
        assert DecideCommand.run(args, io.StringIO(json.dumps(question)), out) == 0
        decision = json.loads(out.getvalue())
        return [reason["code"] for reason in decision["explanation"]["reasons"]]


@pytest.mark.parametrize("code", sorted(CASES))
class TestTheCommandProducesTheCode:
    def test_the_evidence_that_gives_it_does(self, code: str) -> None:
        rules, evidence, artifact, _, _ = CASES[code]
        assert code in Through.codes(rules, evidence, artifact)

    def test_the_near_miss_does_not(self, code: str) -> None:
        rules, _, _, evidence, artifact = CASES[code]
        assert code not in Through.codes(rules, evidence, artifact)
