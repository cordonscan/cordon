"""NEW-32: R502 on the device. A device holds no registry facts, so when its policy reads when the publisher was first
seen, the hook asks the platform it already asks, which decides with its registry facts; an answer that the publisher is
new is R502. Offline, the publisher's age is missing evidence, never an established publisher."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.agent.agent_hook import AgentCalls
from cordon_scanner.decide.decision.evidence import EvidenceSet, FindingFact, Provenance
from cordon_scanner.decide.decision.outcome import Decision
from cordon_scanner.decide.points import PointRuntime
from kits.bundle_kit import Kit
from unit.cloud.agent.test_approval_flow import ADD, DECIDER, NOW, Flow

NEW_PUBLISHER = [
    {
        "id": "new-publisher",
        "tier": "require",
        "then": "block",
        "reason": "R502",
        "when": {"publisher.age_days": "<30d"},
    }
]


class Publisher:
    @staticmethod
    def flow(tmp_path: Path) -> Flow:
        flow = Flow(tmp_path)
        flow.policy = Kit.compiled(
            1, flow.expires, on_incomplete={"*": "warn"}, rules=NEW_PUBLISHER
        )
        return flow

    @staticmethod
    def platform_answer(flow: Flow, first_seen_days_ago: int | None) -> tuple[int, dict[str, Any]]:
        """What `POST /v1/decide` answers: the platform's decision with the publisher first seen from its registry facts."""
        call = AgentCalls.of(
            {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": ADD}}
        )
        assert call is not None
        artifact = flow.resolve(call.reference).artifact()
        seen = (
            None
            if first_seen_days_ago is None
            else (NOW - timedelta(days=first_seen_days_ago)).isoformat()
        )
        evidence = EvidenceSet(
            findings=(
                FindingFact(
                    rule_id="POLICY.X.001", severity="low", confidence="high", category="policy"
                ),
            ),
            provenance=Provenance(publisher_first_seen=seen),
        )
        decision: Decision = PointRuntime.ask(
            "agent_hook",
            artifact,
            evidence,
            flow.policy,
            NOW,
            actor="agent",
            environment="production",
        )
        envelope = flow.signed(
            decision, DECIDER, artifact.subject_id, str(artifact.digest), (), False
        )
        answer = {
            "index": 0,
            "subject": artifact.subject_id,
            "digest": artifact.digest,
            "state": decision.state,
            "reasons": list(decision.reason_codes),
            "decision_id": "dec-1",
            "envelope": envelope,
        }
        return 200, {
            "status": True,
            "message": "",
            "data": {"decisions": [answer], "incomplete": []},
        }


class TestTheHookAsksThePlatformWhenThePolicyReadsThePublisher:
    @pytest.fixture
    def flow(self, tmp_path: Path) -> Flow:
        return Publisher.flow(tmp_path)

    def test_a_publisher_the_platform_first_saw_days_ago_is_denied_with_r502(
        self, flow: Flow
    ) -> None:
        flow.answer = Publisher.platform_answer(flow, first_seen_days_ago=5)
        permission, reason = flow.hook(retry_online=True)
        assert len(flow.asked) == 1, "the platform holds the registry facts, so it is asked"
        assert permission == "deny"
        assert "R502" in reason

    def test_a_publisher_the_platform_has_known_for_years_is_allowed(self, flow: Flow) -> None:
        flow.answer = Publisher.platform_answer(flow, first_seen_days_ago=900)
        permission, _ = flow.hook(retry_online=True)
        assert len(flow.asked) == 1
        assert permission == "allow"


class TestOfflineThePublishersAgeIsMissingNeverEstablished:
    def test_without_the_platform_the_local_decision_names_the_publishers_age_as_missing(
        self, tmp_path: Path
    ) -> None:
        flow = Publisher.flow(tmp_path)
        call = AgentCalls.of(
            {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": ADD}}
        )
        assert call is not None
        outcome = flow.runtime().run(
            call.resolver,
            call.reference,
            "agent_hook",
            NOW,
            environment="production",
            online=False,
            actor="agent",
        )
        assert "R502" not in outcome.decision.reason_codes
        missing = [r for r in outcome.decision.explanation.reasons if r.code == "R200"]
        assert any("provenance" in r.text for r in missing), outcome.decision.explanation

    def test_a_policy_that_does_not_read_the_publisher_still_never_asks_for_an_allowed_call(
        self, tmp_path: Path
    ) -> None:
        flow = Flow(tmp_path)
        flow.policy = Kit.compiled(1, flow.expires, on_incomplete={"*": "warn"}, rules=[])
        flow.answer = Publisher.platform_answer(flow, first_seen_days_ago=5)
        assert flow.hook(retry_online=True)[0] == "allow" and flow.asked == []
