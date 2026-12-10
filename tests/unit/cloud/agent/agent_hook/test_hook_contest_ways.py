"""A device's denial carries the platform's own actions for a block it decided, and only when that answer verified.

The platform's answer is its `cordon-decide-response-v1`: `decisions`, each with its signed envelope and an `explanation` that is null
unless the decision is a BLOCK. The device takes the explanation only from an answer it verified (the same check as the decision)."""

from __future__ import annotations

from typing import Any

import pytest

from cordon_scanner.cloud.agent.cloud_decisions import CloudAsk, CloudDecisions
from cordon_scanner.cloud.agent.device_runtime import DeviceRuntime  # noqa: F401
from cordon_scanner.cloud.runtime import CordonRuntime, ScanEvidence, Sources
from cordon_scanner.decide.decision.evidence import EvidenceSet, FindingFact
from cordon_scanner.decide.points import PointRuntime
from kits.bundle_kit import TENANT
from unit.cloud.agent.explain.platform_actions.test_platform_actions import CONSOLE, Recorded
from unit.cloud.agent.test_approval_flow import DECIDER, NOW, Flow


class Blocked(Flow):
    """The recorded flow, with a platform that decides a block and explains it."""

    def __init__(self, tmp_path: Any) -> None:
        super().__init__(tmp_path)
        self.explained: dict[str, Any] = {}

    def runtime(self) -> CordonRuntime:
        local = super().runtime()  # the policy is accepted by the parent's runtime
        sources = Sources(
            scan=lambda artifact: ScanEvidence(
                findings=(
                    FindingFact(
                        rule_id="POLICY.X.001", severity="low", confidence="high", category="policy"
                    ),
                )
            ),
            cloud=CloudDecisions.source(
                (self.platform.root.public, self.delegation, TENANT),
                NOW,
                CloudAsk(
                    "dt", "production", url="https://api.cordon.test", transport=self.transport
                ),
                self.decision_delegation,
                self.explained,
            ),
            explain=lambda artifact: self.explained.get(str(artifact.digest)),
            rules_version="rules-1",
        )
        return CordonRuntime(local._local, resolvers={"mcp_server": self.resolve}, sources=sources)

    def blocks(self, explanation: Any, signer: Any = DECIDER) -> tuple[int, dict[str, Any]]:
        """The platform's recorded answer for a digest it decides BLOCK (revoked), with `explanation`."""
        from cordon_scanner.cloud.agent.agent_hook import AgentCalls

        call = AgentCalls.of(
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "claude mcp add files -- npx -y @acme/files"},
            }
        )
        assert call is not None
        artifact = self.resolve(call.reference).artifact()
        decision = PointRuntime.ask(
            "agent_hook",
            artifact,
            EvidenceSet(revoked=True),
            self.policy,
            NOW,
            actor="agent",
            environment="production",
        )
        envelope = self.signed(
            decision, signer, artifact.subject_id, str(artifact.digest), (), False
        )
        entry = {
            "index": 0,
            "subject": artifact.subject_id,
            "digest": artifact.digest,
            "state": decision.state,
            "reasons": list(decision.reason_codes),
            "decision_id": "d_01HZZZZZZZZZZZZZZZZZZZZZZZ",
            "explanation": explanation,
            "envelope": envelope,
        }
        return 200, {"decisions": [entry], "incomplete": []}


class Fixtures:
    @pytest.fixture
    def flow(self, tmp_path: Any) -> Blocked:
        return Blocked(tmp_path)


class TestADenialCarriesThePlatformsActions(Fixtures):
    def test_a_block_the_platform_explained_prints_the_three_actions_with_its_console_links(
        self, flow: Blocked
    ) -> None:
        flow.answer = flow.blocks(Recorded.block())
        permission, reason = flow.hook(retry_online=True)
        assert permission == "deny", reason
        assert f"  Request an exception: {CONSOLE}/exceptions?ask=1" in reason
        assert f"  Report a false positive: {CONSOLE}/findings/f_1" in reason
        assert f"  Use an allowed version: {CONSOLE}/findings/f_1" in reason

    def test_a_hard_stop_prints_why_for_the_exception_and_no_link(self, flow: Blocked) -> None:
        flow.answer = flow.blocks(Recorded.hard_stop())
        _, reason = flow.hook(retry_online=True)
        assert "  Request an exception: R102 is a hard stop that no exception lifts." in reason
        assert "/exceptions" not in reason

    def test_with_no_explanation_the_denial_adds_no_actions(self, flow: Blocked) -> None:
        flow.answer = flow.blocks(None)
        permission, reason = flow.hook(retry_online=True)
        assert permission == "deny" and "To contest this" not in reason

    def test_an_answer_the_device_cannot_verify_gives_no_actions(self, flow: Blocked) -> None:
        from cordon_scanner.intel.provenance._ed25519_signer import Ed25519Signer

        flow.answer = flow.blocks(Recorded.block(), signer=Ed25519Signer(b"\x07" * 32))
        permission, reason = flow.hook(retry_online=True)
        assert permission == "deny" and "To contest this" not in reason and CONSOLE not in reason

    def test_without_the_online_retry_the_platform_is_not_asked_and_nothing_is_added(
        self, flow: Blocked
    ) -> None:
        flow.answer = flow.blocks(Recorded.block())
        _, reason = flow.hook(retry_online=False)
        assert CONSOLE not in reason and not flow.asked
