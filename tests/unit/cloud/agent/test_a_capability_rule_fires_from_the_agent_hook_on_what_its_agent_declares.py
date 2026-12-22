"""A policy that forbids a capability blocks an agent that declares it, from the scanner's own hook, on the device and
through the platform.

The organisation's agent registry says what each agent product declares; the platform signs it in the policy bundle
(`agents`, beside `lists`), the hook resolves its own product's declaration onto the artifact it decides on, and the question it
asks the platform carries the same list. A product the registry has no record for is unknown: nothing is sent and the
record leaves it out, never an empty list that would say it declares nothing."""

from __future__ import annotations

import argparse
import base64
import io
import json
from datetime import timedelta
from pathlib import Path
from typing import Any, ClassVar

import pytest

from cordon_scanner.cli.commands.decision.agent_hook import AgentHookCommand
from cordon_scanner.cloud.agent.agent_declarations import AgentDeclarations
from cordon_scanner.cloud.agent.agent_hook import AgentHook
from cordon_scanner.cloud.agent.cloud_decisions import CloudAsk, CloudDecisions
from cordon_scanner.cloud.agent.decision_envelope import DecisionEnvelope
from cordon_scanner.cloud.bundle_chain import BundleError, BundleRefused, Dsse
from cordon_scanner.cloud.local_store import LocalStore
from cordon_scanner.cloud.runtime import CordonRuntime, ScanEvidence, Sources
from cordon_scanner.contracts.digests import ArtifactDigests
from cordon_scanner.decide.decision.evidence import ArtifactRef, EvidenceSet, FindingFact
from cordon_scanner.decide.points import PointRuntime
from cordon_scanner.decide.resolve.resolution import Resolution
from cordon_scanner.intel.provenance._ed25519_signer import Ed25519Signer
from kits.bundle_kit import T0, TENANT, Kit, Platform

FORBID = {
    "id": "no-delegation",
    "tier": "deny",
    "then": "block",
    "reason": "R602",
    "when": {"agent.capabilities": "delegation"},
}
REVIEW = {
    "id": "review",
    "tier": "require",
    "then": "review",
    "reason": "R700",
    "when": {"finding.category": "policy"},
}
ADD = "claude mcp add files -- npx -y @acme/files"
DECIDER = Ed25519Signer(Kit.seed("capability-decider"))
NOW = T0 + timedelta(minutes=5)
EXPIRES = T0 + timedelta(days=2)


class Device:
    """One device whose bundle carries `agents`, with a scan that finds a policy finding when `finding` is set, and a
    platform that decides under the same policy on exactly what it is asked and on no scan evidence, so only the
    capabilities the question carries can make it block."""

    def __init__(
        self, tmp_path: Path, rules: list[dict[str, Any]], agents: dict[str, Any] | None
    ) -> None:
        self.platform, self.store = Platform(), LocalStore(tmp_path)
        self.policy = Kit.compiled(1, EXPIRES, on_incomplete={"*": "block"}, rules=rules)
        self.delegation = Platform.sign(
            "application/vnd.cordon.delegation+json",
            {
                "_type": "cordon.delegation/v1",
                "tenant": TENANT,
                "issued_at": T0.isoformat(),
                "keys": [
                    {
                        "keyid": Dsse.keyid(public),
                        "public": public.hex(),
                        "role": role,
                        "not_before": (T0 - timedelta(days=1)).isoformat(),
                        "version": 1,
                    }
                    for role, public in (
                        ("policy", self.platform.policy_key.public),
                        ("decision.hook", DECIDER.public),
                    )
                ],
            },
            self.platform.root,
        )
        self.local = Kit.runtime(self.platform, self.store, delegation=self.delegation)
        self.local.accept(
            [
                self.platform.publish(
                    self.policy, issued=T0, expires=EXPIRES, lists={"deny": []}, agents=agents
                )
            ],
            T0,
        )
        self.asked: list[dict[str, Any]] = []
        self.finding = False

    def resolve(self, reference: str) -> Resolution:
        digest = ArtifactDigests.of_bytes(f"mcp_server:{reference}".encode())
        return Resolution(
            kind="mcp_server", subject_id="mcp/files", status="resolved", digest=digest
        )

    def scan(self, artifact: object) -> ScanEvidence:
        if not self.finding:
            return ScanEvidence()
        return ScanEvidence(
            findings=(
                FindingFact(
                    rule_id="POLICY.X.001", severity="low", confidence="high", category="policy"
                ),
            )
        )

    def transport(
        self, method: str, url: str, *, body: bytes | None, headers: dict[str, str]
    ) -> tuple[int, bytes]:
        """The platform: it decides the artifact it is asked about, with the capabilities the question carries."""
        question = json.loads(body or b"{}")
        self.asked.append(question)
        asked = question["artifacts"][0]
        algorithm, _, hexdigest = asked["digest"].partition(":")
        artifact = ArtifactRef(
            kind="mcp_server",
            subject_id=asked["subject"],
            digest=f"{algorithm}:{hexdigest}",
            capabilities=tuple(asked["capabilities"]) if "capabilities" in asked else None,
        )
        decision = PointRuntime.ask(
            "agent_hook",
            artifact,
            EvidenceSet(),
            self.policy,
            NOW,
            actor="agent",
            environment="production",
        )
        envelope = DecisionEnvelope.sign(
            decision, DECIDER, subject_id=artifact.subject_id, digest=str(artifact.digest)
        )
        row = {
            "index": 0,
            "subject": artifact.subject_id,
            "digest": artifact.digest,
            "state": decision.state,
            "reasons": list(decision.reason_codes),
            "decision_id": "dec-1",
            "envelope": envelope,
        }
        return 200, json.dumps(
            {"status": True, "message": "", "data": {"decisions": [row], "incomplete": []}}
        ).encode()

    def runtime(self) -> CordonRuntime:
        pins = (self.platform.root.public, self.delegation, TENANT)
        ask = CloudAsk("dt", "production", url="https://api.cordon.test", transport=self.transport)
        sources = Sources(
            scan=self.scan, cloud=CloudDecisions.source(pins, NOW, ask), rules_version="rules-1"
        )
        return CordonRuntime(self.local, resolvers={"mcp_server": self.resolve}, sources=sources)

    def hook(self, product: str, *, retry_online: bool = False) -> tuple[str, str]:
        hook_input = {
            "session_id": "s",
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": ADD},
        }
        answer = AgentHook.respond(
            self.runtime(),
            self.store,
            hook_input,
            NOW,
            environment="production",
            retry_online=retry_online,
            product=product,
        )
        body = answer["hookSpecificOutput"]
        return body["permissionDecision"], body.get("permissionDecisionReason", "")


class TestOnTheDevice:
    def test_an_agent_its_registry_record_says_delegates_is_blocked_by_a_policy_forbidding_it(
        self, tmp_path: Path
    ) -> None:
        device = Device(tmp_path, [FORBID], {"claude-code": ["code_execution", "delegation"]})
        permission, reason = device.hook("claude-code")
        assert permission == "deny" and "R602" in reason

    def test_an_agent_that_declares_other_capabilities_is_allowed(self, tmp_path: Path) -> None:
        device = Device(
            tmp_path, [FORBID], {"claude-code": ["code_execution"], "cursor": ["delegation"]}
        )
        assert device.hook("claude-code") == ("allow", "")
        assert device.hook("cursor")[0] == "deny"

    def test_a_product_with_no_record_is_unknown_and_not_judged_as_declaring_nothing(
        self, tmp_path: Path
    ) -> None:
        device = Device(tmp_path, [FORBID], {"cursor": ["delegation"]})
        assert AgentDeclarations.of(device.local.held, "claude-code") is None
        assert AgentDeclarations.of(device.local.held, "cursor") == ("delegation",)
        assert device.hook("claude-code") == ("allow", "")
        record = device.runtime().run(
            "mcp_server",
            ADD,
            "agent_hook",
            NOW,
            environment="production",
            actor="agent",
            capabilities=None,
        )
        assert record.decision.state == "ALLOW"

    @pytest.mark.parametrize(
        "agents",
        [
            None,
            {"claude-code": "delegation"},
            {"claude-code": ["delegation", "teleport"]},
            {"claude-code": [1]},
        ],
    )
    def test_a_missing_or_malformed_declaration_is_unknown(self, agents: Any) -> None:
        bundle = {} if agents is None else {"agents": agents}
        assert AgentDeclarations.of(bundle, "claude-code") is None

    def test_an_empty_declaration_is_a_declaration_of_nothing(self) -> None:
        assert AgentDeclarations.of({"agents": {"claude-code": []}}, "claude-code") == ()


class TestTheHookCommandSpeaksForItsAgent:
    @pytest.mark.parametrize(
        ("agent", "hook_input", "blocked"),
        [
            ("cursor", {"command": ADD}, True),
            (
                "claude-code",
                {
                    "hook_event_name": "PreToolUse",
                    "tool_name": "Bash",
                    "tool_input": {"command": ADD},
                },
                False,
            ),
        ],
    )
    def test_the_declaration_read_is_the_one_of_the_agent_the_hook_is_installed_for(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        agent: str,
        hook_input: dict[str, Any],
        blocked: bool,
    ) -> None:
        monkeypatch.delenv("CORDON_DEVICE_TOKEN", raising=False)
        device = Device(tmp_path, [FORBID], {"cursor": ["delegation"], "claude-code": []})
        out = io.StringIO()
        AgentHookCommand.run(
            argparse.Namespace(format=agent),
            stdin=io.StringIO(json.dumps(hook_input)),
            stdout=out,
            stderr=io.StringIO(),
            runtime=(device.runtime(), device.store),
            clock=NOW,
            store_dir=tmp_path,
        )
        assert ("R602" in out.getvalue()) is blocked


class TestThroughThePlatform:
    def test_the_question_carries_the_declaration_and_the_platforms_block_is_taken(
        self, tmp_path: Path
    ) -> None:
        device = Device(
            tmp_path, [REVIEW, FORBID], {"claude-code": ["delegation", "code_execution"]}
        )
        device.finding = True
        permission, reason = device.hook("claude-code", retry_online=True)
        assert device.asked[-1]["artifacts"][0]["capabilities"] == ["code_execution", "delegation"]
        assert permission == "deny" and "R602" in reason

    def test_an_unknown_product_sends_no_capabilities_and_is_not_blocked_for_them(
        self, tmp_path: Path
    ) -> None:
        device = Device(tmp_path, [REVIEW, FORBID], {"cursor": ["delegation"]})
        device.finding = True
        permission, reason = device.hook("claude-code", retry_online=True)
        assert "capabilities" not in device.asked[-1]["artifacts"][0]
        assert (permission, reason) == ("allow", "")

    def test_a_product_that_declares_nothing_sends_an_empty_list(self, tmp_path: Path) -> None:
        device = Device(tmp_path, [REVIEW, FORBID], {"claude-code": []})
        device.finding = True
        device.hook("claude-code", retry_online=True)
        assert device.asked[-1]["artifacts"][0]["capabilities"] == []


class TestATamperedDeclarationIsRefused:
    def test_a_bundle_whose_declaration_was_changed_after_signing_is_refused_and_the_block_stands(
        self, tmp_path: Path
    ) -> None:
        device = Device(tmp_path, [FORBID], {"claude-code": ["delegation"]})
        offered = device.platform.publish(
            device.policy,
            issued=T0,
            expires=EXPIRES,
            lists={"deny": []},
            agents={"claude-code": ["delegation"]},
        )
        document = json.loads(base64.b64decode(offered["payload"]))
        document["agents"]["claude-code"] = []
        tampered = {
            **offered,
            "payload": base64.b64encode(ArtifactDigests.canonical_json(document)).decode("ascii"),
        }
        with pytest.raises(BundleError):
            device.local.accept([tampered], NOW)
        assert AgentDeclarations.of(device.local.held, "claude-code") == ("delegation",)
        assert device.hook("claude-code")[0] == "deny"


class TestADeclarationThatShrinksIsALoosening:
    """A new bundle is checked against the held one: adding a product or a capability tightens and is taken; taking one
    away stops a rule on it firing, so it loosens (`agents:<product>`) and is taken only under a signed loosening."""

    @staticmethod
    def offer(device: Device, agents: Any, relaxes: list[str] | None = None) -> str:
        loosenings = None
        if relaxes:
            loosenings = [
                device.platform.loosening(
                    relaxes=relaxes,
                    from_version=1,
                    issued=NOW - timedelta(minutes=1),
                    expires=NOW + timedelta(days=1),
                )
            ]
        offered = device.platform.publish(
            device.policy,
            issued=T0,
            expires=EXPIRES,
            lists={"deny": []},
            agents=agents,
            loosenings=loosenings,
        )
        return device.local.accept([offered], NOW)

    def test_a_device_holding_a_bundle_with_no_declarations_takes_one_that_adds_them(
        self, tmp_path: Path
    ) -> None:
        device = Device(tmp_path, [FORBID], None)
        assert self.offer(device, {"claude-code": ["delegation"]}) == "new"
        assert device.hook("claude-code")[0] == "deny"

    def test_an_added_capability_or_product_is_taken(self, tmp_path: Path) -> None:
        device = Device(tmp_path, [FORBID], {"claude-code": ["code_execution"]})
        assert (
            self.offer(device, {"claude-code": ["code_execution", "delegation"], "cursor": []})
            == "new"
        )
        assert AgentDeclarations.of(device.local.held, "claude-code") == (
            "code_execution",
            "delegation",
        )

    @pytest.mark.parametrize(
        "offered",
        [{"claude-code": ["code_execution"]}, {}, None, {"claude-code": "code_execution"}],
    )
    def test_a_removed_capability_or_product_is_refused_without_a_signed_loosening(
        self, tmp_path: Path, offered: Any
    ) -> None:
        device = Device(tmp_path, [FORBID], {"claude-code": ["code_execution", "delegation"]})
        with pytest.raises(BundleRefused, match="agents:claude-code"):
            self.offer(device, offered)
        assert device.hook("claude-code")[0] == "deny"

    def test_a_removed_capability_is_taken_under_a_signed_loosening_naming_the_product(
        self, tmp_path: Path
    ) -> None:
        device = Device(tmp_path, [FORBID], {"claude-code": ["code_execution", "delegation"]})
        assert (
            self.offer(device, {"claude-code": ["code_execution"]}, ["agents:claude-code"]) == "new"
        )
        assert device.hook("claude-code") == ("allow", "")

    def test_a_loosening_for_another_product_does_not_cover_it(self, tmp_path: Path) -> None:
        device = Device(tmp_path, [FORBID], {"claude-code": ["delegation"]})
        with pytest.raises(BundleRefused):
            self.offer(device, {"claude-code": []}, ["agents:cursor"])


class TestDeclaredOrExercisedOutsideTheCeiling:
    """The hook decides on what the agent declares together with what the call exercises: a capability rule (R602)
    blocks when either set leaves the ceiling, and neither does when both stay inside it."""

    FORBID_APIS: ClassVar[dict[str, Any]] = {
        **FORBID,
        "id": "no-apis",
        "when": {"agent.capabilities": "apis"},
    }
    HTTP_ADD = "claude mcp add --transport http api https://api.example.test/mcp"

    @staticmethod
    def ask(device: Device, product: str, command: str) -> tuple[str, str]:
        hook_input = {
            "session_id": "s",
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": command},
        }
        body = AgentHook.respond(
            device.runtime(),
            device.store,
            hook_input,
            NOW,
            environment="production",
            product=product,
        )["hookSpecificOutput"]
        return body["permissionDecision"], body.get("permissionDecisionReason", "")

    def test_a_declared_capability_outside_the_ceiling_blocks(self, tmp_path: Path) -> None:
        device = Device(tmp_path, [FORBID], {"claude-code": ["delegation"]})
        permission, reason = self.ask(device, "claude-code", self.HTTP_ADD)
        assert permission == "deny" and "R602" in reason

    def test_an_exercised_capability_outside_the_ceiling_blocks_though_none_is_declared(
        self, tmp_path: Path
    ) -> None:
        device = Device(tmp_path, [self.FORBID_APIS], {"claude-code": []})
        permission, reason = self.ask(device, "claude-code", self.HTTP_ADD)
        assert permission == "deny" and "R602" in reason

    def test_neither_outside_the_ceiling_is_allowed(self, tmp_path: Path) -> None:
        device = Device(tmp_path, [FORBID], {"claude-code": ["code_execution"]})
        assert self.ask(device, "claude-code", self.HTTP_ADD) == ("allow", "")

    def test_the_two_sets_are_joined_and_unknown_only_when_both_are(self) -> None:
        assert AgentHook.capabilities(None, None) is None
        assert AgentHook.capabilities(None, ()) is None
        assert AgentHook.capabilities(None, ("apis",)) == ("apis",)
        assert AgentHook.capabilities((), None) == ()
        assert set(AgentHook.capabilities(("delegation",), ("apis",)) or ()) == {
            "delegation",
            "apis",
        }
