"""BP-5-11: a decision made on a device is signed with the device's own key and verifies offline against the tenant root.

At `policy pull` the device makes a key pair and sends the public half (`decider_key`). The platform, played here by `Issuer`,
answers with a delegation the tenant root signed (`decider_delegation`). The decision the agent hook then makes is queued signed,
and a verifier holding only the root, the root's delegation and the device's delegation accepts it."""

from __future__ import annotations

import base64
import json
import os
import stat
import urllib.parse
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.agent.decision_envelope import DecisionEnvelope
from cordon_scanner.cloud.agent.device_signing import (
    DEVICE_SIGNING_SCHEMA,
    DEVICE_SIGNING_TYPE,
    DeviceSigning,
)
from cordon_scanner.cloud.bundle_chain import BundleError, Dsse
from cordon_scanner.cloud.local_store import LocalStore
from cordon_scanner.foundation.files.ownership import Ownership
from cordon_scanner.intel.provenance._ed25519_signer import Ed25519Signer
from kits.bundle_kit import BUNDLE, T0, TENANT, Kit, Platform, Upstream
from unit.cli.test_agent_hook_command import Registry, Run
from unit.cli.test_policy_pull import Pull
from unit.contracts.test_agent_hook import World

OTHER_DEVICE = Ed25519Signer(Kit.seed("another-device"))


class Issuer:
    """The platform at a pull: reads the device's key out of the request and answers with a bundle and the root's delegation of it."""

    def __init__(
        self,
        platform: Platform,
        *,
        starts: timedelta = timedelta(days=-1),
        ends: timedelta = timedelta(days=3),
        role: str = "decision.device",
        scope: str = "decision",
        tenant: str = TENANT,
        names: Ed25519Signer | None = None,
        signed_by: Ed25519Signer | None = None,
        rules: list[dict[str, Any]] | None = None,
        on_incomplete: dict[str, str] | None = None,
    ) -> None:
        self.platform = platform
        self.starts, self.ends, self.role, self.scope = starts, ends, role, scope
        self.tenant, self.names, self.signed_by = tenant, names, signed_by
        self.requests: list[str] = []
        self.delegation: dict[str, Any] | None = None
        policy = Kit.compiled(
            1,
            T0 + timedelta(days=2),
            default="allow",
            on_incomplete=on_incomplete or {"*": "warn"},
            rules=rules or [],
        )
        self.bundle = platform.publish(policy, issued=T0, expires=T0 + timedelta(days=2))

    def issue(self, public: bytes) -> dict[str, Any]:
        key = self.names.public if self.names is not None else public
        document = {
            "_type": DEVICE_SIGNING_SCHEMA,
            "tenant": self.tenant,
            "device": "device-1",
            "scope": self.scope,
            "key": {
                "keyid": Dsse.keyid(key),
                "public": key.hex(),
                "role": self.role,
                "not_before": (T0 + self.starts).isoformat(),
                "valid_until": (T0 + self.ends).isoformat(),
            },
        }
        signer = self.signed_by or self.platform.root
        return Platform.sign(DEVICE_SIGNING_TYPE, document, signer)

    def __call__(self, url: str, headers: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
        self.requests.append(url)
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        public = base64.b64decode(query["decider_key"][0])
        self.delegation = self.issue(public)
        data = {"restart": False, "bundles": [self.bundle], "decider_delegation": self.delegation}
        return 200, {"ETag": '"one"'}, json.dumps({"status": True, "data": data}).encode()


class Device:
    NOW = T0 + timedelta(minutes=70)

    @staticmethod
    def pulled(tmp_path: Path, issuer: Issuer) -> Path:
        assert Pull.run(tmp_path, issuer.platform, issuer) == 0
        return tmp_path / "store"

    @staticmethod
    def decide(store: Path) -> list[dict[str, Any]]:
        """The agent hook decides an install the registry resolves; what the device queued for the control plane."""
        text = json.dumps(World.hook("Bash", command="npm install left-pad@1.3.0"))
        code, answer, _ = Run.hook(text, store_dir=store, minutes=70, archive=Registry.online)
        assert code == 0 and Run.permission(answer) == "allow", answer
        return [json.loads(i.body) for i in LocalStore(store).pending() if i.kind == "decision"]

    @staticmethod
    def verify(platform: Platform, signed: object, delegation: object, now: datetime) -> dict:
        return DecisionEnvelope.verify(
            signed,
            root_public=platform.root.public,
            delegation=platform.delegation(),
            tenant=TENANT,
            now=now,
            device_delegation=delegation,
        )


class TestTheKeyIsMadeAtThePull:
    def test_the_request_carries_the_public_half_and_the_private_half_stays_in_a_0600_file(
        self, tmp_path: Path
    ) -> None:
        issuer = Issuer(Platform())
        store = Device.pulled(tmp_path, issuer)
        key = store / DeviceSigning.KEY_FILE
        signer = DeviceSigning.signer(store)
        assert signer is not None
        # POSIX: mode 0600. Windows has no mode bits (`st_mode` is 0o666 whatever the access list says), so the key's own
        # access list answers: closed to everyone but this user.
        if os.name == "nt":
            assert Ownership.private(key.stat(), key)
        else:
            assert stat.S_IMODE(key.stat().st_mode) == 0o600
        asked = urllib.parse.parse_qs(urllib.parse.urlsplit(issuer.requests[0]).query)
        assert base64.b64decode(asked["decider_key"][0]) == signer.public
        assert len(signer.public) == 32 and signer.seed.hex() not in "".join(issuer.requests)

    def test_a_second_pull_keeps_the_same_key(self, tmp_path: Path) -> None:
        issuer = Issuer(Platform())
        store = Device.pulled(tmp_path, issuer)
        first = DeviceSigning.signer(store)
        assert Pull.run(tmp_path, issuer.platform, issuer, minutes=65) == 0
        again = DeviceSigning.signer(store)
        assert first is not None and again is not None and first.seed == again.seed


class TestADecisionMadeOnTheDevice:
    def test_it_verifies_offline_against_the_root_and_arrives_once(self, tmp_path: Path) -> None:
        issuer = Issuer(Platform())
        store = Device.pulled(tmp_path, issuer)
        queued = Device.decide(store)
        assert len(queued) == 1 and "signed" in queued[0]
        statement = Device.verify(
            issuer.platform, queued[0]["signed"], issuer.delegation, Device.NOW
        )
        assert statement["predicate"] == queued[0]["decision"]
        upstream = Upstream()
        assert LocalStore(store).drain(upstream).left == 0
        assert LocalStore(store).drain(upstream).sent == 0
        sent = [body for body in upstream.received.values() if b"cordon.upload.decision/v1" in body]
        assert len(sent) == 1 and json.loads(sent[0])["signed"] == queued[0]["signed"]

    def test_it_is_refused_once_the_delegation_has_ended(self, tmp_path: Path) -> None:
        issuer = Issuer(Platform())
        store = Device.pulled(tmp_path, issuer)
        signed = Device.decide(store)[0]["signed"]
        with pytest.raises(BundleError):
            Device.verify(issuer.platform, signed, issuer.delegation, T0 + timedelta(days=4))

    def test_it_is_refused_under_another_root(self, tmp_path: Path) -> None:
        issuer = Issuer(Platform())
        store = Device.pulled(tmp_path, issuer)
        signed = Device.decide(store)[0]["signed"]
        with pytest.raises(BundleError):
            Device.verify(
                Platform(root=Platform().policy_key), signed, issuer.delegation, Device.NOW
            )


class TestADelegationThatIsRefused:
    @pytest.mark.parametrize(
        "options",
        [
            {"ends": timedelta(minutes=10)},
            {"starts": timedelta(days=1), "ends": timedelta(days=2)},
            {"names": OTHER_DEVICE},
            {"role": "policy.bundle"},
            {"scope": "policy"},
            {"tenant": "another-tenant"},
        ],
        ids=[
            "expired",
            "not yet valid",
            "another device",
            "another role",
            "another scope",
            "another tenant",
        ],
    )
    def test_the_device_keeps_none_and_signs_nothing(self, tmp_path: Path, options: dict) -> None:
        issuer = Issuer(Platform(), **options)
        store = Device.pulled(tmp_path, issuer)
        assert DeviceSigning.stored(LocalStore(store)) is None
        [queued] = Device.decide(store)
        assert "signed" not in queued

    def test_one_the_root_did_not_sign_is_refused(self, tmp_path: Path) -> None:
        platform = Platform()
        issuer = Issuer(platform, signed_by=platform.policy_key)
        store = Device.pulled(tmp_path, issuer)
        assert DeviceSigning.stored(LocalStore(store)) is None
        assert "signed" not in Device.decide(store)[0]

    def test_the_refusal_is_said_on_standard_error(self, tmp_path: Path, capsys) -> None:
        issuer = Issuer(Platform(), ends=timedelta(minutes=10))
        Device.pulled(tmp_path, issuer)
        assert "device decider delegation refused" in capsys.readouterr().err

    def test_a_refused_renewal_leaves_the_held_delegation(self, tmp_path: Path) -> None:
        issuer = Issuer(Platform())
        store = Device.pulled(tmp_path, issuer)
        held = DeviceSigning.stored(LocalStore(store))
        issuer.ends = timedelta(minutes=10)
        assert Pull.run(tmp_path, issuer.platform, issuer, minutes=65) == 0
        assert DeviceSigning.stored(LocalStore(store)) == held


class TestTheDeviceKeyDecidesAndNothingElse:
    def test_a_policy_bundle_signed_with_it_is_refused(self, tmp_path: Path) -> None:
        platform = Platform()
        issuer = Issuer(platform)
        store = Device.pulled(tmp_path, issuer)
        device = DeviceSigning.signer(store)
        assert device is not None and DeviceSigning.stored(LocalStore(store)) is not None
        runtime = Kit.runtime(platform, LocalStore(tmp_path / "runtime"))
        Kit.first(platform)
        forged = Platform.sign(BUNDLE, dict(platform.payloads[0]), device)
        with pytest.raises(BundleError):
            runtime.accept([forged], T0)
        assert runtime.held is None

    def test_a_statement_that_is_not_a_decision_signed_with_it_is_refused(
        self, tmp_path: Path
    ) -> None:
        issuer = Issuer(Platform())
        store = Device.pulled(tmp_path, issuer)
        signer = DeviceSigning.signer(store)
        assert signer is not None
        statement = {
            "_type": DecisionEnvelope.STATEMENT,
            "subject": [{"name": "policy:acme", "digest": {"sha256": "0" * 64}}],
            "predicateType": "https://cordonscan.com/policy/v1",
            "predicate": {"default": "allow"},
        }
        envelope = Platform.sign(DecisionEnvelope.TYPE, statement, signer)
        with pytest.raises(BundleError, match="not about a decision"):
            Device.verify(issuer.platform, envelope, issuer.delegation, Device.NOW)
