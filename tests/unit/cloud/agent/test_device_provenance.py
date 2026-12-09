"""BP-7-3: a recorded Sigstore attestation, verified, is the provenance the decision reads; one whose identity the policy does not list is refused.

The attestations are the real public ones in `tests/unit/data/sigstore` (npm provenance: a GitHub Actions certificate; the npm registry's
own publish attestation: a registry key). They are verified offline against the pinned trust root and then decided on through the runtime."""

from __future__ import annotations

import base64
import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.agent.device_provenance import DeviceProvenance
from cordon_scanner.cloud.local_store import LocalStore
from cordon_scanner.cloud.runtime import CordonRuntime, ScanEvidence, Sources
from cordon_scanner.decide.resolve.action import ActionResolver
from kits.bundle_kit import T0, Kit, Platform
from unit.cloud.test_cordon_runtime import Calls, Scm
from unit.intel.provenance.test_attest import Fixtures


class Held(dict):
    """Whatever artifact is asked about, the attestation the device holds is this one."""

    def __init__(self, held: tuple[str, str, str]) -> None:
        super().__init__()
        self.held = held

    def get(self, key: object, default: object = None) -> Any:
        return self.held


class Attested:
    @staticmethod
    def npm(name: str = "npm-provenance-dsse") -> tuple[str, str, str, str]:
        bundle, digest, repository = Fixtures.npm(name)
        assert repository is not None or name == "npm-publish"
        owner_name = "/".join(repository[1:]) if repository else ""
        return bundle, digest, "sha512", owner_name

    @staticmethod
    def decide(tmp_path: Path, held: tuple[str, str, str], signer_glob: str) -> Any:
        rules = [
            {
                "id": "built-by",
                "tier": "require",
                "then": "block",
                "reason": "R500",
                "require": {
                    "provenance.slsa_level": ">=2",
                    "signature.signer": {"glob": signer_glob},
                },
            }
        ]
        platform, store = Platform(), LocalStore(tmp_path)
        local = Kit.runtime(platform, store)
        expires = T0 + timedelta(days=2)
        policy = Kit.compiled(
            1, expires, on_incomplete={"*": "block"}, rules=rules, default="allow"
        )
        local.accept([platform.publish(policy, issued=T0, expires=expires)], T0)
        runtime = CordonRuntime(
            local,
            resolvers={"ci_action": lambda ref: ActionResolver.resolve(ref, Scm())},
            sources=Sources(
                scan=lambda artifact: ScanEvidence(),
                provenance=DeviceProvenance.source(Held(held)),
                rules_version="r1",
            ),
        )
        return runtime.run(
            "ci_action",
            "actions/checkout@v4",
            "ci_gate",
            T0 + timedelta(minutes=5),
            environment="production",
            scope_path=("acme",),
            online=False,
        )


class TestTheVerifiedAttestation:
    def test_a_github_actions_attestation_gives_the_repository_as_signer(self) -> None:
        bundle, digest, algorithm, repository = Attested.npm()
        found = DeviceProvenance.of(bundle, digest_hex=digest, algorithm=algorithm)
        assert found.verified and found.signer == f"github.com/{repository}"
        assert found.slsa_level == 2

    def test_a_statement_about_other_bytes_is_no_provenance(self) -> None:
        bundle, _, algorithm, _ = Attested.npm()
        found = DeviceProvenance.of(bundle, digest_hex="cd" * 64, algorithm=algorithm)
        assert not found.verified and found.signer is None and found.slsa_level == 0

    def test_a_tampered_statement_is_no_provenance(self) -> None:
        bundle, digest, algorithm, _ = Attested.npm()
        document = json.loads(bundle)
        payload = bytearray(base64.b64decode(document["dsseEnvelope"]["payload"]))
        payload[len(payload) // 2] ^= 0x20
        document["dsseEnvelope"]["payload"] = base64.b64encode(bytes(payload)).decode()
        found = DeviceProvenance.of(json.dumps(document), digest_hex=digest, algorithm=algorithm)
        assert not found.verified

    def test_a_signature_by_the_registrys_key_is_publication_not_provenance(self) -> None:
        bundle, digest, algorithm, _ = Attested.npm("npm-publish")
        assert not DeviceProvenance.of(bundle, digest_hex=digest, algorithm=algorithm).verified

    def test_the_repository_is_read_from_the_certificate_and_a_registry_key_names_none(
        self,
    ) -> None:
        from cordon_scanner.intel.provenance.attest import SigstoreVerification

        bundle, digest, algorithm, repository = Attested.npm()
        assert (
            SigstoreVerification.signing_repository(bundle, digest_hex=digest, algorithm=algorithm)
            == repository
        )
        registry, digest, algorithm, _ = Attested.npm("npm-publish")
        assert (
            SigstoreVerification.signing_repository(
                registry, digest_hex=digest, algorithm=algorithm
            )
            is None
        )

    def test_a_bundle_that_cannot_be_read_is_not_an_answer(self) -> None:
        from cordon_scanner.intel.provenance.sigstore_bundle import BundleError

        with pytest.raises(BundleError):
            DeviceProvenance.of("not json", digest_hex="ab" * 32, algorithm="sha256")

    def test_an_artifact_with_no_attestation_held_has_no_answer(self) -> None:
        source = DeviceProvenance.source({})
        from cordon_scanner.decide.decision.evidence import ArtifactRef

        assert source(ArtifactRef("package", "pkg:npm/x", digest="sha256:" + "0" * 64)) is None


class TestThroughTheRuntimeAndThePolicysIdentityList:
    def test_a_listed_identity_is_allowed(self, tmp_path: Path) -> None:
        bundle, digest, algorithm, repository = Attested.npm()
        outcome = Attested.decide(tmp_path, (bundle, digest, algorithm), f"github.com/{repository}")
        assert outcome.decision.state == "ALLOW", outcome.decision.reason_codes

    def test_a_valid_attestation_from_an_identity_not_on_the_list_is_refused(
        self, tmp_path: Path
    ) -> None:
        bundle, digest, algorithm, _ = Attested.npm()
        outcome = Attested.decide(tmp_path, (bundle, digest, algorithm), "github.com/acme/*")
        assert outcome.decision.state == "BLOCK" and "R500" in outcome.decision.reason_codes

    def test_an_attestation_about_other_bytes_is_refused_even_for_a_listed_identity(
        self, tmp_path: Path
    ) -> None:
        bundle, _, algorithm, repository = Attested.npm()
        outcome = Attested.decide(
            tmp_path, (bundle, "cd" * 64, algorithm), f"github.com/{repository}"
        )
        assert outcome.decision.state == "BLOCK"

    def test_with_no_attestation_the_evidence_is_missing(self, tmp_path: Path) -> None:
        platform, store = Platform(), LocalStore(tmp_path)
        local = Kit.runtime(platform, store)
        expires = T0 + timedelta(days=2)
        rules = [
            {
                "id": "slsa",
                "tier": "require",
                "then": "review",
                "when": {"provenance.slsa_level": "<2"},
            }
        ]
        policy = Kit.compiled(1, expires, on_incomplete={"*": "block"}, rules=rules)
        local.accept([platform.publish(policy, issued=T0, expires=expires)], T0)
        runtime = CordonRuntime(
            local,
            resolvers={"ci_action": Calls.resolver},
            sources=Sources(
                scan=lambda artifact: ScanEvidence(),
                provenance=DeviceProvenance.source({}),
                rules_version="r1",
            ),
        )
        outcome = runtime.run(
            "ci_action",
            "actions/checkout@v4",
            "ci_gate",
            T0 + timedelta(minutes=5),
            environment="production",
            scope_path=("acme",),
            online=False,
        )
        assert "R200" in outcome.decision.reason_codes
