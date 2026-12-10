"""a package the device's resolver downloaded has the provenance its registry attests, verified offline, in the evidence path.

The registry's attestation document is asked for only when the policy reads provenance; its bundles are checked against the digest
of the bytes the device holds (npm: sha512 of the tarball; PyPI: sha256 of the file). The Sigstore verification itself is covered with
real bundles in test_device_provenance.py; here the glue is driven through the agent hook with a policy that requires a signer.
"""

from __future__ import annotations

import hashlib
import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.agent.device_provenance import DeviceProvenance
from cordon_scanner.cloud.agent.device_scan import HeldArchives
from cordon_scanner.decide.decision.evidence import ArtifactRef, Provenance
from cordon_scanner.intel.base import PackageArchive
from cordon_scanner.intel.registries.registry_client import RegistryClient
from kits.bundle_kit import Kit, Platform
from unit.cli.test_agent_hook_command import Registry, Run
from unit.cli.test_policy_pull import T0, Pull, Site
from unit.contracts.test_agent_hook import World
from unit.intel.provenance.test_attest import Fixtures

BODY = Registry.body("left-pad")
DIGEST = "sha256:" + hashlib.sha256(BODY).hexdigest()
BUILT = Provenance(slsa_level=2, signer="github.com/acme/left-pad", verified=True)
REQUIRES_SIGNER = [
    {
        "id": "built-by",
        "tier": "require",
        "then": "block",
        "reason": "R500",
        "require": {
            "provenance.slsa_level": ">=2",
            "signature.signer": {"glob": "github.com/acme/*"},
        },
    }
]


class Held:
    @staticmethod
    def artifact(ecosystem: str = "npm", version: str | None = "1.3.0") -> ArtifactRef:
        return ArtifactRef(
            "package",
            f"pkg:{ecosystem}/left-pad",
            digest=DIGEST,
            version=version,
            ecosystem=ecosystem,
        )

    @staticmethod
    def archives() -> HeldArchives:
        held = HeldArchives()
        held.keep(DIGEST, "left-pad-1.3.0.tgz", BODY)
        return held


class TestTheSourceVerifiesWhatTheRegistryAttests:
    @pytest.fixture
    def asked(self, monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str]]:
        """`DeviceProvenance.of` as a recorder that says every bundle is verified provenance."""
        calls: list[tuple[str, str]] = []

        def of(bundle: str, *, digest_hex: str, algorithm: str) -> Provenance:
            calls.append((algorithm, digest_hex))
            return BUILT

        monkeypatch.setattr(DeviceProvenance, "of", staticmethod(of))
        return calls

    @staticmethod
    def document(*_: Any) -> dict[str, Any]:
        return {"attestations": [{"bundle": {"mediaType": "x"}}]}

    def test_an_npm_bundle_is_checked_against_the_sha512_of_the_held_tarball(
        self, asked: list[tuple[str, str]]
    ) -> None:
        source = DeviceProvenance.registry_source(Held.archives(), self.document)
        assert source(Held.artifact()) == BUILT
        assert asked == [("sha512", hashlib.sha512(BODY).hexdigest())]

    def test_a_pypi_bundle_is_checked_against_the_sha256_of_the_held_file(
        self, asked: list[tuple[str, str]]
    ) -> None:
        document = {"attestation_bundles": []}
        source = DeviceProvenance.registry_source(Held.archives(), lambda *_: document)
        assert source(Held.artifact("pypi")) is not BUILT  # no bundle in the document
        assert asked == []

    @pytest.mark.parametrize(
        ("artifact", "why"),
        [
            (
                ArtifactRef(
                    "package",
                    "pkg:npm/other",
                    digest="sha256:" + "0" * 64,
                    version="1",
                    ecosystem="npm",
                ),
                "no archive held",
            ),
            (Held.artifact("cargo"), "an ecosystem whose attestation is not read"),
            (Held.artifact(version=None), "no version"),
        ],
    )
    def test_what_cannot_be_asked_is_missing_evidence_not_no_provenance(
        self, artifact: ArtifactRef, why: str, asked: list[tuple[str, str]]
    ) -> None:
        source = DeviceProvenance.registry_source(Held.archives(), self.document)
        assert source(artifact) is None, why
        assert asked == []

    def test_a_registry_that_served_no_document_or_could_not_be_asked_is_missing_evidence(
        self,
    ) -> None:
        assert (
            DeviceProvenance.registry_source(Held.archives(), lambda *_: None)(Held.artifact())
            is None
        )

        def down(*_: Any) -> dict[str, Any]:
            raise OSError("no route")

        assert DeviceProvenance.registry_source(Held.archives(), down)(Held.artifact()) is None

    def test_a_real_attestation_about_other_bytes_is_not_provenance(self) -> None:
        bundle, _, _ = Fixtures.npm("npm-provenance-dsse")
        document = {"attestations": [{"bundle": json.loads(bundle)}]}
        found = DeviceProvenance.registry_source(Held.archives(), lambda *_: document)(
            Held.artifact()
        )
        assert found is not None and found.verified is False

    def test_the_first_bundle_that_verifies_is_the_answer(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        answers = iter([DeviceProvenance.NONE, BUILT])
        monkeypatch.setattr(DeviceProvenance, "of", staticmethod(lambda *a, **k: next(answers)))
        document = {"attestations": [{"bundle": {"a": 1}}, {"bundle": {"b": 2}}]}
        assert (
            DeviceProvenance.registry_source(Held.archives(), lambda *_: document)(Held.artifact())
            == BUILT
        )


class Device:
    @staticmethod
    def install(tmp_path: Path) -> dict[str, Any]:
        platform = Platform()
        expires = T0 + timedelta(days=30)
        bundle = platform.publish(
            Kit.compiled(1, expires, on_incomplete={"*": "block"}, rules=REQUIRES_SIGNER),
            issued=T0,
            expires=expires,
        )
        assert Pull.run(tmp_path, platform, Site([bundle])) == 0

        def archive(ecosystem: str, name: str, version: str | None) -> PackageArchive:
            return PackageArchive(
                ecosystem, name, version or "1.3.0", "x.tgz", BODY, "", "registry.npmjs.org"
            )

        text = json.dumps(World.hook("Bash", command="npm install left-pad@1.3.0"))
        code, answer, _ = Run.hook(text, store_dir=tmp_path / "store", minutes=70, archive=archive)
        assert code == 0
        return dict(answer["hookSpecificOutput"])


class TestTheHookReadsProvenanceWhenThePolicyDoes:
    def test_a_verified_attestation_from_the_listed_signer_is_allowed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            RegistryClient,
            "attestation_payload",
            staticmethod(lambda *a, **k: {"attestations": [{"bundle": {"x": 1}}]}),
        )
        monkeypatch.setattr(DeviceProvenance, "of", staticmethod(lambda *a, **k: BUILT))
        assert Device.install(tmp_path)["permissionDecision"] == "allow"

    def test_a_signer_the_policy_does_not_list_is_denied(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            RegistryClient,
            "attestation_payload",
            staticmethod(lambda *a, **k: {"attestations": [{"bundle": {"x": 1}}]}),
        )
        other = Provenance(slsa_level=2, signer="github.com/evil/left-pad", verified=True)
        monkeypatch.setattr(DeviceProvenance, "of", staticmethod(lambda *a, **k: other))
        answer = Device.install(tmp_path)
        assert answer["permissionDecision"] == "deny" and "R500" in json.dumps(answer), answer

    def test_a_registry_that_served_no_attestation_leaves_it_missing_and_the_device_denies(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            RegistryClient, "attestation_payload", staticmethod(lambda *a, **k: None)
        )
        answer = Device.install(tmp_path)
        assert answer["permissionDecision"] == "deny" and "R200" in json.dumps(answer), answer
