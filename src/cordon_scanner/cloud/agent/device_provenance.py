"""Provenance in the evidence path: a recorded Sigstore attestation, verified, as the `Provenance` the decision function reads (BP-7-3).

Given an attestation bundle and the digest it must be about, the bundle is verified against the pinned trust root (certificate chain,
signature, transparency-log entry, subject digest: `SigstoreVerification`, offline). Only a bundle issued by GitHub Actions' OIDC issuer
whose certificate names a repository gives provenance: its `signer` is `github.com/<owner>/<name>` and it reads as SLSA build level 2
(hosted CI, signed provenance; level 3 is never claimed from a bundle alone). Everything else is `Provenance(verified=False)`, which the
decision function reads as no provenance: a signature that does not verify, a statement about other bytes, a registry-key signature, an
identity from another issuer. A bundle that cannot be checked at all raises, so the gatherer records the evidence as missing.

Which identities a tenant accepts is the policy's: `signature.signer in [...]` (a rule on the signer this returns). A valid signature from
an identity not on that list is verified provenance and a refused signer, not a pass."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.decide.decision.evidence import Provenance
from cordon_scanner.intel.base import AttestationOutcome
from cordon_scanner.intel.provenance.attest import SigstoreVerification
from cordon_scanner.intel.provenance.sigstore_bundle import Rejected

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from cordon_scanner.cloud.agent.device_scan import HeldArchives
    from cordon_scanner.decide.decision.evidence import ArtifactRef


class DeviceProvenance:
    LEVEL = 2
    NONE = Provenance(slsa_level=0, signer=None, verified=False)

    @classmethod
    def of(cls, bundle_json: str | bytes, *, digest_hex: str, algorithm: str) -> Provenance:
        try:
            repository = SigstoreVerification.signing_repository(
                bundle_json, digest_hex=digest_hex, algorithm=algorithm
            )
        except Rejected:
            return cls.NONE
        if repository is None:
            return cls.NONE
        owner, _, name = repository.partition("/")
        checked = SigstoreVerification.verify(
            bundle_json,
            digest_hex=digest_hex,
            algorithm=algorithm,
            source_repo=("github.com", owner, name),
        )
        if checked.outcome is not AttestationOutcome.VERIFIED:
            return cls.NONE
        return Provenance(slsa_level=cls.LEVEL, signer=f"github.com/{repository}", verified=True)

    @classmethod
    def source(
        cls, bundles: Mapping[str, tuple[str, str, str]]
    ) -> Callable[[ArtifactRef], Provenance | None]:
        """The provenance source for the artifacts whose attestation the device holds: `bundles` maps a digest to (bundle JSON, the digest
        as hex, its algorithm). An artifact with no attestation held has no answer here, so its provenance is missing evidence."""

        def verified(artifact: ArtifactRef) -> Provenance | None:
            held = bundles.get(artifact.digest or "")
            if held is None:
                return None
            bundle, hex_digest, algorithm = held
            return cls.of(bundle, digest_hex=hex_digest, algorithm=algorithm)

        return verified

    ALGORITHMS: ClassVar[Mapping[str, str]] = {"npm": "sha512", "pypi": "sha256"}
    """The digest the registry's attestation names for an archive: npm attests the sha512 of the tarball, PyPI the sha256 of the file."""

    @classmethod
    def registry_source(
        cls, held: HeldArchives, payload: Callable[..., dict[str, Any] | None] | None = None
    ) -> Callable[[ArtifactRef], Provenance | None]:
        """The provenance source for a package whose archive the resolver downloaded: the attestation its registry publishes is asked for,
        its bundles are verified offline against the bytes held (`of`), and the first that verifies is the provenance.

        `None` (missing evidence, never "no provenance") when the answer cannot be had: no archive held, an ecosystem whose attestation is
        not read here, no version, or no document at all (a registry that served nothing cannot be told from one that was unreachable).
        A document with no bundle that verifies is `Provenance(verified=False)`: the registry was asked and nothing proved the build."""
        import hashlib

        from cordon_scanner.intel.provenance.attest import AttestationDocuments

        def verified(artifact: ArtifactRef) -> Provenance | None:
            ecosystem = artifact.ecosystem or ""
            algorithm = cls.ALGORITHMS.get(ecosystem)
            archive = held.get(artifact.digest)
            if algorithm is None or archive is None or not artifact.version:
                return None
            ask = payload
            if ask is None:
                from cordon_scanner.intel.registries.registry_client import RegistryClient

                ask = RegistryClient.attestation_payload
            name = artifact.subject_id.removeprefix(f"pkg:{ecosystem}/")
            sha256 = hashlib.sha256(archive[1]).hexdigest()
            try:
                document = ask(ecosystem, name, artifact.version, sha256)
            except Exception:  # noqa: BLE001 -- a registry that cannot be asked leaves the evidence missing
                return None
            if document is None:
                return None
            hex_digest = hashlib.new(algorithm, archive[1]).hexdigest()
            for bundle in AttestationDocuments.extract_bundles(ecosystem, document):
                found = cls.of(bundle, digest_hex=hex_digest, algorithm=algorithm)
                if found.verified:
                    return found
            return cls.NONE

        return verified


__all__ = ["DeviceProvenance"]
