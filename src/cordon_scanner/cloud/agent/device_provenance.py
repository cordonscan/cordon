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

from typing import TYPE_CHECKING

from cordon_scanner.decide.decision.evidence import Provenance
from cordon_scanner.intel.base import AttestationOutcome
from cordon_scanner.intel.provenance.attest import SigstoreVerification
from cordon_scanner.intel.provenance.sigstore_bundle import Rejected

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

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


__all__ = ["DeviceProvenance"]
