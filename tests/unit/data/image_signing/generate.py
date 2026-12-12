"""Records the signed image fixtures that `test_verify_image.py` reads. Run once; the output is committed.

    python tests/unit/data/image_signing/generate.py     (from the repository root)

It needs the `cryptography` package (the signer here; the verifier under test is stdlib only, so the test needs none).
The signing key is made for the run and thrown away: only public keys, payloads and signatures are written. A signature is
random, so a second run writes different bytes that verify just the same; run it only to add a case.

Folders written beside this file:

    valid/                   image.json, cosign.pub, signature.payload, signature.sig, attestation.dsse.json
    other_digest/            a signature that verifies and names another digest (signature.payload, signature.sig)
    other_repository/        the same for another repository
    other_type/              the same for a payload that is not a container image signature
    attestation_other_image/ an attestation that verifies and is about another image (attestation.dsse.json)
    other_key/               cosign.pub of a second key, which signed nothing here
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

HERE = Path("tests/unit/data/image_signing")  # run from the repository root
REPOSITORY = "ghcr.io/cordonscan/cordon"
DIGEST = "sha256:" + hashlib.sha256(b"the image manifest").hexdigest()


class Signer:
    def __init__(self) -> None:
        self.key = ec.generate_private_key(ec.SECP256R1())

    @staticmethod
    def pem(key: ec.EllipticCurvePrivateKey) -> str:
        public = key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return public.decode()

    def sign(self, message: bytes) -> str:
        return base64.b64encode(self.key.sign(message, ec.ECDSA(hashes.SHA256()))).decode()

    @staticmethod
    def payload(
        repository: str = REPOSITORY,
        digest: str = DIGEST,
        kind: str = "cosign container image signature",
    ) -> bytes:
        return json.dumps(
            {
                "critical": {
                    "identity": {"docker-reference": repository},
                    "image": {"docker-manifest-digest": digest},
                    "type": kind,
                },
                "optional": None,
            }
        ).encode()

    def attestation(self, digest: str) -> str:
        kind = "application/vnd.in-toto+json"
        statement = json.dumps(
            {
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [
                    {"name": REPOSITORY, "digest": {"sha256": digest.removeprefix("sha256:")}}
                ],
                "predicateType": "https://slsa.dev/provenance/v1",
                "predicate": {},
            }
        ).encode()
        pae = b"DSSEv1 %d %s %d %s" % (len(kind), kind.encode(), len(statement), statement)
        envelope = {
            "payloadType": kind,
            "payload": base64.b64encode(statement).decode(),
            "signatures": [{"sig": self.sign(pae)}],
        }
        return json.dumps(envelope)

    def signature(self, folder: Path, payload: bytes) -> None:
        (folder / "signature.payload").write_bytes(payload)
        (folder / "signature.sig").write_text(self.sign(payload), encoding="utf-8")


class Main:
    @staticmethod
    def run() -> None:
        signer = Signer()
        folders = {
            name: HERE / name
            for name in (
                "valid",
                "other_digest",
                "other_repository",
                "other_type",
                "attestation_other_image",
                "other_key",
            )
        }
        for folder in folders.values():
            folder.mkdir(exist_ok=True)
        valid = folders["valid"]
        (valid / "image.json").write_text(
            json.dumps({"repository": REPOSITORY, "digest": DIGEST}), encoding="utf-8"
        )
        (valid / "cosign.pub").write_text(signer.pem(signer.key), encoding="utf-8")
        signer.signature(valid, signer.payload())
        (valid / "attestation.dsse.json").write_text(signer.attestation(DIGEST), encoding="utf-8")
        signer.signature(folders["other_digest"], signer.payload(digest="sha256:" + "0" * 64))
        signer.signature(
            folders["other_repository"], signer.payload(repository="ghcr.io/evil/cordon")
        )
        signer.signature(folders["other_type"], signer.payload(kind="something else"))
        (folders["attestation_other_image"] / "attestation.dsse.json").write_text(
            signer.attestation("sha256:" + "2" * 64), encoding="utf-8"
        )
        other = ec.generate_private_key(ec.SECP256R1())
        (folders["other_key"] / "cosign.pub").write_text(signer.pem(other), encoding="utf-8")


if __name__ == "__main__":
    Main.run()
