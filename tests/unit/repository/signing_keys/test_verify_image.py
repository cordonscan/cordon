"""BP-15-14: an independent verifier accepts a recorded signed image and its attestation offline, and refuses a modified one.

The record is built here with the `cryptography` package as the signer, and checked by `scripts/release/verify_artifacts.py`,
which holds its own stdlib P-256 and shares no code with the signer. Nothing here needs a registry or a network."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from support import ROOT

REPOSITORY = "ghcr.io/cordonscan/cordon"
DIGEST = "sha256:" + hashlib.sha256(b"the image manifest").hexdigest()


class Loaded:
    @staticmethod
    def verifier() -> ModuleType:
        spec = importlib.util.spec_from_file_location(
            "verify_artifacts", ROOT / "scripts" / "release" / "verify_artifacts.py"
        )
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module


class Recorded:
    """What a release records for one image, signed by a key made here."""

    @staticmethod
    def key() -> ec.EllipticCurvePrivateKey:
        return ec.generate_private_key(ec.SECP256R1())

    @staticmethod
    def pem(key: ec.EllipticCurvePrivateKey) -> str:
        public = key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return public.decode()

    @staticmethod
    def sign(key: ec.EllipticCurvePrivateKey, message: bytes) -> str:
        return base64.b64encode(key.sign(message, ec.ECDSA(hashes.SHA256()))).decode()

    @classmethod
    def build(
        cls, directory: Path, key: ec.EllipticCurvePrivateKey | None = None
    ) -> ec.EllipticCurvePrivateKey:
        key = key or cls.key()
        (directory / "image.json").write_text(
            json.dumps({"repository": REPOSITORY, "digest": DIGEST}), encoding="utf-8"
        )
        (directory / "cosign.pub").write_text(cls.pem(key), encoding="utf-8")
        payload = json.dumps(
            {
                "critical": {
                    "identity": {"docker-reference": REPOSITORY},
                    "image": {"docker-manifest-digest": DIGEST},
                    "type": "cosign container image signature",
                },
                "optional": None,
            }
        ).encode()
        (directory / "signature.payload").write_bytes(payload)
        (directory / "signature.sig").write_text(cls.sign(key, payload), encoding="utf-8")
        cls.attest(directory, key, DIGEST)
        return key

    @classmethod
    def attest(cls, directory: Path, key: ec.EllipticCurvePrivateKey, digest: str) -> None:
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
            "signatures": [{"sig": cls.sign(key, pae)}],
        }
        (directory / "attestation.dsse.json").write_text(json.dumps(envelope), encoding="utf-8")


class TestAcceptance:
    verifier = Loaded.verifier().ImageVerifier

    def test_a_recorded_signed_image_and_its_attestation_verify_offline(
        self, tmp_path: Path
    ) -> None:
        Recorded.build(tmp_path)
        assert self.verifier.problems(tmp_path) == []

    def test_the_command_line_accepts_it_and_exits_zero(self, tmp_path: Path) -> None:
        Recorded.build(tmp_path)
        run = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts/release/verify_artifacts.py"),
                "--image",
                str(tmp_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert run.returncode == 0 and "the image verifies" in run.stdout


class TestRefusal:
    verifier = Loaded.verifier().ImageVerifier

    def test_a_modified_signed_payload_is_refused(self, tmp_path: Path) -> None:
        Recorded.build(tmp_path)
        payload = tmp_path / "signature.payload"
        payload.write_bytes(payload.read_bytes().replace(b'"optional": null', b'"optional":  null'))
        assert "signature: does not verify under the release key" in self.verifier.problems(
            tmp_path
        )

    def test_a_signature_that_names_another_digest_is_refused_even_when_it_verifies(
        self, tmp_path: Path
    ) -> None:
        key = Recorded.build(tmp_path)
        payload = (
            (tmp_path / "signature.payload")
            .read_bytes()
            .replace(DIGEST.encode(), b"sha256:" + b"0" * 64)
        )
        (tmp_path / "signature.payload").write_bytes(payload)
        (tmp_path / "signature.sig").write_text(Recorded.sign(key, payload), encoding="utf-8")
        found = self.verifier.problems(tmp_path)
        assert found == ["signature: signs a different digest than the image shipped"]

    def test_a_signature_for_another_repository_is_refused_even_when_it_verifies(
        self, tmp_path: Path
    ) -> None:
        key = Recorded.build(tmp_path)
        payload = (
            (tmp_path / "signature.payload")
            .read_bytes()
            .replace(REPOSITORY.encode(), b"ghcr.io/evil/cordon")
        )
        (tmp_path / "signature.payload").write_bytes(payload)
        (tmp_path / "signature.sig").write_text(Recorded.sign(key, payload), encoding="utf-8")
        assert self.verifier.problems(tmp_path) == [
            "signature: signs a different repository than the image shipped"
        ]

    def test_the_image_shipped_with_another_digest_than_the_one_signed_is_refused(
        self, tmp_path: Path
    ) -> None:
        Recorded.build(tmp_path)
        (tmp_path / "image.json").write_text(
            json.dumps({"repository": REPOSITORY, "digest": "sha256:" + "1" * 64}), encoding="utf-8"
        )
        found = self.verifier.problems(tmp_path)
        assert "signature: signs a different digest than the image shipped" in found
        assert "attestation: is about a different digest than the image shipped" in found

    def test_a_signature_by_another_key_is_refused(self, tmp_path: Path) -> None:
        Recorded.build(tmp_path)
        (tmp_path / "cosign.pub").write_text(Recorded.pem(Recorded.key()), encoding="utf-8")
        found = self.verifier.problems(tmp_path)
        assert "signature: does not verify under the release key" in found
        assert "attestation: no signature verifies under the release key" in found

    def test_a_modified_attestation_is_refused(self, tmp_path: Path) -> None:
        Recorded.build(tmp_path)
        path = tmp_path / "attestation.dsse.json"
        envelope = json.loads(path.read_text(encoding="utf-8"))
        body = base64.b64decode(envelope["payload"]).replace(
            b"slsa.dev/provenance/v1", b"slsa.dev/provenance/v9"
        )
        envelope["payload"] = base64.b64encode(body).decode()
        path.write_text(json.dumps(envelope), encoding="utf-8")
        assert self.verifier.problems(tmp_path) == [
            "attestation: no signature verifies under the release key"
        ]

    def test_an_attestation_signed_for_another_image_is_refused(self, tmp_path: Path) -> None:
        key = Recorded.build(tmp_path)
        Recorded.attest(tmp_path, key, "sha256:" + "2" * 64)
        assert self.verifier.problems(tmp_path) == [
            "attestation: is about a different digest than the image shipped"
        ]

    def test_a_flipped_byte_in_the_signature_is_refused(self, tmp_path: Path) -> None:
        Recorded.build(tmp_path)
        raw = bytearray(base64.b64decode((tmp_path / "signature.sig").read_text(encoding="utf-8")))
        raw[-1] ^= 0x01
        (tmp_path / "signature.sig").write_text(
            base64.b64encode(bytes(raw)).decode(), encoding="utf-8"
        )
        assert "signature: does not verify under the release key" in self.verifier.problems(
            tmp_path
        )

    def test_a_signature_that_is_not_for_a_container_image_is_refused_even_when_it_verifies(
        self, tmp_path: Path
    ) -> None:
        key = Recorded.build(tmp_path)
        payload = (
            (tmp_path / "signature.payload")
            .read_bytes()
            .replace(b"container image signature", b"something else")
        )
        (tmp_path / "signature.payload").write_bytes(payload)
        (tmp_path / "signature.sig").write_text(Recorded.sign(key, payload), encoding="utf-8")
        assert self.verifier.problems(tmp_path) == ["signature: not a container image signature"]

    def test_a_malleated_signature_with_s_out_of_range_is_refused_though_it_equals_the_valid_one_mod_n(
        self, tmp_path: Path
    ) -> None:
        Recorded.build(tmp_path)
        r, s = decode_dss_signature(
            base64.b64decode((tmp_path / "signature.sig").read_text(encoding="utf-8"))
        )
        order = Loaded.verifier().P256.N
        (tmp_path / "signature.sig").write_text(
            base64.b64encode(encode_dss_signature(r, s + order)).decode(), encoding="utf-8"
        )
        assert "signature: does not verify under the release key" in self.verifier.problems(
            tmp_path
        )

    @pytest.mark.parametrize(
        "missing",
        ["image.json", "cosign.pub", "signature.payload", "signature.sig", "attestation.dsse.json"],
    )
    def test_a_missing_record_file_is_refused_and_never_passes(
        self, tmp_path: Path, missing: str
    ) -> None:
        Recorded.build(tmp_path)
        (tmp_path / missing).unlink()
        assert self.verifier.problems(tmp_path) != []

    def test_the_command_line_refuses_a_modified_image_and_exits_one(self, tmp_path: Path) -> None:
        Recorded.build(tmp_path)
        (tmp_path / "cosign.pub").write_text(Recorded.pem(Recorded.key()), encoding="utf-8")
        run = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts/release/verify_artifacts.py"),
                "--image",
                str(tmp_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert run.returncode == 1 and "does not verify" in run.stdout

    def test_a_key_that_is_not_a_p256_public_key_is_refused(self, tmp_path: Path) -> None:
        Recorded.build(tmp_path)
        (tmp_path / "cosign.pub").write_text(
            "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n", encoding="utf-8"
        )
        assert self.verifier.problems(tmp_path) == ["cosign.pub: missing or not a P-256 public key"]
