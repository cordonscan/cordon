"""Model files by pinned hash: the pinned file is accepted, and a file nobody pinned, of another size, with another hash,
unsigned where a signer is pinned, signed by a key nobody pinned, or with a signature that does not verify, is refused
by its own code. Every model Cordon ships matches its pin, so a swapped model fails here."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from cordon_scanner.foundation.files.model_pins import PINS_FILE, ModelPins, ModelRefused
from cordon_scanner.foundation.paths import PackagePaths
from cordon_scanner.foundation.signatures.ecdsa import Ecdsa

BODY = b"a small model body\n" * 64


class Signer:
    """Test-only P-256 signing from the verifier's own curve arithmetic, with a fixed key and nonce (public inputs)."""

    SECRET = 0x1D2C3B4A59687786950A1B2C3D4E5F60718293A4B5C6D7E8F9011223344556
    NONCE = 0x2468ACE013579BDF2468ACE013579BDF2468ACE013579BDF2468ACE01357

    @classmethod
    def public(cls, secret: int | None = None) -> dict[str, str]:
        curve = Ecdsa.P256
        point = Ecdsa._shamir(curve, secret or cls.SECRET, 0, (curve.gx, curve.gy))
        assert point is not None
        return {"curve": "P-256", "x": f"{point[0]:064x}", "y": f"{point[1]:064x}"}

    @staticmethod
    def der_integer(value: int) -> bytes:
        body = value.to_bytes((value.bit_length() + 8) // 8, "big")
        return b"\x02" + bytes([len(body)]) + body

    @classmethod
    def sign(cls, message: bytes, secret: int | None = None) -> bytes:
        curve = Ecdsa.P256
        n = curve.n
        point = Ecdsa._shamir(curve, cls.NONCE, 0, (curve.gx, curve.gy))
        assert point is not None
        r = point[0] % n
        e = int.from_bytes(hashlib.sha256(message).digest(), "big")
        s = pow(cls.NONCE, -1, n) * (e + r * (secret or cls.SECRET)) % n
        body = cls.der_integer(r) + cls.der_integer(s)
        return b"\x30" + bytes([len(body)]) + body


class Kit:
    @staticmethod
    def model(tmp_path: Path, body: bytes = BODY, name: str = "adapter.bin") -> Path:
        path = tmp_path / name
        path.write_bytes(body)
        return path

    @staticmethod
    def pins(
        name: str = "adapter.bin", body: bytes = BODY, signer: str = "", keys: dict | None = None
    ) -> ModelPins:
        pin = {
            "sha256": hashlib.sha256(body).hexdigest(),
            "size": len(body),
            **({"signer": signer} if signer else {}),
        }
        return ModelPins({"models": {name: pin}, "keys": keys or {}})

    @staticmethod
    def signature(
        name: str = "adapter.bin", body: bytes = BODY, secret: int | None = None
    ) -> bytes:
        return Signer.sign(ModelPins.statement(name, hashlib.sha256(body).hexdigest()), secret)


class TestThePinnedFile:
    def test_is_accepted_with_its_sha256(self, tmp_path):
        assert Kit.pins().verify(Kit.model(tmp_path)) == hashlib.sha256(BODY).hexdigest()

    def test_signed_and_pinned_is_accepted(self, tmp_path):
        pins = Kit.pins(signer="judge-2026", keys={"judge-2026": Signer.public()})
        assert pins.verify(Kit.model(tmp_path), signature=Kit.signature())


class TestEachRefusal:
    @staticmethod
    def code(call) -> str:
        with pytest.raises(ModelRefused) as refused:
            call()
        return refused.value.code

    def test_a_file_nobody_pinned(self, tmp_path):
        path = Kit.model(tmp_path, name="other.bin")
        assert self.code(lambda: Kit.pins().verify(path)) == "no_pin"

    def test_another_size(self, tmp_path):
        path = Kit.model(tmp_path, BODY + b"x")
        assert self.code(lambda: Kit.pins().verify(path)) == "size"

    def test_another_hash_of_the_same_size(self, tmp_path):
        path = Kit.model(tmp_path, BODY[:-1] + b"?")
        assert self.code(lambda: Kit.pins().verify(path)) == "hash"

    def test_unsigned_where_a_signer_is_pinned(self, tmp_path):
        pins = Kit.pins(signer="judge-2026", keys={"judge-2026": Signer.public()})
        assert self.code(lambda: pins.verify(Kit.model(tmp_path))) == "unsigned"

    def test_a_signer_the_manifest_does_not_hold(self, tmp_path):
        pins = Kit.pins(signer="judge-2026")
        assert (
            self.code(lambda: pins.verify(Kit.model(tmp_path), signature=Kit.signature()))
            == "unknown_signer"
        )

    def test_a_signature_by_another_key(self, tmp_path):
        pins = Kit.pins(signer="judge-2026", keys={"judge-2026": Signer.public()})
        forged = Kit.signature(secret=Signer.SECRET + 1)
        assert self.code(lambda: pins.verify(Kit.model(tmp_path), signature=forged)) == "signature"

    def test_a_good_signature_for_another_name(self, tmp_path):
        pins = Kit.pins(signer="judge-2026", keys={"judge-2026": Signer.public()})
        moved = Kit.signature(name="renamed.bin")
        assert self.code(lambda: pins.verify(Kit.model(tmp_path), signature=moved)) == "signature"

    def test_a_malformed_signature(self, tmp_path):
        pins = Kit.pins(signer="judge-2026", keys={"judge-2026": Signer.public()})
        assert (
            self.code(lambda: pins.verify(Kit.model(tmp_path), signature=b"\x30\x00"))
            == "signature"
        )

    @pytest.mark.parametrize(
        "pin",
        [
            {"sha256": "x", "size": 1},
            {"sha256": "a" * 64, "size": -1},
            {"sha256": "a" * 64, "size": True},
        ],
    )
    def test_a_malformed_pin_refuses_the_whole_manifest(self, pin):
        with pytest.raises(ValueError, match="is not a sha256"):
            ModelPins({"models": {"m": pin}, "keys": {}})


class TestTheShippedModels:
    def test_the_pin_file_ships_in_the_package_data(self):
        assert PINS_FILE.is_file()

    def test_every_shipped_verdict_and_code_model_matches_its_pin(self):
        data = PackagePaths.data("detect")
        shipped = sorted([*data.glob("verdict*.json.gz"), data / "code_model.json.gz"])
        assert shipped and all(path.is_file() for path in shipped)
        pins = ModelPins.shipped()
        for path in shipped:
            pins.verify(path)
        assert sorted(pins.models) == sorted(path.name for path in shipped)
