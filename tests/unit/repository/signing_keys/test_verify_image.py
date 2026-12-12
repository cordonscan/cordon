"""The offline image verifier: a recorded signed image and its attestation verify, and each way of breaking one is refused.

The records are read from `tests/unit/data/image_signing` (made once by the script beside them, with the `cryptography`
package as the signer, then committed). The verifier under test is stdlib P-256, and so is this test: it imports nothing
outside the standard library, so it runs on every job whether or not that package is installed.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

from support import ROOT

RECORDS = ROOT / "tests" / "unit" / "data" / "image_signing"
REPOSITORY = "ghcr.io/cordonscan/cordon"
DIGEST = "sha256:" + hashlib.sha256(b"the image manifest").hexdigest()
CLI = [sys.executable, str(ROOT / "scripts/release/verify_artifacts.py"), "--image"]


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


class Der:
    """The two integers of an ECDSA signature, read and written as DER (what cosign records)."""

    @staticmethod
    def length(data: bytes, at: int) -> tuple[int, int]:
        first = data[at]
        if first < 0x80:
            return first, at + 1
        count = first & 0x7F
        return int.from_bytes(data[at + 1 : at + 1 + count], "big"), at + 1 + count

    @classmethod
    def decode(cls, data: bytes) -> tuple[int, int]:
        assert data[0] == 0x30
        _, at = cls.length(data, 1)
        numbers = []
        for _ in range(2):
            assert data[at] == 0x02
            size, start = cls.length(data, at + 1)
            numbers.append(int.from_bytes(data[start : start + size], "big"))
            at = start + size
        return numbers[0], numbers[1]

    @staticmethod
    def integer(value: int) -> bytes:
        body = value.to_bytes((value.bit_length() + 8) // 8, "big")
        return b"\x02" + Der.size(len(body)) + body

    @staticmethod
    def size(length: int) -> bytes:
        if length < 0x80:
            return bytes([length])
        raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
        return bytes([0x80 | len(raw)]) + raw

    @classmethod
    def encode(cls, r: int, s: int) -> bytes:
        body = cls.integer(r) + cls.integer(s)
        return b"\x30" + cls.size(len(body)) + body


class Recorded:
    """A folder holding what a release records for one image: a copy of the committed `valid` records, then the variant a case needs."""

    @staticmethod
    def build(directory: Path) -> None:
        shutil.copytree(RECORDS / "valid", directory, dirs_exist_ok=True)

    @classmethod
    def with_variant(cls, directory: Path, variant: str, *names: str) -> None:
        cls.build(directory)
        for name in names:
            shutil.copy(RECORDS / variant / name, directory / name)

    @staticmethod
    def command(directory: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run([*CLI, str(directory)], capture_output=True, text=True, check=False)


class TestTheRecordsAreWhatTheScriptSays:
    def test_the_folders_hold_exactly_the_files_the_cases_read(self) -> None:
        found = {
            path.relative_to(RECORDS).as_posix() for path in RECORDS.rglob("*") if path.is_file()
        }
        assert found == {
            "generate.py",
            *(
                f"valid/{n}"
                for n in (
                    "image.json",
                    "cosign.pub",
                    "signature.payload",
                    "signature.sig",
                    "attestation.dsse.json",
                )
            ),
            *(
                f"{v}/{n}"
                for v in ("other_digest", "other_repository", "other_type")
                for n in ("signature.payload", "signature.sig")
            ),
            "attestation_other_image/attestation.dsse.json",
            "other_key/cosign.pub",
        }

    def test_this_module_imports_no_package_that_is_not_the_standard_library_pytest_or_the_project(
        self,
    ) -> None:
        tree = ast.parse(
            (ROOT / "tests/unit/repository/signing_keys/test_verify_image.py").read_text(
                encoding="utf-8"
            )
        )
        names = {
            (node.module or "").split(".")[0]
            if isinstance(node, ast.ImportFrom)
            else alias.name.split(".")[0]
            for node in ast.walk(tree)
            if isinstance(node, (ast.Import, ast.ImportFrom))
            for alias in (node.names if isinstance(node, ast.Import) else [node])
        }
        assert names - set(sys.stdlib_module_names) == {"pytest", "support"}


class TestAcceptance:
    verifier = Loaded.verifier().ImageVerifier

    def test_a_recorded_signed_image_and_its_attestation_verify_offline(
        self, tmp_path: Path
    ) -> None:
        Recorded.build(tmp_path)
        assert self.verifier.problems(tmp_path) == []

    def test_the_command_line_accepts_it_and_exits_zero(self, tmp_path: Path) -> None:
        Recorded.build(tmp_path)
        run = Recorded.command(tmp_path)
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
        Recorded.with_variant(tmp_path, "other_digest", "signature.payload", "signature.sig")
        assert self.verifier.problems(tmp_path) == [
            "signature: signs a different digest than the image shipped"
        ]

    def test_a_signature_for_another_repository_is_refused_even_when_it_verifies(
        self, tmp_path: Path
    ) -> None:
        Recorded.with_variant(tmp_path, "other_repository", "signature.payload", "signature.sig")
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
        Recorded.with_variant(tmp_path, "other_key", "cosign.pub")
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
        Recorded.with_variant(tmp_path, "attestation_other_image", "attestation.dsse.json")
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
        Recorded.with_variant(tmp_path, "other_type", "signature.payload", "signature.sig")
        assert self.verifier.problems(tmp_path) == ["signature: not a container image signature"]

    def test_a_malleated_signature_with_s_out_of_range_is_refused_though_it_equals_the_valid_one_mod_n(
        self, tmp_path: Path
    ) -> None:
        Recorded.build(tmp_path)
        r, s = Der.decode(
            base64.b64decode((tmp_path / "signature.sig").read_text(encoding="utf-8"))
        )
        order = Loaded.verifier().P256.N
        (tmp_path / "signature.sig").write_text(
            base64.b64encode(Der.encode(r, s + order)).decode(), encoding="utf-8"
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
        Recorded.with_variant(tmp_path, "other_key", "cosign.pub")
        run = Recorded.command(tmp_path)
        assert run.returncode == 1 and "does not verify" in run.stdout

    def test_a_key_that_is_not_a_p256_public_key_is_refused(self, tmp_path: Path) -> None:
        Recorded.build(tmp_path)
        (tmp_path / "cosign.pub").write_text(
            "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n", encoding="utf-8"
        )
        assert self.verifier.problems(tmp_path) == ["cosign.pub: missing or not a P-256 public key"]
