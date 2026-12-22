"""BP-15-14: the wheel, the sdist and the vsix are checked against the release's public key, and a signature that does
not verify, is missing or is another key's is refused.

The signer here is plain P-256 arithmetic in the standard library, so the verifier is checked against a signature it shares
no code with, and the test needs no `cryptography`."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

from support import ROOT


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


class Built:
    """The release directory the artifact verifier's own tests build, loaded from that module."""

    @staticmethod
    def release() -> type:
        spec = importlib.util.spec_from_file_location(
            "release_artifacts_kit",
            ROOT / "tests" / "unit" / "repository" / "release" / "test_verify_artifacts.py",
        )
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.Release  # type: ignore[no-any-return]


Release = Built.release()


class Signer:
    """ECDSA over P-256 with SHA-256, the signing half the verifier does not have; deterministic, for tests only."""

    module = Loaded.verifier()

    @classmethod
    def public(cls, secret: int) -> tuple[int, int]:
        point = cls.module.P256._mul(secret, cls.module.P256.G)
        assert point is not None
        return point

    @classmethod
    def pem(cls, secret: int) -> str:
        x, y = cls.public(secret)
        der = cls.module.P256.SPKI + b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")
        return (
            "-----BEGIN PUBLIC KEY-----\n"
            + base64.b64encode(der).decode()
            + "\n-----END PUBLIC KEY-----\n"
        )

    @staticmethod
    def der_int(value: int) -> bytes:
        body = value.to_bytes((value.bit_length() + 8) // 8, "big")
        return b"\x02" + bytes([len(body)]) + body

    @classmethod
    def sign(cls, secret: int, message: bytes) -> str:
        p256 = cls.module.P256
        z = int.from_bytes(hashlib.sha256(message).digest(), "big")
        counter = 0
        while True:
            k = (
                int.from_bytes(
                    hashlib.sha256(b"%d|%d|" % (secret, counter) + message).digest(), "big"
                )
                % p256.N
            )
            counter += 1
            point = p256._mul(k, p256.G) if k else None
            if point is None:
                continue
            r = point[0] % p256.N
            s = pow(k, -1, p256.N) * (z + r * secret) % p256.N
            if r and s:
                body = cls.der_int(r) + cls.der_int(s)
                return base64.b64encode(b"\x30" + bytes([len(body)]) + body).decode()

    @classmethod
    def sign_release(cls, directory: Path, secret: int, artifacts: list[Path]) -> None:
        for path in artifacts:
            path.with_name(path.name + ".sig").write_text(
                cls.sign(secret, path.read_bytes()) + "\n", encoding="utf-8"
            )


SECRET, OTHER = (
    0x1D5E9A3C77B14F0A55E6C2D9A83B0F6E4C71A8D2B93E5F60718A4C2D9E3B7F15,
    0x2A4C6E8091B3D5F7192B3D4F5A6B7C8D9E0F1A2B3C4D5E6F708192A3B4C5D6E7,
)


class TestTheArtifactSignatures:
    verifier = Loaded.verifier().ArtifactVerifier
    key = Signer.public(SECRET)

    def release(self, directory: Path) -> list[Path]:
        artifacts = Release.build(directory)
        Signer.sign_release(directory, SECRET, artifacts)
        return artifacts

    def test_a_signed_release_verifies_under_its_key(self, tmp_path: Path) -> None:
        self.release(tmp_path)
        assert self.verifier.problems(tmp_path, self.key) == []

    def test_without_a_key_the_signatures_are_not_asked_for(self, tmp_path: Path) -> None:
        Release.build(tmp_path)
        assert self.verifier.problems(tmp_path) == []

    @pytest.mark.parametrize("index", [0, 1, 2], ids=["wheel", "vsix", "sdist"])
    def test_an_artifact_with_no_signature_is_refused(self, tmp_path: Path, index: int) -> None:
        artifact = self.release(tmp_path)[index]
        artifact.with_name(artifact.name + ".sig").unlink()
        assert f"{artifact.name}: no signature ({artifact.name}.sig)" in self.verifier.problems(
            tmp_path, self.key
        )

    @pytest.mark.parametrize("index", [0, 1, 2], ids=["wheel", "vsix", "sdist"])
    def test_an_artifact_changed_after_signing_is_refused_though_its_statement_and_sums_were_remade(
        self, tmp_path: Path, index: int
    ) -> None:
        artifacts = self.release(tmp_path)
        artifact = artifacts[index]
        artifact.write_bytes(artifact.read_bytes() + b"\x00")
        Release.attest(
            tmp_path, artifacts
        )  # the sums and statements now describe the changed bytes
        found = self.verifier.problems(tmp_path, self.key)
        assert f"{artifact.name}: the signature does not verify under the release key" in found

    def test_a_signature_by_another_key_is_refused(self, tmp_path: Path) -> None:
        artifacts = self.release(tmp_path)
        Signer.sign_release(tmp_path, OTHER, artifacts)
        found = self.verifier.problems(tmp_path, self.key)
        assert len(found) == 3 and all(
            "does not verify under the release key" in line for line in found
        )

    def test_a_signature_that_is_not_base64_is_refused(self, tmp_path: Path) -> None:
        wheel = self.release(tmp_path)[0]
        wheel.with_name(wheel.name + ".sig").write_text("not base64 !!", encoding="utf-8")
        assert f"{wheel.name}: the signature is not base64" in self.verifier.problems(
            tmp_path, self.key
        )

    def test_the_signature_of_another_artifact_is_refused(self, tmp_path: Path) -> None:
        wheel, vsix, _ = self.release(tmp_path)
        wheel.with_name(wheel.name + ".sig").write_text(
            vsix.with_name(vsix.name + ".sig").read_text(encoding="utf-8"), encoding="utf-8"
        )
        found = self.verifier.problems(tmp_path, self.key)
        assert found == [f"{wheel.name}: the signature does not verify under the release key"]


class TestTheCommandLine:
    script = str(ROOT / "scripts" / "release" / "verify_artifacts.py")

    def run(self, *args: str) -> tuple[int, str]:
        done = subprocess.run(
            [sys.executable, "-I", self.script, *args], capture_output=True, text=True, check=False
        )
        return done.returncode, done.stdout.strip()

    def test_the_key_is_taken_from_the_command_line_and_a_modified_artifact_exits_one(
        self, tmp_path: Path
    ) -> None:
        release, keys = tmp_path / "dist", tmp_path / "release.pub"
        release.mkdir()
        artifacts = Release.build(release)
        Signer.sign_release(release, SECRET, artifacts)
        keys.write_text(Signer.pem(SECRET), encoding="utf-8")
        assert self.run(str(release), "--key", str(keys)) == (0, "every artifact verifies")
        artifacts[0].write_bytes(artifacts[0].read_bytes() + b"x")
        code, said = self.run(str(release), "--key", str(keys))
        assert code == 1 and "does not verify under the release key" in said

    def test_a_key_that_is_not_a_p256_public_key_is_refused(self, tmp_path: Path) -> None:
        release, keys = tmp_path / "dist", tmp_path / "release.pub"
        release.mkdir()
        Release.build(release)
        keys.write_text(
            "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n", encoding="utf-8"
        )
        assert self.run(str(release), "--key", str(keys)) == (
            1,
            "--key: missing or not a P-256 public key",
        )


class Script:
    """`scripts/release/sign_artifacts.py`, loaded by path (it imports the verifier beside it)."""

    @staticmethod
    def load() -> ModuleType:
        spec = importlib.util.spec_from_file_location(
            "sign_artifacts", ROOT / "scripts" / "release" / "sign_artifacts.py"
        )
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module


class TestTheSigner:
    signing = Script.load().ArtifactSigning
    #: RFC 6979 appendix A.2.5: the P-256 key, the message "sample", SHA-256, and the signature the standard gives.
    RFC_KEY = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
    RFC_R = 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716
    RFC_S = 0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8

    def test_the_signature_is_the_one_the_standard_gives_for_its_test_vector(self) -> None:
        der = self.signing.sign(self.RFC_KEY, b"sample")
        r, s = Loaded.verifier().P256._rs(der)
        assert (r, s) == (self.RFC_R, self.RFC_S)

    def test_signing_twice_gives_the_same_bytes(self) -> None:
        assert self.signing.sign(SECRET, b"x" * 100) == self.signing.sign(SECRET, b"x" * 100)
        assert self.signing.sign(SECRET, b"x" * 100) != self.signing.sign(SECRET, b"y" * 100)

    def test_what_the_script_signs_verifies_under_the_public_key_it_prints(
        self, tmp_path: Path
    ) -> None:
        Release.build(tmp_path)
        assert len(self.signing.sign_all(tmp_path, SECRET)) == 3
        key = Loaded.verifier().P256.key(self.signing.public_pem(SECRET))
        assert key == Signer.public(SECRET)
        assert Loaded.verifier().ArtifactVerifier.problems(tmp_path, key) == []

    @pytest.mark.parametrize("text", ["", "zz" * 32, "00" * 32, "ab" * 31, "ab" * 33])
    def test_a_key_that_is_not_a_scalar_of_64_hex_digits_is_refused(self, text: str) -> None:
        with pytest.raises(SystemExit):
            self.signing.secret(text)

    def test_the_command_signs_a_directory_and_prints_the_public_key(self, tmp_path: Path) -> None:
        Release.build(tmp_path)
        script = str(ROOT / "scripts" / "release" / "sign_artifacts.py")
        env = {"CORDON_RELEASE_SIGNING_KEY": f"{SECRET:064x}"}
        done = subprocess.run(
            [sys.executable, script, str(tmp_path)],
            capture_output=True,
            text=True,
            check=False,
            env=env,
            cwd=ROOT,
        )
        assert done.returncode == 0 and done.stdout.split() == sorted(
            p.name + ".sig"
            for p in tmp_path.iterdir()
            if p.name.endswith((".whl", ".tar.gz", ".vsix"))
        )
        shown = subprocess.run(
            [sys.executable, script, "--public"],
            capture_output=True,
            text=True,
            check=False,
            env=env,
            cwd=ROOT,
        )
        assert shown.stdout == Signer.pem(SECRET)
        missing = subprocess.run(
            [sys.executable, script, str(tmp_path)],
            capture_output=True,
            text=True,
            check=False,
            env={},
            cwd=ROOT,
        )
        assert missing.returncode == 2

    def test_a_signature_the_cryptography_library_makes_verifies_here_and_the_other_way(
        self, tmp_path: Path
    ) -> None:
        ec = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ec")
        from cryptography.hazmat.primitives import hashes, serialization

        private = ec.derive_private_key(SECRET, ec.SECP256R1())
        public = private.public_key()
        message = b"a release artefact" * 50
        assert Loaded.verifier().P256.verify(
            Signer.public(SECRET), message, private.sign(message, ec.ECDSA(hashes.SHA256()))
        )
        public.verify(self.signing.sign(SECRET, message), message, ec.ECDSA(hashes.SHA256()))
        assert serialization  # the import above is what proves the library is present
