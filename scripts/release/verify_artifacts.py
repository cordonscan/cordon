#!/usr/bin/env python3
"""Verify the shipped artifacts of a release, independently of the scanner (BP-15-14).

Stdlib only and importing nothing from `cordon_scanner`, so a checker that shares no code with the release builds nothing
the release could hide a defect in. For a directory holding the wheels, the sdist and the vsix it checks that:

- `SHA256SUMS` lists every artifact and nothing else, and each digest is that file's;
- each artifact has an in-toto statement (`<artifact>.intoto.json`) whose subject names the artifact with its digest;
- each artifact opens as what its name says (a wheel and a vsix as a zip, the sdist as a gzip tar).

It refuses a modified artifact, a missing or extra one and a statement about different bytes. Given the release's public
key (`--key release.pub`, a P-256 key in PEM, which the verifier is handed and never reads from the directory it checks) it
also requires `<artifact>.sig` beside each artifact: the base64 DER ECDSA signature of the artifact's bytes under that
key; a missing, malformed or non-verifying signature is refused. The keyless signature on a statement needs the signer's
identity and the transparency log, and is done by `gh attestation verify` against the published bundle.

    python3 scripts/release/verify_artifacts.py dist
    python3 scripts/release/verify_artifacts.py dist --key release.pub
    python3 scripts/release/verify_artifacts.py --image DIR

`--image` verifies a recorded signed container image offline (`ImageVerifier`): the cosign signature over the image's
digest and the in-toto attestation, both against the release's public key, with no registry and no network.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
import tarfile
import zipfile
from pathlib import Path


class ArtifactVerifier:
    """`problems(directory)`: why a release directory is not acceptable; empty when it is."""

    KINDS = (".whl", ".tar.gz", ".vsix")
    SUMS = "SHA256SUMS"
    STATEMENT = ".intoto.json"
    SIGNATURE = ".sig"

    @classmethod
    def problems(cls, directory: Path, key: tuple[int, int] | None = None) -> list[str]:
        artifacts = sorted(p for p in directory.iterdir() if p.name.endswith(cls.KINDS))
        if not artifacts:
            return ["no artifact to verify"]
        digests = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in artifacts}
        found = cls._sums(directory / cls.SUMS)
        found_problems = [f"{name}: not in {cls.SUMS}" for name in digests if name not in found]
        found_problems += [
            f"{name}: listed in {cls.SUMS} but not shipped" for name in found if name not in digests
        ]
        found_problems += [
            f"{n}: digest differs from {cls.SUMS}"
            for n, d in digests.items()
            if n in found and found[n] != d
        ]
        for path in artifacts:
            found_problems += cls._statement(directory, path.name, digests[path.name])
            found_problems += cls._opens(path)
            if key is not None:
                found_problems += cls._signed(path, key)
        return found_problems

    @classmethod
    def _signed(cls, path: Path, key: tuple[int, int]) -> list[str]:
        """The artifact's own bytes verify under `key` with the signature beside it."""
        sig = path.with_name(path.name + cls.SIGNATURE)
        try:
            signature = base64.b64decode(sig.read_text(encoding="utf-8").strip(), validate=True)
        except OSError:
            return [f"{path.name}: no signature ({sig.name})"]
        except ValueError:
            return [f"{path.name}: the signature is not base64"]
        if not P256.verify(key, path.read_bytes(), signature):
            return [f"{path.name}: the signature does not verify under the release key"]
        return []

    @classmethod
    def _sums(cls, path: Path) -> dict[str, str]:
        if not path.is_file():
            return {}
        out: dict[str, str] = {}
        for line in path.read_text(encoding="utf-8").splitlines():
            digest, _, name = line.partition("  ")
            if len(digest) == 64 and name:
                out[name] = digest
        return out

    @classmethod
    def _statement(cls, directory: Path, name: str, digest: str) -> list[str]:
        path = directory / (name + cls.STATEMENT)
        if not path.is_file():
            return [f"{name}: no statement"]
        try:
            statement = json.loads(path.read_text(encoding="utf-8"))
            subjects = statement["subject"]
            matched = any(s["name"] == name and s["digest"]["sha256"] == digest for s in subjects)
        except (ValueError, KeyError, TypeError):
            return [f"{name}: the statement is not an in-toto statement"]
        return [] if matched else [f"{name}: the statement is about different bytes"]

    @classmethod
    def _opens(cls, path: Path) -> list[str]:
        try:
            if path.name.endswith(".tar.gz"):
                with tarfile.open(path, "r:gz") as archive:
                    archive.getmembers()
            else:
                with zipfile.ZipFile(path) as archive:
                    if archive.testzip() is not None:
                        return [f"{path.name}: a member fails its checksum"]
        except (tarfile.TarError, zipfile.BadZipFile, OSError, EOFError):
            return [
                f"{path.name}: does not open as {'a gzip tar' if path.name.endswith('.tar.gz') else 'a zip'}"
            ]
        return []


class P256:
    """ECDSA over P-256 with SHA-256, verification only, in the standard library (no signer's code is shared with it)."""

    P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
    N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    A = P - 3
    B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
    G = (
        0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    )
    #: The fixed DER header of a P-256 SubjectPublicKeyInfo, followed by the 65-byte uncompressed point.
    SPKI = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")

    @classmethod
    def key(cls, pem: str) -> tuple[int, int] | None:
        body = "".join(line for line in pem.splitlines() if line and not line.startswith("-----"))
        try:
            der = base64.b64decode(body, validate=True)
        except ValueError:
            return None
        if (
            len(der) != len(cls.SPKI) + 65
            or not der.startswith(cls.SPKI)
            or der[len(cls.SPKI)] != 4
        ):
            return None
        point = (int.from_bytes(der[-64:-32], "big"), int.from_bytes(der[-32:], "big"))
        on_curve = (point[1] ** 2 - (point[0] ** 3 + cls.A * point[0] + cls.B)) % cls.P == 0
        return point if on_curve and point[0] < cls.P and point[1] < cls.P else None

    @classmethod
    def verify(cls, key: tuple[int, int], message: bytes, der_signature: bytes) -> bool:
        rs = cls._rs(der_signature)
        if rs is None:
            return False
        r, s = rs
        if not (0 < r < cls.N and 0 < s < cls.N):
            return False
        z = int.from_bytes(hashlib.sha256(message).digest(), "big")
        w = pow(s, -1, cls.N)
        point = cls._add(cls._mul(z * w % cls.N, cls.G), cls._mul(r * w % cls.N, key))
        return point is not None and point[0] % cls.N == r

    @staticmethod
    def _rs(der: bytes) -> tuple[int, int] | None:
        try:
            if der[0] != 0x30 or der[1] != len(der) - 2 or der[2] != 2:
                return None
            rl = der[3]
            r = der[4 : 4 + rl]
            if der[4 + rl] != 2 or der[5 + rl] != len(der) - 6 - rl:
                return None
            s = der[6 + rl :]
        except IndexError:
            return None
        return int.from_bytes(r, "big"), int.from_bytes(s, "big")

    @classmethod
    def _add(cls, p: tuple[int, int] | None, q: tuple[int, int] | None) -> tuple[int, int] | None:
        if p is None or q is None:
            return p or q
        if p[0] == q[0]:
            if (p[1] + q[1]) % cls.P == 0:
                return None
            slope = (3 * p[0] * p[0] + cls.A) * pow(2 * p[1], -1, cls.P) % cls.P
        else:
            slope = (q[1] - p[1]) * pow(q[0] - p[0], -1, cls.P) % cls.P
        x = (slope * slope - p[0] - q[0]) % cls.P
        return x, (slope * (p[0] - x) - p[1]) % cls.P

    @classmethod
    def _mul(cls, k: int, point: tuple[int, int]) -> tuple[int, int] | None:
        out: tuple[int, int] | None = None
        addend: tuple[int, int] | None = point
        while k:
            if k & 1:
                out = cls._add(out, addend)
            addend = cls._add(addend, addend)
            k >>= 1
        return out


class ImageVerifier:
    """A recorded signed image, checked offline: `problems(directory)` is empty when the image is acceptable.

    The directory holds what a release records for one image: `image.json` (`repository` and `digest`, the image as
    shipped), `cosign.pub` (the release's public key), `signature.payload` (the bytes cosign signed: the simple-signing
    payload) with `signature.sig` (its base64 DER ECDSA signature), and `attestation.dsse.json` (a DSSE envelope of an
    in-toto statement). It checks the payload names this repository and digest, the signature verifies under the key,
    the attestation's signature over its pre-authentication encoding verifies, and its subject is this digest. Keyless
    signatures (a Fulcio certificate and a Rekor entry) are not checked here: that needs the trust root and the log."""

    PAYLOAD_TYPE = "application/vnd.in-toto+json"
    SIGNATURE_TYPE = "cosign container image signature"
    DIGEST = "sha256:"
    NO_IMAGE = "image.json: the recorded image is missing or is not a repository and a digest"

    @classmethod
    def problems(cls, directory: Path) -> list[str]:
        try:
            image = json.loads((directory / "image.json").read_text(encoding="utf-8"))
            repository, digest = image["repository"], image["digest"]
            valid = isinstance(repository, str) and isinstance(digest, str)
            valid = valid and digest.startswith(cls.DIGEST) and len(digest) == len(cls.DIGEST) + 64
        except (OSError, ValueError, KeyError, TypeError):
            return [cls.NO_IMAGE]
        if not valid:
            return [cls.NO_IMAGE]
        key = cls._key(directory)
        if key is None:
            return ["cosign.pub: missing or not a P-256 public key"]
        return cls._signature(directory, key, repository, digest) + cls._attestation(
            directory, key, digest
        )

    @classmethod
    def _key(cls, directory: Path) -> tuple[int, int] | None:
        try:
            return P256.key((directory / "cosign.pub").read_text(encoding="utf-8"))
        except OSError:
            return None

    @classmethod
    def _signature(
        cls, directory: Path, key: tuple[int, int], repository: str, digest: str
    ) -> list[str]:
        try:
            payload = (directory / "signature.payload").read_bytes()
            text = (directory / "signature.sig").read_text(encoding="utf-8").strip()
            signature = base64.b64decode(text, validate=True)
            critical = json.loads(payload)["critical"]
            named = critical["image"]["docker-manifest-digest"]
            reference = critical["identity"]["docker-reference"]
            kind = critical["type"]
        except (OSError, ValueError, KeyError, TypeError):
            return ["signature: missing or not a cosign signature of an image"]
        found = []
        if kind != cls.SIGNATURE_TYPE:
            found.append("signature: not a container image signature")
        if named != digest:
            found.append("signature: signs a different digest than the image shipped")
        if reference != repository:
            found.append("signature: signs a different repository than the image shipped")
        if not P256.verify(key, payload, signature):
            found.append("signature: does not verify under the release key")
        return found

    @classmethod
    def _attestation(cls, directory: Path, key: tuple[int, int], digest: str) -> list[str]:
        try:
            envelope = json.loads((directory / "attestation.dsse.json").read_text(encoding="utf-8"))
            body = base64.b64decode(envelope["payload"], validate=True)
            kind = envelope["payloadType"]
            signatures = [
                base64.b64decode(item["sig"], validate=True) for item in envelope["signatures"]
            ]
            subjects = json.loads(body)["subject"]
            wanted = digest[len(cls.DIGEST) :]
            about = any(isinstance(s, dict) and s["digest"]["sha256"] == wanted for s in subjects)
        except (OSError, ValueError, KeyError, TypeError):
            return ["attestation: missing or not a signed in-toto statement"]
        found = []
        pae = b"DSSEv1 %d %s %d %s" % (len(kind.encode()), kind.encode(), len(body), body)
        if kind != cls.PAYLOAD_TYPE:
            found.append("attestation: not an in-toto payload")
        if not any(P256.verify(key, pae, signature) for signature in signatures):
            found.append("attestation: no signature verifies under the release key")
        if not about:
            found.append("attestation: is about a different digest than the image shipped")
        return found


if __name__ == "__main__":
    if sys.argv[1:2] == ["--image"]:
        found = ImageVerifier.problems(Path(sys.argv[2]))
        print("\n".join(found) if found else "the image verifies")
        sys.exit(1 if found else 0)
    args = sys.argv[1:]
    release_key = None
    if "--key" in args:
        at = args.index("--key")
        try:
            release_key = P256.key(Path(args[at + 1]).read_text(encoding="utf-8"))
        except (IndexError, OSError):
            release_key = None
        if release_key is None:
            print("--key: missing or not a P-256 public key")
            sys.exit(1)
        del args[at : at + 2]
    found = ArtifactVerifier.problems(Path(args[0] if args else "dist"), release_key)
    print("\n".join(found) if found else "every artifact verifies")
    sys.exit(1 if found else 0)
