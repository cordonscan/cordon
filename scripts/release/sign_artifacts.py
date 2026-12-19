#!/usr/bin/env python3
"""Sign each shipped artifact of a release with the release's P-256 key (BP-15-14), in the standard library alone.

A RELEASE-side script, never imported by the scanner. For every wheel, sdist and vsix in a directory it writes
`<artifact>.sig`: the base64 DER ECDSA (P-256, SHA-256) signature of the artifact's bytes, which
`scripts/release/verify_artifacts.py DIR --key release.pub` checks with the standard library alone. The signature is
deterministic (RFC 6979), so a re-run on the same bytes gives the same file.

The private key is read from `CORDON_RELEASE_SIGNING_KEY`: the 32-byte private scalar as 64 hex digits (the same form
as the advisory bundle's seed). It is never written to disk and never printed. The curve arithmetic is the verifier's
own (`verify_artifacts.P256`), not constant-time: it runs once, in the release job, over files that are public.

    CORDON_RELEASE_SIGNING_KEY=<64 hex digits> python3 scripts/release/sign_artifacts.py dist
    CORDON_RELEASE_SIGNING_KEY=<64 hex digits> python3 scripts/release/sign_artifacts.py --public    # release.pub, PEM
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import importlib.util
import os
import sys
from pathlib import Path
from typing import Any

KINDS = (".whl", ".tar.gz", ".vsix")


class Beside:
    """The verifier in the repository's release scripts, loaded by its path: the signer and the verifier share one curve and no other code."""

    @staticmethod
    def p256() -> Any:
        root = next(
            (p for p in (Path.cwd(), *Path.cwd().parents) if (p / "scripts" / "release").is_dir()),
            None,
        )
        if root is None:
            raise SystemExit("run this from inside the Cordon repository")
        spec = importlib.util.spec_from_file_location(
            "verify_artifacts", root / "scripts" / "release" / "verify_artifacts.py"
        )
        if spec is None or spec.loader is None:
            raise SystemExit("scripts/release/verify_artifacts.py is missing")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.P256


P256 = Beside.p256()


class ArtifactSigning:
    @staticmethod
    def secret(text: str) -> int:
        """The private scalar from 64 hex digits; anything else is refused."""
        try:
            value = int(text.strip(), 16)
        except ValueError:
            value = 0
        if len(text.strip()) != 64 or not 0 < value < P256.N:
            raise SystemExit(
                "CORDON_RELEASE_SIGNING_KEY must be a P-256 private scalar as 64 hex digits"
            )
        return value

    @staticmethod
    def public_pem(secret: int) -> str:
        point = P256._mul(secret, P256.G)
        if point is None:
            raise SystemExit("that scalar has no public key")
        der = P256.SPKI + b"\x04" + point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big")
        body = base64.b64encode(der).decode()
        return f"-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n"

    @staticmethod
    def _nonce(secret: int, digest: bytes) -> int:
        """RFC 6979 section 3.2 for P-256 and SHA-256: the same key and message always give the same nonce."""
        x = secret.to_bytes(32, "big")
        h = (int.from_bytes(digest, "big") % P256.N).to_bytes(32, "big")
        v, k = b"\x01" * 32, b"\x00" * 32
        k = hmac.new(k, v + b"\x00" + x + h, hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()
        k = hmac.new(k, v + b"\x01" + x + h, hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()
        while True:
            v = hmac.new(k, v, hashlib.sha256).digest()
            candidate = int.from_bytes(v, "big")
            if 0 < candidate < P256.N:
                return candidate
            k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
            v = hmac.new(k, v, hashlib.sha256).digest()

    @staticmethod
    def _der(value: int) -> bytes:
        body = value.to_bytes((value.bit_length() + 8) // 8, "big")
        return b"\x02" + bytes([len(body)]) + body

    @classmethod
    def sign(cls, secret: int, message: bytes) -> bytes:
        """The DER ECDSA signature of `message` under the private scalar."""
        digest = hashlib.sha256(message).digest()
        z = int.from_bytes(digest, "big")
        k = cls._nonce(secret, digest)
        point = P256._mul(k, P256.G)
        if point is None:
            raise SystemExit("the nonce has no point; sign again")
        r = point[0] % P256.N
        s = pow(k, -1, P256.N) * (z + r * secret) % P256.N
        if not r or not s:
            raise SystemExit("the signature came out zero; sign again with another artifact set")
        body = cls._der(r) + cls._der(s)
        return b"\x30" + bytes([len(body)]) + body

    @classmethod
    def sign_all(cls, directory: Path, secret: int) -> list[Path]:
        written = []
        for artifact in sorted(p for p in directory.iterdir() if p.name.endswith(KINDS)):
            target = artifact.with_name(artifact.name + ".sig")
            signature = cls.sign(secret, artifact.read_bytes())
            target.write_text(base64.b64encode(signature).decode() + "\n", encoding="utf-8")
            written.append(target)
        if not written:
            raise SystemExit("no artifact to sign")
        return written


if __name__ == "__main__":
    raw = os.environ.get("CORDON_RELEASE_SIGNING_KEY", "")
    if not raw.strip():
        print("CORDON_RELEASE_SIGNING_KEY is not set", file=sys.stderr)
        sys.exit(2)
    scalar = ArtifactSigning.secret(raw)
    if sys.argv[1:2] == ["--public"]:
        print(ArtifactSigning.public_pem(scalar), end="")
    else:
        done = ArtifactSigning.sign_all(Path(sys.argv[1] if len(sys.argv) > 1 else "dist"), scalar)
        print("\n".join(path.name for path in done))
