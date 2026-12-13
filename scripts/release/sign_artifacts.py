#!/usr/bin/env python3
"""Sign each shipped artifact of a release with the release's P-256 key (BP-15-14).

A RELEASE-side script, never imported by the scanner. For every wheel, sdist and vsix in a directory it writes
`<artifact>.sig`: the base64 DER ECDSA (P-256, SHA-256) signature of the artifact's bytes, which
`scripts/release/verify_artifacts.py DIR --key release.pub` checks with the standard library alone.

The private key (PEM) is read from `CORDON_RELEASE_SIGNING_KEY`; it is never written to disk and never printed. Signing uses
`cryptography`, which the release environment installs from `ci/release-signing-requirements.txt` and which never ships.

    CORDON_RELEASE_SIGNING_KEY="$(cat release.pem)" python3 scripts/release/sign_artifacts.py dist
"""

from __future__ import annotations

import base64
import os
import sys
from pathlib import Path

KINDS = (".whl", ".tar.gz", ".vsix")


class ArtifactSigning:
    @staticmethod
    def sign_all(directory: Path, pem: bytes) -> list[Path]:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        key = serialization.load_pem_private_key(pem, password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
            raise SystemExit("CORDON_RELEASE_SIGNING_KEY must be a P-256 private key in PEM")
        written = []
        for artifact in sorted(p for p in directory.iterdir() if p.name.endswith(KINDS)):
            signature = key.sign(artifact.read_bytes(), ec.ECDSA(hashes.SHA256()))
            target = artifact.with_name(artifact.name + ".sig")
            target.write_text(base64.b64encode(signature).decode() + "\n", encoding="utf-8")
            written.append(target)
        if not written:
            raise SystemExit("no artifact to sign")
        return written


if __name__ == "__main__":
    secret = os.environ.get("CORDON_RELEASE_SIGNING_KEY", "").strip()
    if not secret:
        print("CORDON_RELEASE_SIGNING_KEY is not set", file=sys.stderr)
        sys.exit(2)
    done = ArtifactSigning.sign_all(
        Path(sys.argv[1] if len(sys.argv) > 1 else "dist"), secret.encode()
    )
    print("\n".join(path.name for path in done))
