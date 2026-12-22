#!/usr/bin/env python3
"""Generate Cordon's signing keys: the feed's root and online roles, the advisory-bundle key and the sandbox's two keys.

A RELEASE-side script, run once by the maintainer and again only to rotate. Never imported by the
scanner, never run during a scan. Run it on a machine with no network, ideally in a container:

    printf 'FROM python:3.13-slim\\nRUN pip install cryptography\\n' | docker build -t cordon-ceremony -
    docker run --rm --network none -v "$PWD:/src:ro" -v "$HOME/cordon-keys:/out" cordon-ceremony \\
      python /src/scripts/key_ceremony.py --out /out

The image is built with `cryptography` first, so the ceremony itself runs with the network off.
What it writes:

    <out>/private/root-1.seed ... root-N.seed    OFFLINE. Each on separate storage, never online.
    <out>/private/timestamp.seed, snapshot.seed, targets.seed
                                                 ONLINE. The cloud's FEED_*_KEYS secrets.
    <out>/private/advisories.seed                The release workflow's CORDON_DB_SIGNING_KEY.
    <out>/private/analysis-root.pem              OFFLINE. The isolated analysis service's root (ECDSA P-256, PKCS#8):
                                                 it signs the service's revocation lists. Never online.
    <out>/private/guest-images.seed              OFFLINE. Signs the sandbox's guest-image manifest at each release
                                                 (`sign_image_manifest.py` in the backend's host image tools).
    <out>/public/feed-root.json                  Commit to src/cordon_scanner/intel/data/.
    <out>/public/advisory-signing-key.json       Commit to src/cordon_scanner/intel/data/.
    <out>/public/analysis-root.pub               The root's public half (DER SubjectPublicKeyInfo): the sandbox host's
                                                 root_public_key build input; its sha256 is the host lock's
                                                 analysis_root_public_key_sha256.
    <out>/public/guest-image-key.json            The image key's public half: the host's image_key_hex.
    <out>/public/fingerprints.txt                What `docs/12-SIGNING-KEYS.md` will publish.

The output directory must not be inside a git working tree: a private seed one `git add -A` away
from a public repository is how signing keys leak. Private files are created mode 0600 and the
seeds are never printed. Every public file is verified against the package's own verifier before
the script reports success, so what is committed is what a client will accept.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import sys
import time
from pathlib import Path
from typing import Any, cast

ROOT = next(
    (p for p in (Path.cwd(), *Path.cwd().parents) if (p / "src" / "cordon_scanner").is_dir()), None
) or sys.exit("run this from inside the Cordon repository")

ROLE_LIFETIME_DAYS = 365


class KeyCeremony:
    """One run of the ceremony: fresh keys, a self-signed root, verified output."""

    ONLINE_ROLES = ("timestamp", "snapshot", "targets")

    def __init__(
        self,
        out: Path,
        *,
        root_keys: int = 3,
        threshold: int = 2,
        now: float | None = None,
        dev: bool = False,
    ) -> None:
        if not 1 <= threshold <= root_keys:
            raise ValueError("the root threshold must be between 1 and the number of root keys")
        self.out = out
        self.root_keys = root_keys
        self.threshold = threshold
        self.now = time.time() if now is None else now
        self.dev = dev

    @staticmethod
    def inside_git_tree(path: Path) -> bool:
        current = path.resolve()
        return any((candidate / ".git").exists() for candidate in (current, *current.parents))

    def _prepare(self) -> tuple[Path, Path]:
        if self.inside_git_tree(self.out):
            raise SystemExit(f"refusing to write keys inside a git working tree: {self.out}")
        private, public = self.out / "private", self.out / "public"
        for directory in (private, public):
            if directory.exists() and any(directory.iterdir()):
                raise SystemExit(f"{directory} is not empty; a ceremony never overwrites keys")
        private.mkdir(parents=True, exist_ok=True)
        public.mkdir(parents=True, exist_ok=True)
        private.chmod(0o700)
        return private, public

    @staticmethod
    def _key() -> tuple[bytes, dict[str, str]]:
        from cordon_scanner.intel.provenance._ed25519_signer import Ed25519Signer

        key = Ed25519Signer.generate()
        return key.seed, {"keytype": "ed25519", "public": key.public.hex()}

    @staticmethod
    def _sign(seed: bytes, message: bytes) -> str:
        from cordon_scanner.intel.provenance._ed25519_signer import Ed25519Signer

        return Ed25519Signer(seed).sign(message).hex()

    @staticmethod
    def _write_private(path: Path, seed: bytes) -> None:
        KeyCeremony._write_private_bytes(path, seed.hex().encode("ascii") + b"\n")

    @staticmethod
    def _write_private_bytes(path: Path, data: bytes) -> None:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)

    @staticmethod
    def _analysis_root() -> tuple[bytes, bytes]:
        """The analysis root: an ECDSA P-256 key pair (what the service's signer and its revocation check take), made with
        the standard library alone like everything that signs a release. The private key is PKCS#8 PEM, the public key
        DER SubjectPublicKeyInfo; both are the fixed-form encodings any library reads. The scalar comes from `secrets`;
        the arithmetic is not constant-time, which is why this runs only on the offline ceremony machine."""
        p256 = KeyCeremony._p256()
        scalar = secrets.randbelow(p256.N - 1) + 1
        point = p256._mul(scalar, p256.G)
        if point is None:
            raise SystemExit("the analysis root has no public point; nothing is valid")
        xy = point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big")
        algorithm = bytes.fromhex("301306072a8648ce3d020106082a8648ce3d030107")
        ec_private = (
            bytes.fromhex("306b020101" + "0420")
            + scalar.to_bytes(32, "big")
            + bytes.fromhex("a14403420004")
            + xy
        )
        pkcs8 = bytes.fromhex("308187020100") + algorithm + bytes.fromhex("046d") + ec_private
        body = base64.b64encode(pkcs8).decode("ascii")
        pem = "-----BEGIN PRIVATE KEY-----\n" + "\n".join(
            body[i : i + 64] for i in range(0, len(body), 64)
        )
        return (pem + "\n-----END PRIVATE KEY-----\n").encode("ascii"), p256.SPKI + b"\x04" + xy

    @staticmethod
    def _p256() -> Any:
        """The release verifier's own P-256 (verify_artifacts.py): the curve the root is made on and checked with."""
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "verify_artifacts", ROOT / "scripts" / "release" / "verify_artifacts.py"
        )
        if spec is None or spec.loader is None:
            raise SystemExit("verify_artifacts.py is missing beside the ceremony; nothing is valid")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.P256

    @staticmethod
    def _p256_sign(p256: Any, scalar: int, message: bytes) -> bytes:
        """One DER ECDSA signature over SHA-256, for the self-check only (the root signs nothing at the ceremony)."""
        z = int.from_bytes(hashlib.sha256(message).digest(), "big")
        while True:
            k = secrets.randbelow(p256.N - 1) + 1
            point = p256._mul(k, p256.G)
            r = point[0] % p256.N
            s = pow(k, -1, p256.N) * (z + r * scalar) % p256.N
            if r and s:
                break

        def integer(value: int) -> bytes:
            raw = value.to_bytes(33, "big").lstrip(b"\x00")
            raw = b"\x00" + raw if raw[0] & 0x80 else raw
            return b"\x02" + bytes([len(raw)]) + raw

        body = integer(r) + integer(s)
        return b"\x30" + bytes([len(body)]) + body

    def run(self) -> dict[str, object]:
        sys.path.insert(0, str(ROOT / "src"))
        from cordon_scanner.intel.malware.feed import SPEC, FeedRoles

        private, public = self._prepare()
        keys: dict[str, dict[str, str]] = {}
        roles: dict[str, dict[str, object]] = {}
        root_seeds: list[tuple[str, bytes]] = []
        for index in range(1, self.root_keys + 1):
            seed, key = self._key()
            keyid = FeedRoles.key_id(key)
            keys[keyid] = key
            root_seeds.append((keyid, seed))
            self._write_private(private / f"root-{index}.seed", seed)
        roles["root"] = {"keyids": [k for k, _ in root_seeds], "threshold": self.threshold}
        for role in self.ONLINE_ROLES:
            seed, key = self._key()
            keyid = FeedRoles.key_id(key)
            keys[keyid] = key
            roles[role] = {"keyids": [keyid], "threshold": 1}
            self._write_private(private / f"{role}.seed", seed)

        signed = {
            "_type": "root",
            "spec": SPEC,
            "version": 1,
            "expires": FeedRoles._format_time(self.now + ROLE_LIFETIME_DAYS * 86400),
            "keys": keys,
            "roles": roles,
        }
        if self.dev:
            # Signed with the rest, so it cannot be removed: production installs refuse a dev root.
            signed["environment"] = "dev"
        message = FeedRoles.canonical(signed)
        # Every root key signs, not just a threshold: the next rotation needs a threshold of THESE
        # keys, and a root signed by all of them proves each was present and working today.
        signatures = [
            {"keyid": keyid, "sig": self._sign(seed, message)} for keyid, seed in root_seeds
        ]
        root_document: dict[str, object] = {"signed": signed, "signatures": signatures}

        seed, advisory_key = self._key()
        self._write_private(private / "advisories.seed", seed)

        image_seed, image_key = self._key()
        self._write_private(private / "guest-images.seed", image_seed)
        root_private, root_public = self._analysis_root()
        self._write_private_bytes(private / "analysis-root.pem", root_private)

        self.verify(root_document, advisory_key, seed)
        self.verify_sandbox(image_key, image_seed, root_private, root_public)
        (public / "feed-root.json").write_text(
            json.dumps(root_document, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        (public / "advisory-signing-key.json").write_text(
            json.dumps(advisory_key, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        (public / "guest-image-key.json").write_text(
            json.dumps(image_key, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        (public / "analysis-root.pub").write_bytes(root_public)
        fingerprints = self.fingerprints(root_document, advisory_key) + self.sandbox_fingerprints(
            image_key, root_public
        )
        (public / "fingerprints.txt").write_text("\n".join(fingerprints) + "\n", encoding="utf-8")
        return {
            "root": root_document,
            "advisory_key": advisory_key,
            "image_key": image_key,
            "analysis_root_sha256": hashlib.sha256(root_public).hexdigest(),
            "fingerprints": fingerprints,
        }

    @staticmethod
    def verify(
        root_document: dict[str, object], advisory_key: dict[str, str], advisory_seed: bytes
    ) -> None:
        """Check the output with the package's own verify-only code before anything is reported."""
        from cordon_scanner.intel.malware.feed import FeedRoles
        from cordon_scanner.intel.provenance import _ed25519

        signed = root_document["signed"]
        if not isinstance(signed, dict):
            raise SystemExit("the root document has no signed part")
        FeedRoles.verify_role(root_document, "root", signed, expected_type="root")
        probe = b"cordon key ceremony self-check"
        signature = bytes.fromhex(KeyCeremony._sign(advisory_seed, probe))
        if not _ed25519.Ed25519.verify(bytes.fromhex(advisory_key["public"]), probe, signature):
            raise SystemExit("the advisory key failed its own verification; nothing is valid")

    @staticmethod
    def verify_sandbox(
        image_key: dict[str, str], image_seed: bytes, root_private: bytes, root_public: bytes
    ) -> None:
        """Each sandbox key signs a probe and its public half verifies it, in the form its consumer reads it: the image
        key as raw Ed25519 (the host's image_key_hex), the root as the DER P-256 file the service and the host lock pin,
        read back from the PEM and checked by the release verifier's own P-256. Nothing is reported valid otherwise."""
        from cordon_scanner.intel.provenance import _ed25519

        probe = b"cordon key ceremony self-check"
        signature = bytes.fromhex(KeyCeremony._sign(image_seed, probe))
        if not _ed25519.Ed25519.verify(bytes.fromhex(image_key["public"]), probe, signature):
            raise SystemExit("the guest-image key failed its own verification; nothing is valid")
        p256 = KeyCeremony._p256()
        public_pem = (
            "-----BEGIN PUBLIC KEY-----\n"
            + base64.b64encode(root_public).decode("ascii")
            + "\n-----END PUBLIC KEY-----"
        )
        point = p256.key(public_pem)
        body = "".join(
            line
            for line in root_private.decode("ascii").splitlines()
            if not line.startswith("-----")
        )
        der = base64.b64decode(body, validate=True)
        scalar = int.from_bytes(der[36:68], "big")
        if (
            point is None
            or len(der) != 138
            or not 0 < scalar < p256.N
            or p256._mul(scalar, p256.G) != point
            or der[-64:] != root_public[-64:]
            or not p256.verify(point, probe, KeyCeremony._p256_sign(p256, scalar, probe))
        ):
            raise SystemExit("the analysis root failed its own verification; nothing is valid")

    @staticmethod
    def sandbox_fingerprints(image_key: dict[str, str], root_public: bytes) -> list[str]:
        """The sandbox's two pins: the image key as the host's image_key_hex, the root as the sha256 of its public
        file (the host lock's analysis_root_public_key_sha256)."""
        return [
            f"sandbox images {image_key['public']}",
            f"sandbox root   sha256:{hashlib.sha256(root_public).hexdigest()}",
        ]

    @staticmethod
    def fingerprints(root_document: dict[str, object], advisory_key: dict[str, str]) -> list[str]:
        from cordon_scanner.intel.malware.feed import FeedRoles

        signed = root_document["signed"]
        if not isinstance(signed, dict):
            raise SystemExit("the root document has no signed part")
        lines = []
        if signed.get("environment") == "dev":
            lines.append("environment    dev (production installs refuse this root)")
        for role, spec in sorted(signed["roles"].items()):
            for keyid in spec["keyids"]:
                lines.append(f"feed {role:<9} {keyid}")
        lines.append(f"advisories     {FeedRoles.key_id(advisory_key)}")
        return lines


class Main:
    @staticmethod
    def run(argv: list[str] | None = None) -> int:
        parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
        parser.add_argument(
            "--out", required=True, type=Path, help="directory outside any git working tree"
        )
        parser.add_argument("--root-keys", type=int, default=3)
        parser.add_argument("--threshold", type=int, default=2)
        parser.add_argument(
            "--dev",
            action="store_true",
            help="mark the root as a dev root, trusted only by installs that say they are dev",
        )
        args = parser.parse_args(argv)
        result = KeyCeremony(
            args.out, root_keys=args.root_keys, threshold=args.threshold, dev=args.dev
        ).run()
        print("Keys generated and verified. Fingerprints (public; publish these):\n")
        for line in cast("list[str]", result["fingerprints"]):
            print(f"  {line}")
        print(
            f"\nNext:\n  1. Move {args.out / 'private'}/root-*.seed to separate offline storage.\n"
            "  2. Set the cloud's FEED_TIMESTAMP_KEYS, FEED_SNAPSHOT_KEYS, FEED_TARGETS_KEYS from the\n"
            "     matching seeds, and the release workflow's CORDON_DB_SIGNING_KEY from advisories.seed.\n"
            f"  3. Copy {args.out / 'public'}/feed-root.json and advisory-signing-key.json to\n"
            "     src/cordon_scanner/intel/data/, then run: python tests/kits/signing_keys.py > docs/12-SIGNING-KEYS.md\n"
            f"  4. Move {args.out / 'private'}/analysis-root.pem and guest-images.seed to offline storage, like the\n"
            "     root seeds. Give the backend lead public/analysis-root.pub (the sandbox host's root_public_key; its\n"
            "     sha256 goes in the host lock) and the image key's public half (the host's image_key_hex)."
        )
        return 0


if __name__ == "__main__":
    raise SystemExit(Main.run())
