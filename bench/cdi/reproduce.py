"""A recorded result is rerun from its three hashes alone, and the rerun's digest must equal the recorded one (SI-R27, `appA-reproduce`).

Every measured result carries a provenance record:

    {"scanner_sha": 40 hex, "image_digest": "sha256:" + 64 hex, "manifest_sha256": 64 hex, "result_sha256": 64 hex}

  scanner_sha      the scanner commit that produced it; the rerun checks out exactly that tree (`git archive`, never the working copy)
  image_digest     the image it ran in; the rerun uses only an image whose content digest is that one, never a tag
  manifest_sha256  the data manifest (the list of units it read); the rerun finds the manifest by that hash in a content-addressed
                   store and refuses a file whose bytes hash otherwise
  result_sha256    the digest of the canonical result (`Canonical.digest`): JSON lines, each re-serialised with sorted keys, the
                   lines sorted, so worker order and key order never change the digest

Nothing else is read: no branch name, no tag, no "latest" manifest. An input that cannot be had at its hash refuses the rerun with
the reason, so a rerun never silently runs on something near the original. The scan itself is a command the caller names (a
safe-run invocation for corpus sets); it gets the tree, the image and the manifest as `{tree}`, `{image}` and `{manifest}` and
prints the result on stdout.

    python -m bench.cdi.reproduce rerun RECORD.json --repo REPO --manifests DIR --scan-command 'CMD {tree} {image} {manifest}'
    python -m bench.cdi.reproduce record --scanner-sha SHA --image-digest DIGEST --manifest FILE --result FILE

`rerun` prints one JSON line (matched, the two digests or the refusal) and exits 0 only when the digests match.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shlex
import subprocess
import sys
import tarfile
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Protocol

SHA = re.compile(r"[0-9a-f]{40}")
HEX64 = re.compile(r"[0-9a-f]{64}")
IMAGE = re.compile(r"sha256:[0-9a-f]{64}")


class Refused(ValueError):
    """An input could not be had at its recorded hash; the rerun does not run."""


@dataclass(frozen=True)
class Provenance:
    scanner_sha: str
    image_digest: str
    manifest_sha256: str
    result_sha256: str

    @classmethod
    def of(cls, record: dict[str, object]) -> Provenance:
        fields = {
            "scanner_sha": SHA,
            "image_digest": IMAGE,
            "manifest_sha256": HEX64,
            "result_sha256": HEX64,
        }
        values = {}
        for name, shape in fields.items():
            value = record.get(name)
            if not isinstance(value, str) or not shape.fullmatch(value):
                raise Refused(f"the record's {name} is missing or not a full hash")
            values[name] = value
        return cls(**values)


class Canonical:
    @staticmethod
    def lines(result: bytes) -> list[str]:
        out = []
        for line in result.decode("utf-8").splitlines():
            if line.strip():
                out.append(json.dumps(json.loads(line), sort_keys=True, separators=(",", ":")))
        return sorted(out)

    @staticmethod
    def digest(result: bytes) -> str:
        return hashlib.sha256("\n".join(Canonical.lines(result)).encode("utf-8")).hexdigest()


class Manifests:
    """A content-addressed store: a manifest is found by its sha256 and its bytes are checked against it."""

    @staticmethod
    def digest(path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    @staticmethod
    def find(store: Path, sha256: str) -> Path:
        for path in sorted(store.glob(f"{sha256}*")):
            if path.is_file() and not path.is_symlink() and Manifests.digest(path) == sha256:
                return path
        raise Refused(f"no manifest in the store hashes to {sha256}")


class Inputs(Protocol):
    def tree(self, scanner_sha: str, into: Path) -> Path: ...

    def image(self, image_digest: str) -> str: ...

    def scan(self, tree: Path, image: str, manifest: Path) -> bytes: ...


class Local:
    """The real inputs: a git checkout by commit, a local image by content digest, and the named scan command."""

    def __init__(self, repo: Path, scan_command: str) -> None:
        self.repo, self.scan_command = repo, scan_command

    def tree(self, scanner_sha: str, into: Path) -> Path:
        archive = into / "tree.tar"
        done = subprocess.run(
            [
                "git",
                "-C",
                str(self.repo),
                "archive",
                "--format=tar",
                "-o",
                str(archive),
                f"{scanner_sha}^{{commit}}",
            ],
            capture_output=True,
        )
        if done.returncode != 0:
            raise Refused(f"the scanner commit {scanner_sha} is not in {self.repo}")
        tree = into / "tree"
        tree.mkdir()
        with tarfile.open(archive) as tar:
            tar.extractall(tree, filter="data")
        archive.unlink()
        return tree

    def image(self, image_digest: str) -> str:
        done = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", image_digest],
            capture_output=True,
            text=True,
        )
        if done.returncode != 0 or done.stdout.strip() != image_digest:
            raise Refused(f"no local image has the content digest {image_digest}")
        return image_digest

    def scan(self, tree: Path, image: str, manifest: Path) -> bytes:
        argv = [
            part.format(tree=tree, image=image, manifest=manifest)
            for part in shlex.split(self.scan_command)
        ]
        done = subprocess.run(argv, capture_output=True)
        if done.returncode not in (0, 1):
            raise Refused(f"the scan command exited {done.returncode}")
        return done.stdout


@dataclass(frozen=True)
class Verdict:
    matched: bool
    recorded: str
    rerun: str
    refused: str = ""


class Reproduce:
    @staticmethod
    def record(scanner_sha: str, image_digest: str, manifest: Path, result: bytes) -> Provenance:
        return Provenance.of(
            {
                "scanner_sha": scanner_sha,
                "image_digest": image_digest,
                "manifest_sha256": Manifests.digest(manifest),
                "result_sha256": Canonical.digest(result),
            }
        )

    @staticmethod
    def rerun(record: dict[str, object], inputs: Inputs, store: Path) -> Verdict:
        recorded = str(record.get("result_sha256", ""))
        try:
            provenance = Provenance.of(record)
            manifest = Manifests.find(store, provenance.manifest_sha256)
            image = inputs.image(provenance.image_digest)
            with tempfile.TemporaryDirectory() as work:
                tree = inputs.tree(provenance.scanner_sha, Path(work))
                result = inputs.scan(tree, image, manifest)
        except Refused as refused:
            return Verdict(False, recorded, "", str(refused))
        rerun = Canonical.digest(result)
        return Verdict(rerun == provenance.result_sha256, provenance.result_sha256, rerun)

    @staticmethod
    def main(argv: list[str] | None = None) -> int:
        parser = argparse.ArgumentParser(
            prog="python -m bench.cdi.reproduce",
            description="Record a result's provenance, or rerun a result from it.",
        )
        sub = parser.add_subparsers(dest="action", required=True)
        rerun = sub.add_parser(
            "rerun", help="rerun a recorded result from its three hashes and compare"
        )
        rerun.add_argument("record", type=Path, help="the provenance record (JSON)")
        rerun.add_argument(
            "--repo", required=True, type=Path, help="a scanner repository holding the commit"
        )
        rerun.add_argument(
            "--manifests", required=True, type=Path, help="the content-addressed manifest store"
        )
        rerun.add_argument(
            "--scan-command", required=True, help="the scan, with {tree}, {image} and {manifest}"
        )
        record = sub.add_parser("record", help="write the provenance record of a finished result")
        record.add_argument("--scanner-sha", required=True)
        record.add_argument("--image-digest", required=True)
        record.add_argument("--manifest", required=True, type=Path)
        record.add_argument("--result", required=True, type=Path)
        args = parser.parse_args(argv)
        if args.action == "record":
            try:
                made = Reproduce.record(
                    args.scanner_sha, args.image_digest, args.manifest, args.result.read_bytes()
                )
            except Refused as refused:
                print(json.dumps({"refused": str(refused)}))
                return 2
            print(json.dumps(asdict(made), sort_keys=True))
            return 0
        verdict = Reproduce.rerun(
            json.loads(args.record.read_text(encoding="utf-8")),
            Local(args.repo, args.scan_command),
            args.manifests,
        )
        print(json.dumps(asdict(verdict), sort_keys=True))
        return 0 if verdict.matched else (2 if verdict.refused else 1)


if __name__ == "__main__":
    sys.exit(Reproduce.main())
