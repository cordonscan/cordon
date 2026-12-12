#!/usr/bin/env python3
"""Scan a container image for a private key (SI-S10): no layer file may hold a PEM private-key block.

Stdlib only. Reads the tar `docker save` writes, from a file or from standard input, one member at a time: a member
that is itself a tar (a layer, plain or gzip) is read through the same way, so no image is unpacked to disk and
memory stays at one chunk. A file inside a layer is read as bytes, whatever it is: an archive inside a layer is
compressed or packed data, not read, and a key kept only in one is outside this check. A file is a hit when a private-key header is followed by a body of base64 lines; a bare
header (a detection pattern, a label) is not. The hit names the layer and the file inside it, never any content.

    docker save IMAGE | docker run -i --rm --network none --cap-drop ALL --read-only \\
        -v "$PWD/scripts/release":/s:ro IMAGE_WITH_PYTHON python3 /s/scan_image_for_keys.py -

Exit 0: no key found. 1: a key block found. 2: the input could not be read as an image.
"""

from __future__ import annotations

import io
import re
import sys
import tarfile
from collections.abc import Iterator
from pathlib import Path
from typing import IO, BinaryIO


class PrivateKeyBlock:
    """What counts as a private key in a file: the header and at least two lines of key body after it."""

    PATTERN = re.compile(
        rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----\r?\n(?:[A-Za-z0-9+/=]{40,}\r?\n){2,}"
    )
    CHUNK = 1 << 20
    OVERLAP = 1 << 12

    @classmethod
    def in_stream(cls, handle: BinaryIO) -> bool:
        """Whether the stream holds a block, read in chunks that overlap by more than one block's header and body."""
        tail = b""
        while True:
            chunk = handle.read(cls.CHUNK)
            if not chunk:
                return False
            window = tail + chunk
            if cls.PATTERN.search(window):
                return True
            tail = window[-cls.OVERLAP :]


class Peeked(io.RawIOBase):
    """A stream with the bytes already read from it put back in front."""

    def __init__(self, head: bytes, rest: IO[bytes]) -> None:
        self._head = io.BytesIO(head)
        self._rest = rest

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:  # type: ignore[no-untyped-def]
        got = self._head.readinto(buffer)
        if got:
            return got
        data = self._rest.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)


class ImageScan:
    """`hits(stream)`: the `layer: file` places in a saved image that hold a private-key block."""

    @staticmethod
    def is_tar(head: bytes) -> bool:
        return head[257:262] == b"ustar" or head[:2] == b"\x1f\x8b"

    @classmethod
    def hits(cls, stream: BinaryIO, prefix: str = "", layer: bool = False) -> Iterator[str]:
        try:
            with tarfile.open(fileobj=stream, mode="r|*") as archive:
                for member in archive:
                    if not member.isfile():
                        continue
                    handle = archive.extractfile(member)
                    if handle is None:
                        continue
                    where = f"{prefix}{member.name}"
                    head = handle.read(512)
                    whole = io.BufferedReader(Peeked(head, handle))
                    if not layer and cls.is_tar(head):
                        yield from cls.hits(whole, where + ": ", layer=True)
                        continue
                    if PrivateKeyBlock.in_stream(whole):
                        yield where
        except tarfile.TarError as error:
            if not prefix:
                raise ValueError(f"not an image archive: {error}") from error
            raise


class Command:
    """The command line: `main(argv)` returns the exit status."""

    @staticmethod
    def main(argv: list[str]) -> int:
        if len(argv) != 1:
            print("usage: scan_image_for_keys.py IMAGE_TAR | -", file=sys.stderr)
            return 2
        try:
            if argv[0] == "-":
                found = list(ImageScan.hits(sys.stdin.buffer))
            else:
                with Path(argv[0]).open("rb") as handle:
                    found = list(ImageScan.hits(handle))
        except (OSError, ValueError) as error:
            print(f"cannot read the image: {error}", file=sys.stderr)
            return 2
        for place in found:
            print(f"private key block in {place}")
        print(f"{len(found)} private key block(s) found")
        return 1 if found else 0


if __name__ == "__main__":
    sys.exit(Command.main(sys.argv[1:]))
