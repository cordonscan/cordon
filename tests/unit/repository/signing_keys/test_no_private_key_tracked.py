"""SI-S10: a private key never enters the repository.

A tracked file holding a PEM private-key block -- its header followed by a key body -- fails here.
A bare header (a detection pattern, a canary label, a test that builds one from pieces) is not a
key: only a body of base64 lines after it is. The checker is itself tested on a constructed block
of filler text, so a checker that stops matching fails too."""

from __future__ import annotations

import importlib.util
import subprocess
from types import ModuleType

from support import ROOT


class Checker:
    @staticmethod
    def module() -> ModuleType:
        path = ROOT / "scripts" / "release" / "scan_image_for_keys.py"
        spec = importlib.util.spec_from_file_location("scan_image_for_keys", path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module


class PrivateKeys:
    """The checker is the one the image scan uses (`scripts/release/scan_image_for_keys.py`)."""

    BLOCK = Checker.module().PrivateKeyBlock.PATTERN

    @staticmethod
    def tracked() -> list[str]:
        out = subprocess.run(
            ["git", "-C", str(ROOT), "ls-files", "-z"], capture_output=True, check=True
        ).stdout
        return [name for name in out.decode("utf-8", "surrogateescape").split("\0") if name]

    @classmethod
    def holders(cls) -> list[str]:
        found = []
        for name in cls.tracked():
            path = ROOT / name
            if path.is_symlink() or not path.is_file():
                continue
            if cls.BLOCK.search(path.read_bytes()):
                found.append(name)
        return found


class TestNoPrivateKeyIsTracked:
    def test_the_checker_matches_a_block_and_not_a_bare_header(self) -> None:
        header = "-----BEGIN " + "EC PRIVATE KEY-----\n"
        body = ("A" * 64 + "\n") * 3
        assert PrivateKeys.BLOCK.search((header + body).encode())
        assert not PrivateKeys.BLOCK.search(header.encode())
        assert not PrivateKeys.BLOCK.search((header + "pattern: header only\n").encode())

    def test_no_tracked_file_holds_a_private_key_block(self) -> None:
        assert PrivateKeys.holders() == []
