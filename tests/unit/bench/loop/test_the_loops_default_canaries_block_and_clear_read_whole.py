"""The loop's standing canaries do what each batch trusts them to do: the blocked one blocks and the clear one comes back
clear, both read to the end. If either ever changes outcome, this fails before a loop run relies on it."""

from __future__ import annotations

import json
import posixpath
from pathlib import Path

import pytest
from bench.cdi.loop import CdiLoop

from cordon_scanner.cli.main import CommandLine
from support import ROOT, requires_malicious_corpus


class Canary:
    """A standing canary's repository folder, and what a scan of it gives."""

    @staticmethod
    def folder(name: str) -> Path:
        """The rescan tool scans `<corpus mount>/<name>`; a canary resolves under the code mount, the repository."""
        mounted = posixpath.normpath(posixpath.join(CdiLoop.CORPUS_MOUNT, name))
        return ROOT / posixpath.relpath(mounted, CdiLoop.CODE_MOUNT)

    @staticmethod
    def scan(folder: Path, capsys: pytest.CaptureFixture[str]) -> tuple[int, bool]:
        capsys.readouterr()
        code = CommandLine.main(
            [
                "scan",
                str(folder),
                "--offline",
                "--no-color",
                "--quiet",
                "--format",
                "json",
                "--jobs",
                "1",
            ]
        )
        report = json.loads(capsys.readouterr().out)
        return code, report["content_complete"] is True


class TestTheLoopsDefaultCanariesBlockAndClearReadWhole:
    def test_there_is_one_blocked_and_one_clear_canary(self) -> None:
        assert sorted(CdiLoop.CANARIES.values()) == ["blocked", "clear"]

    @pytest.mark.parametrize("name", sorted(CdiLoop.CANARIES))
    def test_each_canary_resolves_under_the_code_mount_to_a_repository_fixture(
        self, name: str
    ) -> None:
        mounted = posixpath.normpath(posixpath.join(CdiLoop.CORPUS_MOUNT, name))
        assert mounted.startswith(CdiLoop.CODE_MOUNT + "/corpus/")
        assert Canary.folder(name).is_dir()

    @requires_malicious_corpus
    @pytest.mark.parametrize("name", sorted(CdiLoop.CANARIES))
    def test_each_canary_gives_its_outcome_read_whole(
        self, name: str, capsys: pytest.CaptureFixture[str]
    ) -> None:
        code, whole = Canary.scan(Canary.folder(name), capsys)
        assert whole
        assert code == (1 if CdiLoop.CANARIES[name] == "blocked" else 0)
