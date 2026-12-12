"""The Windows branches of the file helpers, taken here with the platform answers swapped: what a write stages on Windows, how a
folder is closed there, and where the user's home comes from. The Windows runs prove them on Windows; these prove the same
decisions on every platform the suite runs on."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

import cordon_scanner.foundation.files.atomic as atomic_module
import cordon_scanner.foundation.paths as paths_module
from cordon_scanner.foundation.files.atomic import AtomicFile
from cordon_scanner.foundation.files.ownership import Ownership
from cordon_scanner.foundation.paths import StatePaths, WindowsProfile


class AsWindows:
    """The `os` of a module under test: `name` is `nt`, everything else is the real thing."""

    name = "nt"

    def __getattr__(self, item: str) -> Any:
        return getattr(os, item)


class TestAWriteOnWindows:
    def test_the_staged_file_is_closed_to_everyone_but_the_user_before_it_replaces_the_target(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        closed: list[Path] = []
        monkeypatch.setattr(atomic_module, "os", AsWindows())
        monkeypatch.setattr(
            Ownership,
            "restrict",
            staticmethod(lambda path, mode=0o600: closed.append(path) or True),
        )
        target = tmp_path / "entry"
        assert AtomicFile.write(target, "text") == target
        assert target.read_text(encoding="utf-8") == "text"
        assert len(closed) == 1
        assert closed[0].parent == tmp_path
        assert closed[0].name.startswith(".entry.")


class TestClosingAFolder:
    def test_on_windows_the_access_list_is_set_and_its_answer_returned(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        asked: list[Path] = []
        monkeypatch.setattr(Ownership, "windows", staticmethod(lambda: True))
        monkeypatch.setattr(
            Ownership,
            "_windows_make_private",
            staticmethod(lambda path: asked.append(path) or True),
        )
        assert Ownership.make_private(tmp_path) is True
        assert asked == [tmp_path]

    def test_a_folder_that_cannot_be_changed_is_reported_not_raised(self, tmp_path: Path) -> None:
        assert Ownership.make_private(tmp_path / "gone") is False
        assert Ownership.make_private(tmp_path) is True


class TestTheHomeOnWindows:
    def test_the_profile_the_token_names_is_the_home(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(paths_module, "os", AsWindows())
        monkeypatch.setattr(WindowsProfile, "directory", staticmethod(lambda: tmp_path))
        assert StatePaths._home() == tmp_path

    def test_without_a_profile_the_account_store_answers_as_on_posix(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        expected = StatePaths._home()
        monkeypatch.setattr(paths_module, "os", AsWindows())
        monkeypatch.setattr(WindowsProfile, "directory", staticmethod(lambda: None))
        assert StatePaths._home() == expected
