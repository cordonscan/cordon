"""A scan made by a fixture wider than one test never reaches the network for the advisory refresh.

The per-test guard (`_no_osv_refresh`) is a monkeypatch, and a class's, module's or session's fixture runs before it. The
detector-liveness corpus is scanned by such a fixture, and on Windows (Python 3.14 and 3.15) its scans asked OSV what
changed and ran past the ten minutes a test may take. The guard that holds for every scan is the process's own: the
variable `tests/conftest.py` sets before the scanner is imported.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from cordon_scanner import Scanner
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.intel.advisories.osv_delta import OsvDelta


class Asked:
    @staticmethod
    def during_a_class_fixture(folder: Path) -> list[str]:
        """The OSV paths a scan asks for, the scan made while no per-test fixture is in force."""
        (folder / "a.py").write_text("x = 1\n", encoding="utf-8")
        asked: list[str] = []

        def get(path: str, **_: object) -> bytes:
            asked.append(path)
            return b""

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(OsvDelta, "_get_once", staticmethod(get))
            patch.setattr(OsvDelta, "checked_at", staticmethod(lambda: 0.0))
            Scanner(Config.default()).scan(folder)
        return asked


class TestAScanOutsideATest:
    @pytest.fixture(scope="class")
    @classmethod
    def asked(cls, tmp_path_factory: pytest.TempPathFactory) -> list[str]:
        return Asked.during_a_class_fixture(tmp_path_factory.mktemp("scan"))

    def test_it_asks_osv_for_nothing(self, asked: list[str]) -> None:
        assert asked == []
