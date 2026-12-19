"""`scripts/checks/bundle_covers_osv.py`: the release check that the bundled intel misses no npm or PyPI malicious record
OSV publishes. Every record here is invented for the test: `MAL-0000-*` ids and `example-*` names."""

from __future__ import annotations

import importlib.util
import json
import sys
import zipfile
from pathlib import Path

from support import ROOT

_spec = importlib.util.spec_from_file_location(
    "bundle_covers_osv", ROOT / "scripts" / "checks" / "bundle_covers_osv.py"
)
assert _spec is not None and _spec.loader is not None
bundle_covers_osv = importlib.util.module_from_spec(_spec)
sys.modules["bundle_covers_osv"] = bundle_covers_osv
_spec.loader.exec_module(bundle_covers_osv)
Main = bundle_covers_osv.Main
OsvMalicious = bundle_covers_osv.OsvMalicious


class Kit:
    """This module's shared helpers."""

    @staticmethod
    def record(
        identifier: str, ecosystem: str, name: str = "example-a", **extra: object
    ) -> dict[str, object]:
        return {
            "id": identifier,
            "affected": [{"package": {"ecosystem": ecosystem, "name": name}}],
            **extra,
        }

    @staticmethod
    def export(tmp_path: Path, name: str, records: list[dict[str, object]]) -> Path:
        path = tmp_path / name
        with zipfile.ZipFile(path, "w") as archive:
            for item in records:
                archive.writestr(f"{item['id']}.json", json.dumps(item))
        return path


class TestWhatCounts:
    def test_a_live_malicious_record_of_the_ecosystem_counts_and_nothing_else_does(self) -> None:
        records = [
            Kit.record("MAL-0000-1", "npm"),
            Kit.record("MAL-0000-2", "npm", withdrawn="2026-01-01T00:00:00Z"),
            Kit.record("GHSA-0000-0000-0000", "npm"),
            Kit.record("MAL-0000-3", "PyPI"),
            {"id": "MAL-0000-4"},
        ]
        assert OsvMalicious.ids("npm", records) == {"MAL-0000-1"}
        assert OsvMalicious.ids("pypi", records) == {"MAL-0000-3"}


class TestTheCheck:
    def test_none_missing_passes_and_prints_counts_only(self, tmp_path: Path) -> None:
        exports = {
            "npm": Kit.export(
                tmp_path,
                "npm.zip",
                [Kit.record("MAL-0000-1", "npm"), Kit.record("MAL-0000-2", "npm")],
            ),
            "pypi": Kit.export(tmp_path, "pypi.zip", [Kit.record("MAL-0000-3", "PyPI")]),
        }
        held = {"npm": {"MAL-0000-1", "MAL-0000-2"}, "pypi": {"MAL-0000-3", "MAL-0000-9"}}
        code, lines = Main.run(exports, bundled=lambda eco: held[eco])
        assert code == 0
        assert lines == [
            "npm: OSV malicious records 2, in the bundle 2, missing 0",
            "pypi: OSV malicious records 1, in the bundle 1, missing 0",
        ]
        assert not any("MAL-" in line or "example" in line for line in lines)

    def test_one_missing_record_fails_the_release(self, tmp_path: Path) -> None:
        exports = {
            "npm": Kit.export(
                tmp_path,
                "npm.zip",
                [Kit.record("MAL-0000-1", "npm"), Kit.record("MAL-0000-2", "npm")],
            ),
            "pypi": Kit.export(tmp_path, "pypi.zip", []),
        }
        code, lines = Main.run(
            exports, bundled=lambda eco: {"MAL-0000-1"} if eco == "npm" else set()
        )
        assert code == 1 and lines[0] == "npm: OSV malicious records 2, in the bundle 1, missing 1"

    def test_both_exports_are_required_and_an_unreadable_one_is_an_error(
        self, tmp_path: Path
    ) -> None:
        assert Main.main(["--osv", f"npm={tmp_path / 'npm.zip'}"]) == 2
        (tmp_path / "bad.zip").write_bytes(b"not a zip")
        assert (
            Main.main(
                ["--osv", f"npm={tmp_path / 'bad.zip'}", "--osv", f"pypi={tmp_path / 'bad.zip'}"]
            )
            == 2
        )

    def test_the_shipped_bundle_is_what_it_reads_by_default(self, tmp_path: Path) -> None:
        exports = {
            "npm": Kit.export(tmp_path, "npm.zip", []),
            "pypi": Kit.export(tmp_path, "pypi.zip", []),
        }
        code, lines = Main.run(exports)
        assert code == 0 and len(lines) == 2
