"""The tenant's kill list (`lists.kill` of the signed policy bundle) stops an install on the device: R103, a hard stop.

One case per kind of entry (a package, one release, a digest) and a near miss for each; the list is read only from a bundle the device
accepted."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.contracts.digests import ArtifactDigests
from cordon_scanner.intel.base import PackageArchive
from kits.bundle_kit import Kit, Platform
from unit.cli.test_agent_hook_command import Registry, Run
from unit.cli.test_policy_pull import T0, Pull, Site
from unit.contracts.test_agent_hook import World

DIGEST = ArtifactDigests.of_bytes(Registry.body("left-pad"))
OTHER = "sha256:" + "0" * 64


class Device:
    @staticmethod
    def store(tmp_path: Path, kill: list[str] | None) -> Path:
        platform = Platform()
        expires = T0 + timedelta(days=30)
        lists = None if kill is None else {"kill": kill}
        bundle = platform.publish(Kit.compiled(1, expires, lists=lists), issued=T0, expires=expires)
        assert Pull.run(tmp_path, platform, Site([bundle])) == 0
        return tmp_path / "store"

    @staticmethod
    def install(
        store: Path, version: str = "1.3.0", command: str = "npm install left-pad@{version}"
    ) -> dict[str, Any]:
        def served(ecosystem: str, name: str, wanted: str | None) -> PackageArchive:
            return PackageArchive(
                ecosystem, name, version, "x.tgz", Registry.body(name), "", "registry.npmjs.org"
            )

        text = json.dumps(World.hook("Bash", command=command.format(version=version)))
        code, answer, _ = Run.hook(text, store_dir=store, minutes=70, archive=served)
        assert code == 0
        return dict(answer["hookSpecificOutput"])


class TestAnEntryOfTheKillListStopsTheInstall:
    @pytest.mark.parametrize(
        "entry",
        ["pkg:npm/left-pad", "pkg:npm/left-pad@1.3.0", DIGEST],
        ids=["package", "release", "digest"],
    )
    def test_each_kind_of_entry_is_r103(self, tmp_path: Path, entry: str) -> None:
        answer = Device.install(Device.store(tmp_path, [entry]))
        assert answer["permissionDecision"] == "deny", answer
        assert "R103" in json.dumps(answer), answer

    @pytest.mark.parametrize(
        "entry",
        ["pkg:npm/left-pad@1.3.1", "pkg:npm/left-pad2", "pkg:npm/left", "pkg:pypi/left-pad", OTHER],
        ids=["other-version", "longer-name", "shorter-name", "other-ecosystem", "other-digest"],
    )
    def test_a_near_miss_is_not_stopped(self, tmp_path: Path, entry: str) -> None:
        answer = Device.install(Device.store(tmp_path, [entry]))
        assert answer["permissionDecision"] == "allow", answer

    def test_an_empty_list_and_no_list_stop_nothing(self, tmp_path: Path) -> None:
        for name, kill in (("a", []), ("b", None)):
            (tmp_path / name).mkdir()
            answer = Device.install(Device.store(tmp_path / name, kill))
            assert answer["permissionDecision"] == "allow", answer

    def test_a_digest_entry_that_is_not_lower_case_hex_matches_nothing(
        self, tmp_path: Path
    ) -> None:
        answer = Device.install(
            Device.store(tmp_path, [DIGEST.upper().replace("SHA256", "sha256")])
        )
        assert answer["permissionDecision"] == "allow", answer


class TestTheSpellingOfANameNeverHidesAHardStop:
    SCOPED = "npm install @acme/left-pad@{version}"
    PYPI = "pip install Django_Rest=={version}"

    @pytest.mark.parametrize(
        "entry",
        ["pkg:npm/%40acme/left-pad", "pkg:npm/@acme/left-pad", "pkg:npm/%40acme/left-pad@1.3.0"],
    )
    def test_a_scoped_npm_package_is_stopped_by_an_entry_written_either_way(
        self, tmp_path: Path, entry: str
    ) -> None:
        answer = Device.install(Device.store(tmp_path, [entry]), command=self.SCOPED)
        assert answer["permissionDecision"] == "deny" and "R103" in json.dumps(answer), answer

    @pytest.mark.parametrize(
        "entry", ["pkg:pypi/django-rest", "pkg:pypi/Django.Rest", "pkg:pypi/DJANGO_REST@1.3.0"]
    )
    def test_a_pypi_name_in_another_case_or_separator_is_stopped(
        self, tmp_path: Path, entry: str
    ) -> None:
        answer = Device.install(Device.store(tmp_path, [entry]), command=self.PYPI)
        assert answer["permissionDecision"] == "deny" and "R103" in json.dumps(answer), answer

    def test_another_scope_is_not_stopped(self, tmp_path: Path) -> None:
        answer = Device.install(
            Device.store(tmp_path, ["pkg:npm/%40other/left-pad"]), command=self.SCOPED
        )
        assert answer["permissionDecision"] == "allow", answer
