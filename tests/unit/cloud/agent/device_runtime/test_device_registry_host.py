"""the device's package resolver says which registry host it downloaded from, so a policy on `registry.host` (R505) is answered.

The archive reader records the host of the address that served it; the resolver puts it on the artifact; the compiled policy's
registry rule reads it. A package served from a mirror the policy does not name is R505 and a hard stop for an install; one
from the registry the policy names passes.
"""

from __future__ import annotations

import hashlib
import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.local_store import LocalStore
from cordon_scanner.intel.base import PackageArchive
from cordon_scanner.intel.registries.archive_sources.base import (
    ArchiveFetch,
    ArchiveMismatch,
    ArchiveSource,
    Located,
)
from cordon_scanner.intel.registries.registry_request import RegistryRequest
from kits.bundle_kit import Kit, Platform
from unit.cli.test_agent_hook_command import Registry, Run
from unit.cli.test_policy_pull import T0, Pull, Site
from unit.contracts.test_agent_hook import World

ONLY_NPM = [
    {
        "id": "registries",
        "tier": "require",
        "then": "block",
        "require": {"registry.host": {"in": ["registry.npmjs.org"]}},
    }
]


class Device:
    @staticmethod
    def store(tmp_path: Path, rules: list[dict[str, Any]] | None = ONLY_NPM) -> Path:
        platform = Platform()
        expires = T0 + timedelta(days=30)
        bundle = platform.publish(Kit.compiled(1, expires, rules=rules), issued=T0, expires=expires)
        assert Pull.run(tmp_path, platform, Site([bundle])) == 0
        return tmp_path / "store"

    @staticmethod
    def install(store: Path, host: str, archive: Any = None) -> dict[str, Any]:
        """The hook's answer to an install whose archive was served from `host` (or fetched by `archive`)."""

        def served(ecosystem: str, name: str, version: str | None) -> PackageArchive:
            return PackageArchive(
                ecosystem, name, version or "1.3.0", "x.tgz", Registry.body(name), "", host
            )

        archive = archive or served
        text = json.dumps(World.hook("Bash", command="npm install left-pad@1.3.0"))
        code, answer, _ = Run.hook(text, store_dir=store, minutes=70, archive=archive)
        assert code == 0
        return dict(answer["hookSpecificOutput"])


class TestThePolicyReadsTheHostTheArchiveCameFrom:
    def test_a_package_from_the_named_registry_is_allowed(self, tmp_path: Path) -> None:
        answer = Device.install(Device.store(tmp_path), "registry.npmjs.org")
        assert answer["permissionDecision"] == "allow", answer

    def test_a_package_from_a_mirror_the_policy_does_not_name_is_r505(self, tmp_path: Path) -> None:
        answer = Device.install(Device.store(tmp_path), "npm.mirror.example")
        assert answer["permissionDecision"] == "deny", answer
        assert "R505" in json.dumps(answer), answer


class TestTheReaderSaysWhereItDownloadedFrom:
    @pytest.fixture
    def source(self) -> ArchiveSource:
        from cordon_scanner.intel.registries.archive_sources.table import ArchiveSources

        found = ArchiveSources.of("npm")
        assert found is not None
        return found

    def test_the_host_is_the_one_of_the_address_that_served_it(
        self, source: ArchiveSource, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import hashlib

        data = b"archive"
        located = Located(
            "https://Registry.Npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
            "left-pad-1.3.0.tgz",
            (("sha256", hashlib.sha256(data).hexdigest()),),
            (),
        )
        monkeypatch.setattr(ArchiveFetch, "located", classmethod(lambda c, s, n, v: located))
        monkeypatch.setattr(RegistryRequest, "fetch_bytes", staticmethod(lambda *a, **k: data))
        monkeypatch.setattr(type(source), "completed", lambda self, n, v, d: d)
        archive = ArchiveFetch.archive(source, "left-pad", "1.3.0")
        assert archive.host == "registry.npmjs.org"

    def test_a_fallback_that_served_it_is_the_host_named(
        self, source: ArchiveSource, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import hashlib

        from cordon_scanner.intel.registries.registry_request import RegistryError

        data = b"archive"
        located = Located(
            "https://registry.npmjs.org/a.tgz",
            "a.tgz",
            (("sha256", hashlib.sha256(data).hexdigest()),),
            ("https://registry.npmmirror.com/a.tgz",),
        )

        def fetch(url: str, *_a: Any, **_k: Any) -> bytes:
            if "npmjs" in url:
                raise RegistryError("HTTP 404 from registry.npmjs.org")
            return data

        monkeypatch.setattr(ArchiveFetch, "located", classmethod(lambda c, s, n, v: located))
        monkeypatch.setattr(RegistryRequest, "fetch_bytes", staticmethod(fetch))
        monkeypatch.setattr(type(source), "completed", lambda self, n, v, d: d)
        assert ArchiveFetch.archive(source, "a", "1.0.0").host == "registry.npmmirror.com"


class TestAnArchiveThatIsNotWhatTheRegistryPublishedIsR102:
    """The device compares the downloaded archive with the digest the registry published; a mismatch sets `integrity_ok` false
    (R102, a hard stop), it is not "unresolved"."""

    @staticmethod
    def tampered(ecosystem: str, name: str, version: str | None) -> PackageArchive:
        """The registry served `Registry.body(name)` and published a digest it does not have."""
        raise ArchiveMismatch(
            f"{name}@1.3.0 does not match the sha512 npm publishes",
            "sha256:" + hashlib.sha256(Registry.body(name)).hexdigest(),
            "registry.npmjs.org",
        )

    def test_a_mismatch_is_denied_with_r102(self, tmp_path: Path) -> None:
        store = Device.store(tmp_path, rules=None)
        answer = Device.install(store, "registry.npmjs.org", archive=self.tampered)
        assert answer["permissionDecision"] == "deny", answer
        assert "R102" in json.dumps(answer), answer

    def test_the_decision_is_about_the_bytes_that_were_received(self, tmp_path: Path) -> None:
        """What the kill list and the known-malware lookups run on is the digest of what was served, not another."""
        store = Device.store(tmp_path, rules=None)
        Device.install(store, "registry.npmjs.org", archive=self.tampered)
        sent = [json.loads(i.body) for i in LocalStore(store).pending() if i.kind == "decision"]
        received = "sha256:" + hashlib.sha256(Registry.body("left-pad")).hexdigest()
        assert [row["digest"] for row in sent] == [received]

    def test_an_archive_that_matches_is_allowed_with_no_r102(self, tmp_path: Path) -> None:
        store = Device.store(tmp_path, rules=None)
        answer = Device.install(store, "registry.npmjs.org")
        assert answer["permissionDecision"] == "allow", answer
        assert "R102" not in json.dumps(answer)

    def test_a_registry_that_could_not_be_asked_is_still_unresolved_not_r102(
        self, tmp_path: Path
    ) -> None:
        store = Device.store(tmp_path, rules=None)
        answer = Device.install(store, "x", archive=Registry.offline)
        assert "R102" not in json.dumps(answer), answer

    def test_the_reader_raises_the_mismatch_with_the_digest_of_what_it_received(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import hashlib

        from cordon_scanner.intel.registries.archive_sources.table import ArchiveSources

        source = ArchiveSources.of("npm")
        assert source is not None
        located = Located("https://registry.npmjs.org/a.tgz", "a.tgz", (("sha256", "00" * 32),), ())
        monkeypatch.setattr(ArchiveFetch, "located", classmethod(lambda c, s, n, v: located))
        monkeypatch.setattr(RegistryRequest, "fetch_bytes", staticmethod(lambda *a, **k: b"bytes"))
        with pytest.raises(ArchiveMismatch) as raised:
            ArchiveFetch.archive(source, "a", "1.0.0")
        assert raised.value.digest == "sha256:" + hashlib.sha256(b"bytes").hexdigest()
        assert raised.value.host == "registry.npmjs.org"
