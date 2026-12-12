"""BP-8-12, BP-13-15 (scanner half): the device asks the signed feed it holds, at the real entry (`DeviceRuntime.open`, through the agent hook).

Intelligence matches an install by its digest first and by ecosystem, normalised name and exact version second, and says which. A revoked
digest is refused whatever else is said. A feed with nothing about the install changes nothing."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path
from typing import Any, ClassVar

import pytest

from cordon_scanner.cloud.agent.device_intel import REVOKED_ECOSYSTEM, DeviceIntel
from cordon_scanner.intel.advisories import shipped
from cordon_scanner.intel.base import PackageArchive
from kits.feedkit import ISSUED, FeedKit, SignedFeed
from unit.cli.test_agent_hook_command import Registry, Run
from unit.cli.test_cli_decides_like_decide import HOSTILE
from unit.contracts.test_agent_hook import World


class Installed:
    """A device that pulled a policy that allows installs, and the install of left-pad 1.3.0 asked of its agent hook."""

    @staticmethod
    def store(tmp_path: Path) -> Path:
        from kits.bundle_kit import Platform
        from unit.cloud.agent.test_device_signing import Device, Issuer

        return Device.pulled(tmp_path, Issuer(Platform()))

    @staticmethod
    def artifact(digest: str):
        from cordon_scanner.decide.decision.evidence import ArtifactRef

        return ArtifactRef(
            "package",
            "pkg:npm/left-pad",
            digest=f"sha256:{digest}",
            version="1.3.0",
            ecosystem="npm",
        )

    @staticmethod
    def tarball(index: str) -> bytes:
        files = {
            "package/package.json": json.dumps(
                {"name": "left-pad", "version": "1.3.0", "main": "index.js"}
            ).encode(),
            "package/index.js": index.encode(),
        }
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            for name, body in files.items():
                member = tarfile.TarInfo(name)
                member.size = len(body)
                archive.addfile(member, io.BytesIO(body))
        return buffer.getvalue()

    @staticmethod
    def ask(store: Path, command: str = "npm install left-pad@1.3.0") -> dict[str, Any]:
        text = json.dumps(World.hook("Bash", command=command))
        code, answer, _ = Run.hook(text, store_dir=store, minutes=70, archive=Installed.clean)
        assert code == 0
        return answer["hookSpecificOutput"]

    @staticmethod
    def clean(ecosystem: str, name: str, version: str | None) -> PackageArchive:
        return PackageArchive(ecosystem, name, version or "1.3.0", "left-pad-1.3.0.tgz", CLEAN)


CLEAN = Installed.tarball("module.exports = (a, b) => a + b;\n")
DIGEST = hashlib.sha256(CLEAN).hexdigest()


class TheFeed:
    @pytest.fixture(autouse=True)
    def isolated(self, tmp_path, monkeypatch):
        monkeypatch.setenv("CORDON_CACHE_DIR", str(tmp_path / "cache"))
        monkeypatch.delenv("CORDON_OFFLINE", raising=False)
        shipped.ShippedAdvisories.reset_caches()
        yield
        shipped.ShippedAdvisories.reset_caches()

    @staticmethod
    def publish(**sections: Any) -> None:
        site = SignedFeed()
        site.publish(1, full=(1, FeedKit.full_bundle({"npm": []})))
        site.client().update()
        site.publish(2, deltas={2: FeedKit.delta(2, sections)})
        site.client().update()

    @staticmethod
    def record(**extra: Any) -> dict[str, Any]:
        return {
            "id": "MAL-1",
            "ecosystem": "npm",
            "name": "Left-Pad",
            "versions": ["1.3.0"],
            "malicious": True,
            "summary": "a package that runs a payload",
            **extra,
        }


class TestIntelligenceAtTheDevice(TheFeed):
    def test_a_name_and_version_the_feed_condemns_is_denied_and_the_match_says_so(
        self, tmp_path: Path
    ) -> None:
        store = Installed.store(tmp_path)
        self.publish(npm={"upsert": [self.record()], "withdraw": []})
        answer = Installed.ask(store)
        assert answer["permissionDecision"] == "deny", answer
        evidence = [m.source for m in DeviceIntel.match(Installed.artifact(DIGEST))]
        assert evidence == ["feed:name+version"]

    def test_a_digest_the_feed_condemns_is_denied_and_is_an_exact_match(
        self, tmp_path: Path
    ) -> None:
        store = Installed.store(tmp_path)
        self.publish(npm={"upsert": [self.record(name="other", digests=[DIGEST])], "withdraw": []})
        assert Installed.ask(store)["permissionDecision"] == "deny"
        assert [m.source for m in DeviceIntel.match(Installed.artifact(DIGEST))] == ["feed:digest"]

    def test_another_version_is_not_a_match(self, tmp_path: Path) -> None:
        store = Installed.store(tmp_path)
        self.publish(npm={"upsert": [self.record(versions=["1.2.0"])], "withdraw": []})
        assert Installed.ask(store)["permissionDecision"] == "allow"

    def test_a_withdrawn_record_matches_nothing(self, tmp_path: Path) -> None:
        store = Installed.store(tmp_path)
        record = self.record()
        self.publish(npm={"upsert": [record], "withdraw": [record["id"]]})
        assert Installed.ask(store)["permissionDecision"] == "allow"

    def test_a_feed_that_says_nothing_changes_nothing(self, tmp_path: Path) -> None:
        store = Installed.store(tmp_path)
        assert Installed.ask(store)["permissionDecision"] == "allow"


class TestWhenCordonFirstKnew(TheFeed):
    """A record with no date of its own is dated by the issue time of the signed feed that first carried it, never by a made-up date."""

    def test_a_record_with_no_date_gets_the_issue_time_of_the_feed_that_carried_it(
        self, tmp_path: Path
    ) -> None:
        self.publish(npm={"upsert": [self.record()], "withdraw": []})
        [match] = DeviceIntel.match(Installed.artifact(DIGEST))
        assert match.first_seen == ISSUED and not match.first_seen.startswith("1970")

    def test_a_record_with_its_own_date_keeps_it(self, tmp_path: Path) -> None:
        self.publish(
            npm={"upsert": [self.record(published="2026-11-01T00:00:00Z")], "withdraw": []}
        )
        [match] = DeviceIntel.match(Installed.artifact(DIGEST))
        assert match.first_seen == "2026-11-01T00:00:00Z"

    def test_a_record_that_was_never_stamped_is_dated_by_the_feed_the_device_last_verified(
        self, tmp_path: Path
    ) -> None:
        self.publish(npm={"upsert": [self.record()], "withdraw": []})
        match = DeviceIntel.mapped({"id": "MAL-9"}, "feed:digest")
        assert match.first_seen == ISSUED

    def test_a_date_the_record_carries_as_first_seen_is_kept_too(self, tmp_path: Path) -> None:
        self.publish(
            npm={"upsert": [self.record(first_seen="2026-10-01T00:00:00Z")], "withdraw": []}
        )
        [match] = DeviceIntel.match(Installed.artifact(DIGEST))
        assert match.first_seen == "2026-10-01T00:00:00Z"

    def test_with_no_feed_state_there_is_no_date_to_make_up(self, tmp_path: Path) -> None:
        with pytest.raises(OSError, match="no issue time"):
            DeviceIntel.mapped({"id": "MAL-9"}, "feed:digest")

    def test_a_later_feed_upserting_it_again_does_not_move_the_date(self, tmp_path: Path) -> None:
        site = SignedFeed()
        site.publish(1, full=(1, FeedKit.full_bundle({"npm": []})))
        site.client().update()
        site.publish(
            2, deltas={2: FeedKit.delta(2, {"npm": {"upsert": [self.record()], "withdraw": []}})}
        )
        site.client().update()
        site.publish(
            3,
            deltas={
                3: FeedKit.delta(
                    3, {"npm": {"upsert": [self.record(summary="s2")], "withdraw": []}}
                )
            },
            issued="2027-02-20T08:00:00Z",
        )
        site.client().update()
        [match] = DeviceIntel.match(Installed.artifact(DIGEST))
        assert match.first_seen == ISSUED


class TestAFeedThatCannotBeReadIsNotAFeedThatSaysNothing(TheFeed):
    """Fail closed: a corrupt overlay is missing evidence (the policy's shortfall level decides), never "no intelligence"."""

    @staticmethod
    def corrupt() -> None:
        from cordon_scanner.intel.malware.feed import FeedStore

        FeedStore.overlay_path("npm").write_text("{ torn", encoding="utf-8")

    def test_a_corrupt_overlay_makes_the_source_fail_not_answer_with_nothing(
        self, tmp_path: Path
    ) -> None:
        self.publish(npm={"upsert": [self.record()], "withdraw": []})
        self.corrupt()
        with pytest.raises(OSError, match="cannot be read"):
            DeviceIntel.match(Installed.artifact(DIGEST))

    def test_a_policy_that_blocks_on_missing_evidence_denies_the_install(
        self, tmp_path: Path
    ) -> None:
        from kits.bundle_kit import Platform
        from unit.cloud.agent.test_device_signing import Device, Issuer

        store = Device.pulled(tmp_path, Issuer(Platform(), on_incomplete={"*": "block"}))
        self.publish(npm={"upsert": [self.record(versions=["9.9.9"])], "withdraw": []})
        self.corrupt()
        answer = Installed.ask(store)
        assert answer["permissionDecision"] == "deny", answer
        assert "required evidence is missing: intel" in answer["permissionDecisionReason"]

    def test_a_corrupt_revocation_list_is_missing_evidence_too(self, tmp_path: Path) -> None:
        from cordon_scanner.intel.malware.feed import FeedStore
        from kits.bundle_kit import Platform
        from unit.cloud.agent.test_device_signing import Device, Issuer

        store = Device.pulled(tmp_path, Issuer(Platform(), on_incomplete={"*": "block"}))
        revoked = {
            "id": "REV-1",
            "name": "x@1",
            "ecosystem": REVOKED_ECOSYSTEM,
            "digests": ["0" * 64],
        }
        self.publish(
            npm={"upsert": [self.record(versions=["9.9.9"])], "withdraw": []},
            **{REVOKED_ECOSYSTEM: {"upsert": [revoked], "withdraw": []}},
        )
        FeedStore.overlay_path(REVOKED_ECOSYSTEM).write_text("{ torn", encoding="utf-8")
        answer = Installed.ask(store)
        assert answer["permissionDecision"] == "deny", answer
        assert "missing: revocation" in answer["permissionDecisionReason"]

    def test_an_overlay_that_is_not_this_installs_own_is_refused(self, tmp_path: Path) -> None:
        from cordon_scanner.intel.malware.feed import FeedStore

        self.publish(npm={"upsert": [self.record()], "withdraw": []})
        path = FeedStore.overlay_path("npm")
        document = json.loads(path.read_text(encoding="utf-8"))
        document["upsert"] = {}
        path.write_text(json.dumps(document), encoding="utf-8")
        with pytest.raises(OSError, match="not this install's own"):
            DeviceIntel.match(Installed.artifact(DIGEST))


class TestRevokedDigestsAtTheDevice(TheFeed):
    def test_a_revoked_digest_is_denied_by_name_even_with_nothing_else_against_it(
        self, tmp_path: Path
    ) -> None:
        store = Installed.store(tmp_path)
        revoked = {
            "id": "REV-1",
            "name": "left-pad@1.3.0",
            "ecosystem": REVOKED_ECOSYSTEM,
            "digests": [DIGEST],
        }
        self.publish(**{REVOKED_ECOSYSTEM: {"upsert": [revoked], "withdraw": []}})
        answer = Installed.ask(store)
        assert answer["permissionDecision"] == "deny"
        assert "revoked" in answer["permissionDecisionReason"].lower(), answer

    def test_a_revocation_that_was_withdrawn_is_gone(self, tmp_path: Path) -> None:
        store = Installed.store(tmp_path)
        revoked = {
            "id": "REV-1",
            "name": "left-pad@1.3.0",
            "ecosystem": "revoked",
            "digests": [DIGEST],
        }
        self.publish(**{REVOKED_ECOSYSTEM: {"upsert": [revoked], "withdraw": ["REV-1"]}})
        assert Installed.ask(store)["permissionDecision"] == "allow"

    def test_another_digest_is_not_revoked(self, tmp_path: Path) -> None:
        store = Installed.store(tmp_path)
        revoked = {
            "id": "REV-1",
            "name": "left-pad@1.3.0",
            "ecosystem": REVOKED_ECOSYSTEM,
            "digests": ["0" * 64],
        }
        self.publish(**{REVOKED_ECOSYSTEM: {"upsert": [revoked], "withdraw": []}})
        assert Installed.ask(store)["permissionDecision"] == "allow"


class TestTheBytesAreScannedWhenTheDeviceHasThem:
    """The resolver downloads the archive an install names, to digest it; its bytes are read by the scanner's own read, and never run."""

    BLOCKS: ClassVar[list[dict[str, Any]]] = [
        {
            "id": "no-findings",
            "tier": "deny",
            "then": "block",
            "reason": "R401",
            "when": {"finding.category": "suspicious"},
        }
    ]

    def store(self, tmp_path: Path) -> Path:
        from kits.bundle_kit import Platform
        from unit.cloud.agent.test_device_signing import Device, Issuer

        return Device.pulled(tmp_path, Issuer(Platform(), rules=self.BLOCKS))

    def ask(self, store: Path, index: str) -> dict[str, Any]:
        data = Installed.tarball(index)

        def archive(ecosystem: str, name: str, version: str | None) -> PackageArchive:
            return PackageArchive(ecosystem, name, version or "1.3.0", "left-pad-1.3.0.tgz", data)

        text = json.dumps(World.hook("Bash", command="npm install left-pad@1.3.0"))
        code, answer, _ = Run.hook(text, store_dir=store, minutes=70, archive=archive)
        assert code == 0
        return answer["hookSpecificOutput"]

    def test_an_archive_that_is_a_dropper_is_denied_on_what_the_scan_found(
        self, tmp_path: Path
    ) -> None:
        answer = self.ask(self.store(tmp_path), HOSTILE)
        assert answer["permissionDecision"] == "deny", answer

    def test_a_clean_archive_is_allowed(self, tmp_path: Path) -> None:
        answer = self.ask(self.store(tmp_path), "module.exports = (a, b) => a + b;\n")
        assert answer["permissionDecision"] == "allow", answer

    def test_bytes_that_are_not_an_archive_are_not_a_pass(self, tmp_path: Path) -> None:
        """What the scan could not read is a gap, not a clean result: a package that cannot be opened is refused."""
        store = self.store(tmp_path)
        text = json.dumps(World.hook("Bash", command="npm install left-pad@1.3.0"))

        def junk(ecosystem: str, name: str, version: str | None) -> PackageArchive:
            return PackageArchive(ecosystem, name, "1.3.0", "x.tgz", b"bytes of " + name.encode())

        _, answer, _ = Run.hook(text, store_dir=store, minutes=70, archive=junk)
        assert answer["hookSpecificOutput"]["permissionDecision"] == "deny"

    def test_nothing_in_the_archive_is_run(self, tmp_path: Path) -> None:
        marker = tmp_path / "ran"
        body = f"require('fs').writeFileSync({str(marker)!r}, 'x');\n"
        self.ask(self.store(tmp_path), body)
        assert not marker.exists()

    def test_a_device_with_no_bytes_still_has_missing_evidence(self, tmp_path: Path) -> None:
        """The resolver is the only place bytes come from here: an install it cannot download leaves the scan unanswered (R203/R200)."""
        store = self.store(tmp_path)
        text = json.dumps(World.hook("Bash", command="npm install left-pad@1.3.0"))
        _, answer, _ = Run.hook(text, store_dir=store, minutes=70, archive=Registry.offline)
        assert answer["hookSpecificOutput"]["permissionDecision"] == "deny"
