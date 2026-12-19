"""NEW-29: the age of the intelligence a device checks against `max_intel_age` (R201) is now minus when its feed was built.

It used to be read from a store entry nothing wrote, so R201 could never fire on a device. It is read from the feed state this
install verified (`DeviceIntel.feed_built_at`); with no feed the age is unknown, as it is with a time that cannot be read.
"""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.local_store import LocalStore
from cordon_scanner.intel.advisories import shipped
from cordon_scanner.intel.malware.feed import FeedState
from cordon_scanner.intel.registry import FeedStore
from kits.bundle_kit import Kit, Platform
from unit.cli.test_agent_hook_command import Registry, Run
from unit.cli.test_policy_pull import T0, Pull, Site
from unit.contracts.test_agent_hook import World

ONE_HOUR = 3600


class Feed:
    @staticmethod
    def built(built_at: str) -> None:
        FeedState(built_at=built_at).save(FeedStore.state_dir())


class Isolated:
    @pytest.fixture(autouse=True)
    def isolated(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.setenv("CORDON_CACHE_DIR", str(tmp_path / "cache"))
        monkeypatch.delenv("CORDON_OFFLINE", raising=False)
        shipped.ShippedAdvisories.reset_caches()
        yield
        shipped.ShippedAdvisories.reset_caches()


class TestTheAgeIsNowMinusWhenTheFeedWasBuilt(Isolated):
    @staticmethod
    def runtime(tmp_path: Path):
        platform = Platform()
        runtime = Kit.runtime(platform, LocalStore(tmp_path / "device"))
        policy = Kit.compiled(1, T0 + timedelta(days=1), max_intel_age=ONE_HOUR)
        runtime.accept([platform.publish(policy, issued=T0, expires=T0 + timedelta(days=1))], T0)
        return runtime

    def test_intel_built_three_hours_ago_is_stale_and_r201(self, tmp_path: Path) -> None:
        runtime = self.runtime(tmp_path)
        Feed.built(T0.isoformat())
        stale = Kit.ask(runtime, T0 + timedelta(hours=3), "ci_gate", "production")
        assert "R201" in stale.reason_codes and stale.state == "BLOCK"

    def test_intel_built_half_an_hour_ago_is_fresh(self, tmp_path: Path) -> None:
        runtime = self.runtime(tmp_path)
        Feed.built(T0.isoformat())
        fresh = Kit.ask(runtime, T0 + timedelta(minutes=30), "ci_gate", "production")
        assert "R201" not in fresh.reason_codes

    def test_a_device_with_no_feed_has_no_age_and_no_r201(self, tmp_path: Path) -> None:
        runtime = self.runtime(tmp_path)
        found = Kit.ask(runtime, T0 + timedelta(hours=30), "ci_gate", "production")
        assert "R201" not in found.reason_codes

    def test_a_time_that_cannot_be_read_gives_no_age(self, tmp_path: Path) -> None:
        runtime = self.runtime(tmp_path)
        Feed.built("not a time")
        found = Kit.ask(runtime, T0 + timedelta(hours=30), "ci_gate", "production")
        assert "R201" not in found.reason_codes

    def test_the_store_entry_nothing_writes_is_no_longer_read(self, tmp_path: Path) -> None:
        runtime = self.runtime(tmp_path)
        LocalStore(tmp_path / "device").put_blob("intel", "snapshot", b"s", T0.isoformat())
        found = Kit.ask(runtime, T0 + timedelta(hours=30), "ci_gate", "production")
        assert "R201" not in found.reason_codes


class TestTheHookDeniesOnStaleIntel(Isolated):
    @staticmethod
    def install(tmp_path: Path, built_at: str) -> dict[str, Any]:
        platform = Platform()
        expires = T0 + timedelta(days=30)
        bundle = platform.publish(
            Kit.compiled(1, expires, max_intel_age=ONE_HOUR), issued=T0, expires=expires
        )
        assert Pull.run(tmp_path, platform, Site([bundle])) == 0
        Feed.built(built_at)
        text = json.dumps(World.hook("Bash", command="npm install left-pad@1.3.0"))
        code, answer, _ = Run.hook(
            text, store_dir=tmp_path / "store", minutes=70, archive=Registry.online
        )
        assert code == 0
        return dict(answer["hookSpecificOutput"])

    def test_an_install_decided_on_intel_built_three_hours_before_is_denied_with_r201(
        self, tmp_path: Path
    ) -> None:
        answer = self.install(tmp_path, (T0 - timedelta(hours=2)).isoformat())
        assert answer["permissionDecision"] == "deny" and "R201" in json.dumps(answer), answer

    def test_the_same_install_on_intel_built_ten_minutes_before_is_allowed(
        self, tmp_path: Path
    ) -> None:
        answer = self.install(tmp_path, (T0 + timedelta(minutes=60)).isoformat())
        assert answer["permissionDecision"] == "allow", answer
