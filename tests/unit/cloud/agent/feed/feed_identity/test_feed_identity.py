"""The feed a device runs on is worked out once per install and kept, so a decision does not load the rules engine to say it.

The identity (serial, pack versions, delivered rule ids, canary packs) is kept in the device store under the digest of the installed
set's sealed manifest and for an hour at most. A new install, a damaged copy and an old one are each worked out again.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.agent.feed.feed_identity import KIND, MAX_AGE_S, NAME, FeedIdentity
from cordon_scanner.cloud.local_store import LocalStore
from cordon_scanner.intel.malware.feed_rules import FeedRules
from cordon_scanner.rules.feed_gaps import FeedGaps
from kits.delivered_sets import Isolated, Sets

NOW = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)


class Feed:
    @staticmethod
    def install(*names: str, sequence: int = 7) -> None:
        files = {
            f"rulepack-{n}.yaml": Sets.pack(
                n, f"LEARNED.EDGE.{i}", pattern=f"dangerous_call{i}", sample=f"dangerous_call{i}(x)"
            )
            for i, n in enumerate(names, 1)
        }
        entries = [Sets.entry(file) for file in files]
        FeedRules.install(Sets.rules(entries, files, sequence=sequence))


class TestTheIdentityIsKept(Isolated):
    @pytest.fixture
    def store(self, tmp_path: Path) -> LocalStore:
        return LocalStore(tmp_path / "device")

    @pytest.fixture
    def forbidden(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """After this, working the identity out fails: only a kept one can be answered."""

        def refuse(*_: Any) -> Any:
            raise AssertionError("the identity was worked out again")

        for name in ("feed", "delivered_rule_ids", "canary_in_force"):
            monkeypatch.setattr(FeedGaps, name, staticmethod(refuse))

    def test_a_feed_without_packs_is_said_without_a_store_entry(self, store: LocalStore) -> None:
        identity = FeedIdentity.of(store, NOW)
        assert identity.feed["serial"] == "none" and identity.feed["packs"] == {}
        assert identity.delivered == frozenset() and identity.canary == {}
        assert store.blob(KIND, NAME) is None

    def test_the_first_call_works_it_out_and_keeps_it(self, store: LocalStore) -> None:
        Feed.install("a", "b")
        identity = FeedIdentity.of(store, NOW)
        assert identity.feed["serial"] == "7"
        assert set(identity.feed["packs"]) == {"edge.a", "edge.b"}
        assert identity.delivered == {"LEARNED.EDGE.1", "LEARNED.EDGE.2"}
        assert store.blob(KIND, NAME) is not None

    def test_the_next_call_is_answered_from_the_store(
        self, store: LocalStore, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Feed.install("a", "b")
        first = FeedIdentity.of(store, NOW)
        for name in ("feed", "delivered_rule_ids", "canary_in_force"):
            monkeypatch.setattr(FeedGaps, name, staticmethod(self._refuse))
        assert FeedIdentity.of(store, NOW + timedelta(seconds=MAX_AGE_S - 1)) == first

    @staticmethod
    def _refuse(*_: Any) -> Any:
        raise AssertionError("the identity was worked out again")

    def test_a_new_install_is_worked_out_again(self, store: LocalStore) -> None:
        Feed.install("a")
        FeedIdentity.of(store, NOW)
        Feed.install("a", "b", sequence=8)
        identity = FeedIdentity.of(store, NOW + timedelta(seconds=1))
        assert identity.feed["serial"] == "8"
        assert set(identity.feed["packs"]) == {"edge.a", "edge.b"}

    def test_one_older_than_the_limit_is_worked_out_again(
        self, store: LocalStore, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Feed.install("a")
        FeedIdentity.of(store, NOW)
        calls: list[str] = []
        real = FeedGaps.feed
        monkeypatch.setattr(FeedGaps, "feed", staticmethod(lambda: calls.append("feed") or real()))
        FeedIdentity.of(store, NOW + timedelta(seconds=MAX_AGE_S))
        assert calls == ["feed"]

    def test_one_dated_in_the_future_is_worked_out_again(
        self, store: LocalStore, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A device clock moved back makes a kept identity look younger than it is: it is not used until the clock catches up."""
        Feed.install("a")
        FeedIdentity.of(store, NOW)
        calls: list[str] = []
        real = FeedGaps.feed
        monkeypatch.setattr(FeedGaps, "feed", staticmethod(lambda: calls.append("feed") or real()))
        FeedIdentity.of(store, NOW - timedelta(seconds=1))
        assert calls == ["feed"]

    def test_a_damaged_copy_is_worked_out_again(self, store: LocalStore) -> None:
        Feed.install("a")
        store.put_blob(KIND, NAME, b"{not json", NOW.isoformat())
        assert FeedIdentity.of(store, NOW).feed["serial"] == "7"
        kept = store.blob(KIND, NAME)
        assert kept is not None and json.loads(kept.data)["feed"]["serial"] == "7"

    def test_a_copy_of_another_install_is_not_taken(self, store: LocalStore) -> None:
        Feed.install("a")
        forged = {
            "key": "0" * 64,
            "feed": {"serial": "99", "intel_serial": "none", "packs": {}},
            "delivered": [],
            "canary": {},
        }
        store.put_blob(KIND, NAME, json.dumps(forged).encode(), NOW.isoformat())
        assert FeedIdentity.of(store, NOW).feed["serial"] == "7"

    def test_with_no_store_it_is_worked_out_each_time(self) -> None:
        Feed.install("a")
        assert FeedIdentity.of(None, NOW).feed["serial"] == "7"
