"""The feed a device runs on, read without the rules engine.

A device that holds delivered rule packs says which feed its decisions ran on (the serial and each pack's version), counts blocks
against the delivered rules (the circuit breaker) and counts scans for the packs it enforces as a canary member. Working those out
verifies and compiles every delivered pack (`FeedGaps`), which imports the whole rules engine: most of what a hook call costs.
The answer changes only when the feed is installed, so it is worked out once and kept in the device store, under the digest of the
sealed manifest the installer wrote (a new install is a new key) for at most `MAX_AGE_S` (a pack expires without a new install).
Without packs there is nothing to work out and the rules engine is not imported.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Final

from cordon_scanner.decide.decision.records import Instants
from cordon_scanner.intel.malware.feed_rules import DIGESTS, FeedRules

if TYPE_CHECKING:
    from cordon_scanner.cloud.local_store import LocalStore

KIND: Final = "feed-serial"
NAME: Final = "identity"
MAX_AGE_S: Final = 3600


@dataclass(frozen=True)
class FeedIdentity:
    feed: dict[str, Any]
    delivered: frozenset[str]
    canary: dict[str, frozenset[str]]

    @classmethod
    def of(cls, store: LocalStore | None, now: datetime | None = None) -> FeedIdentity:
        """The identity of the feed installed here: from the store when it holds one worked out for this install a short while
        ago, else worked out (and kept)."""
        from cordon_scanner.rules.feed_gaps import FeedGaps

        if not FeedRules.index().get("packs"):
            return cls(FeedGaps.feed(), frozenset(), {})
        now = now or datetime.now(UTC)
        key = cls._key()
        if store is not None and key is not None:
            kept = cls._kept(store, key, now)
            if kept is not None:
                return kept
        found = cls(FeedGaps.feed(), FeedGaps.delivered_rule_ids(), FeedGaps.canary_in_force())
        if store is not None and key is not None:
            store.put_blob(KIND, NAME, found._body(key), now.isoformat())
        return found

    @staticmethod
    def _key() -> str | None:
        """The digest of the sealed manifest of the installed set (None when there is none: nothing to trust)."""
        try:
            data = (FeedRules.directory() / DIGESTS).read_bytes()
        except OSError:
            return None
        return hashlib.sha256(data).hexdigest()

    @classmethod
    def _kept(cls, store: LocalStore, key: str, now: datetime) -> FeedIdentity | None:
        blob = store.blob(KIND, NAME)
        if blob is None:
            return None
        try:
            age = (now - Instants.parse(blob.issued_at)).total_seconds()
            body = json.loads(blob.data)
            feed, delivered, canary = body["feed"], body["delivered"], body["canary"]
            if body["key"] != key or not 0 <= age < MAX_AGE_S or not isinstance(feed, dict):
                return None
            return cls(
                feed,
                frozenset(str(item) for item in delivered),
                {str(name): frozenset(str(item) for item in ids) for name, ids in canary.items()},
            )
        except (ValueError, KeyError, TypeError, AttributeError):
            return None

    def _body(self, key: str) -> bytes:
        return json.dumps(
            {
                "key": key,
                "feed": self.feed,
                "delivered": sorted(self.delivered),
                "canary": {name: sorted(ids) for name, ids in self.canary.items()},
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()


__all__ = ["FeedIdentity"]
