"""Sandbox verdicts through the feed, end to end: the analysis root pinned in the feed's root, certificates and lists
arriving in a delta, and verdict records the scanner uses only when it believes them.

Built from the vectors the signer's own code made (`analysis_trust_vectors.json`), published the way the backend
publishes them: `{id: "cordon-analysis:<sha256 of the record>", origin, ecosystem, name, versions, sha256,
signed_verdict}`, with the delta's `analysis: {certificates, revocations, delegated}`.
"""

from __future__ import annotations

import gzip
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, ClassVar

import pytest

from cordon_scanner import Scanner
from cordon_scanner.detect.supply.advisories.detector import AdvisoryDetector
from cordon_scanner.detect.supply.advisories.findings import (
    ANALYSIS_MALICIOUS_RULE,
    ANALYSIS_SUSPICIOUS_RULE,
    PROVISIONAL_RULE,
)
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.intel.advisories import shipped
from cordon_scanner.intel.advisories.advisories import Advisory, AdvisoryDatabase
from cordon_scanner.intel.analysis import store as analysis_store
from cordon_scanner.intel.analysis.store import AnalysisStore
from cordon_scanner.intel.base import FeedError
from cordon_scanner.intel.malware.feed import FeedRoles, FeedStore
from kits.feedkit import FeedKit, SignedFeed
from support import ROOT as REPO

V: dict[str, Any] = json.loads(
    (
        REPO / "tests" / "unit" / "data" / "analysis_verdicts" / "analysis_trust_vectors.json"
    ).read_text("utf-8")
)
NOW: int = V["now"]
ISSUED = datetime.fromtimestamp(NOW, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class AnalysisFeed(SignedFeed):
    """A test feed whose root pins the analysis root, as the shipped root.json will."""

    def root(self) -> dict[str, Any]:
        body = FeedKit.root_body(1, self.roles())
        body["analysis_root"] = dict(V["root"])
        return FeedKit.signed(body, self.root_key)

    def client(self, **overrides: Any):
        return super().client(clock=lambda: float(NOW), **overrides)


class Kit:
    @staticmethod
    def record(case: str, *, name: str = "evil-thing", version: str = "1.0.0") -> dict[str, Any]:
        document = V["verdicts"][case]["document"]
        raw = bytes.fromhex(json.loads(document)["record"])
        return {
            "id": "cordon-analysis:" + hashlib.sha256(raw).hexdigest(),
            "origin": "cordon-analysis",
            "ecosystem": "npm",
            "name": name,
            "versions": [version],
            "malicious": True,
            "sha256": "11" * 32,
            "summary": "ran in the isolated analysis service",
            "signed_verdict": document,
        }

    @staticmethod
    def delta(serial: int, *, advisories=None, provisional=None, analysis=None) -> bytes:
        body: dict[str, Any] = {"serial": serial, "advisories": advisories or {}}
        if provisional is not None:
            body["provisional"] = provisional
        if analysis is not None:
            body["analysis"] = analysis
        return gzip.compress(FeedRoles.canonical(body), mtime=0)

    KEYS: ClassVar[dict[str, Any]] = {
        "certificates": [V["certificates"]["epoch1"]],
        "revocations": V["lists"]["serial2"],
        "delegated": V["lists"]["delegated_serial3"],
    }

    @staticmethod
    def project(tmp_path: Path, name: str, version: str) -> Path:
        tmp_path.mkdir(parents=True, exist_ok=True)
        (tmp_path / "package.json").write_text(
            json.dumps({"name": "app", "version": "1.0.0", "dependencies": {name: version}}),
            encoding="utf-8",
        )
        (tmp_path / "package-lock.json").write_text(
            json.dumps(
                {
                    "name": "app",
                    "version": "1.0.0",
                    "lockfileVersion": 3,
                    "packages": {
                        "": {"name": "app", "version": "1.0.0", "dependencies": {name: version}},
                        f"node_modules/{name}": {"version": version},
                    },
                }
            ),
            encoding="utf-8",
        )
        return tmp_path

    @staticmethod
    def rules(project: Path, database: AdvisoryDatabase | None = None) -> set[str]:
        config = Config.default().with_overrides(use_cache=False)
        unrelated = Advisory(
            ecosystem="npm", name="unrelated", versions=("1.0.0",), summary="s", identifier="GHSA-x"
        )
        detector = AdvisoryDetector(
            database if database is not None else AdvisoryDatabase((unrelated,))
        )
        return {f.rule_id for f in Scanner(config, detectors=(detector,)).scan(project).findings}


class Isolated:
    """A fresh cache, a fixed clock and no refusals counted, for every test."""

    @pytest.fixture(autouse=True)
    def isolated(self, tmp_path, monkeypatch):
        monkeypatch.setenv("CORDON_CACHE_DIR", str(tmp_path / "cache"))
        monkeypatch.delenv("CORDON_OFFLINE", raising=False)
        monkeypatch.setattr(analysis_store.time, "time", lambda: float(NOW))
        AnalysisStore.refused.clear()
        shipped.ShippedAdvisories.reset_caches()
        yield
        shipped.ShippedAdvisories.reset_caches()

    @staticmethod
    def at_serial_two(**delta: Any) -> AnalysisFeed:
        feed = AnalysisFeed()
        feed.publish(1, full=(1, FeedKit.full_bundle({"npm": []})), issued=ISSUED)
        feed.client().update()
        feed.publish(2, deltas={2: Kit.delta(2, **delta)}, issued=ISSUED)
        feed.client().update()
        return feed


class TestTheFeed(Isolated):
    def test_a_believed_confirmed_verdict_is_kept_and_annotated(self) -> None:
        record = Kit.record("malicious_two_runs")
        Isolated.at_serial_two(
            advisories={"npm": {"upsert": [record], "withdraw": []}}, analysis=Kit.KEYS
        )
        kept, _ = FeedStore.read_overlay("npm")
        assert [r["id"] for r in kept] == [record["id"]]
        assert kept[0]["analysis"]["verdict"] == "malicious" and kept[0]["analysis"]["runs"] == 2

    @pytest.mark.parametrize(
        "case",
        [
            "tampered_after_signing",
            "signed_by_a_stranger",
            "expired",
            "revoked_host",
            "revoked_by_delegate",
        ],
    )
    def test_a_verdict_not_believed_is_dropped_and_counted(self, case: str) -> None:
        Isolated.at_serial_two(
            advisories={"npm": {"upsert": [Kit.record(case)], "withdraw": []}}, analysis=Kit.KEYS
        )
        assert FeedStore.read_overlay("npm")[0] == []
        assert sum(AnalysisStore.refused.values()) == 1

    def test_labels_that_name_another_package_or_version_are_refused(self) -> None:
        wrong = [
            Kit.record("malicious_two_runs", name="other"),
            Kit.record("malicious_two_runs", version="1.0.1"),
        ]
        Isolated.at_serial_two(
            advisories={"npm": {"upsert": wrong, "withdraw": []}}, analysis=Kit.KEYS
        )
        assert FeedStore.read_overlay("npm")[0] == []

    def test_an_id_that_is_not_the_signed_records_is_refused(self) -> None:
        forged = {**Kit.record("malicious_two_runs"), "id": "cordon-analysis:" + "0" * 64}
        Isolated.at_serial_two(
            advisories={"npm": {"upsert": [forged], "withdraw": []}}, analysis=Kit.KEYS
        )
        assert FeedStore.read_overlay("npm")[0] == []

    def test_a_record_claiming_the_prefix_without_the_origin_is_refused(self) -> None:
        sneaky = {**Kit.record("malicious_two_runs")}
        del sneaky["origin"]
        Isolated.at_serial_two(
            advisories={"npm": {"upsert": [sneaky], "withdraw": []}}, analysis=Kit.KEYS
        )
        assert FeedStore.read_overlay("npm")[0] == []

    def test_a_suspicious_verdict_is_never_a_confirmed_record(self) -> None:
        record = Kit.record("suspicious_npm", name="odd-thing")
        Isolated.at_serial_two(
            advisories={"npm": {"upsert": [record], "withdraw": []}}, analysis=Kit.KEYS
        )
        assert FeedStore.read_overlay("npm")[0] == []

    def test_other_records_are_untouched(self) -> None:
        other = {
            "id": "OSV-1",
            "ecosystem": "npm",
            "name": "x",
            "versions": ["1"],
            "malicious": True,
        }
        Isolated.at_serial_two(
            advisories={"npm": {"upsert": [other], "withdraw": []}}, analysis=Kit.KEYS
        )
        assert [r["id"] for r in FeedStore.read_overlay("npm")[0]] == ["OSV-1"]

    def test_without_the_keys_nothing_from_the_service_is_believed(self) -> None:
        Isolated.at_serial_two(
            advisories={"npm": {"upsert": [Kit.record("malicious_two_runs")], "withdraw": []}}
        )
        assert FeedStore.read_overlay("npm")[0] == []


class TestTheKeysInTheFeed(Isolated):
    def test_a_list_that_drops_an_entry_refuses_the_whole_update(self) -> None:
        feed = Isolated.at_serial_two(analysis=Kit.KEYS)
        feed.publish(
            3,
            deltas={
                2: Kit.delta(2, analysis=Kit.KEYS),
                3: Kit.delta(3, analysis={"revocations": V["lists"]["serial3_drops_a_host"]}),
            },
            issued=ISSUED,
        )
        with pytest.raises(FeedError, match="sandbox verdict keys were refused"):
            feed.client().update()

    def test_a_certificate_the_root_did_not_sign_refuses_the_whole_update(self) -> None:
        feed = AnalysisFeed()
        feed.publish(1, full=(1, FeedKit.full_bundle({"npm": []})), issued=ISSUED)
        feed.client().update()
        bad = {**Kit.KEYS, "certificates": [V["certificates"]["by_stranger"]]}
        feed.publish(2, deltas={2: Kit.delta(2, analysis=bad)}, issued=ISSUED)
        with pytest.raises(FeedError):
            feed.client().update()

    def test_keys_in_a_feed_whose_root_pins_no_analysis_root_are_refused(self) -> None:
        feed = SignedFeed()
        feed.publish(1, full=(1, FeedKit.full_bundle({"npm": []})), issued=ISSUED)
        feed.client(clock=lambda: float(NOW)).update()
        feed.publish(2, deltas={2: Kit.delta(2, analysis=Kit.KEYS)}, issued=ISSUED)
        with pytest.raises(FeedError, match="pins no analysis root"):
            feed.client(clock=lambda: float(NOW)).update()


class TestTheScan(Isolated):
    def test_a_confirmed_verdict_blocks_under_its_own_rule(self, tmp_path) -> None:
        record = Kit.record("malicious_two_runs")
        confirmed = Advisory(
            ecosystem="npm",
            name="evil-thing",
            versions=("1.0.0",),
            malicious=True,
            summary="s",
            identifier=record["id"],
        )
        rules = Kit.rules(
            Kit.project(tmp_path / "p", "evil-thing", "1.0.0"), AdvisoryDatabase((confirmed,))
        )
        assert ANALYSIS_MALICIOUS_RULE in rules

    def test_a_believed_suspicious_verdict_is_shown_below_the_gate(self, tmp_path) -> None:
        record = Kit.record("suspicious_npm", name="odd-thing")
        Isolated.at_serial_two(
            provisional={"npm": {"upsert": [record], "withdraw": []}}, analysis=Kit.KEYS
        )
        rules = Kit.rules(Kit.project(tmp_path / "p", "odd-thing", "1.0.0"))
        assert ANALYSIS_SUSPICIOUS_RULE in rules and PROVISIONAL_RULE not in rules

    def test_a_single_malicious_run_holds_the_version_for_review(self, tmp_path) -> None:
        # The two-run record is accepted in the provisional section too: there it pauses the version.
        record = Kit.record("malicious_two_runs")
        Isolated.at_serial_two(
            provisional={"npm": {"upsert": [record], "withdraw": []}}, analysis=Kit.KEYS
        )
        assert PROVISIONAL_RULE in Kit.rules(Kit.project(tmp_path / "p", "evil-thing", "1.0.0"))

    def test_an_unbelieved_provisional_record_changes_nothing(self, tmp_path) -> None:
        record = Kit.record("revoked_host")
        Isolated.at_serial_two(
            provisional={"npm": {"upsert": [record], "withdraw": []}}, analysis=Kit.KEYS
        )
        rules = Kit.rules(Kit.project(tmp_path / "p", "evil-thing", "1.0.0"))
        assert PROVISIONAL_RULE not in rules and ANALYSIS_SUSPICIOUS_RULE not in rules
