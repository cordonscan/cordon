"""The analysis store's own refusal and fallback paths: sealed files that are missing or damaged, the pinned root, a clock
that cannot be read, kept lists below their floor, malformed sections, and the gate's handling of every shape of record."""

from __future__ import annotations

import hashlib
import json
from typing import TYPE_CHECKING, Any

import pytest

import cordon_scanner.intel.analysis.store as store
from cordon_scanner.foundation.files.seal import LocalSeal
from cordon_scanner.intel.analysis.store import AnalysisGate, AnalysisStore, FeedFiles
from cordon_scanner.intel.analysis.trust import AnalysisTrust, RevocationState, RootKey
from cordon_scanner.intel.base import FeedError
from cordon_scanner.intel.malware.feed_roles import FeedRoles
from support import ROOT as REPO

if TYPE_CHECKING:
    from pathlib import Path

V: dict[str, Any] = json.loads(
    (
        REPO / "tests" / "unit" / "data" / "analysis_verdicts" / "analysis_trust_vectors.json"
    ).read_text("utf-8")
)
NOW: int = V["now"]
ROOT = RootKey(V["root"]["algorithm"], bytes.fromhex(V["root"]["public_key"]))


class Kit:
    @staticmethod
    def seal(folder: Path, name: str, kind: str, value: dict[str, Any]) -> None:
        (folder / name).write_bytes(FeedRoles.canonical(LocalSeal.sealed(kind, value)))

    @staticmethod
    def record(case: str = "malicious_two_runs", **changes: Any) -> dict[str, Any]:
        document = V["verdicts"][case]["document"]
        raw = bytes.fromhex(json.loads(document)["record"])
        return {
            "id": "cordon-analysis:" + hashlib.sha256(raw).hexdigest(),
            "origin": "cordon-analysis",
            "ecosystem": "npm",
            "name": "evil-thing",
            "versions": ["1.0.0"],
            "malicious": True,
            "sha256": "11" * 32,
            "signed_verdict": document,
            **changes,
        }

    @staticmethod
    def believing(monkeypatch: pytest.MonkeyPatch) -> None:
        held = RevocationState(ROOT)
        held.accept_root(V["lists"]["serial2"])
        trust = AnalysisTrust(ROOT, held, published_at=NOW)
        trust.add_certificate(V["certificates"]["epoch1"])
        monkeypatch.setattr(AnalysisGate, "_trust", staticmethod(lambda: trust))


class Fixtures:
    @pytest.fixture(autouse=True)
    def folder(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        """The feed's folder is a fresh one; refusals are counted from zero."""
        feed = tmp_path / "feed"
        feed.mkdir()
        monkeypatch.setattr(FeedFiles, "directory", staticmethod(lambda: feed))
        AnalysisStore.refused.clear()
        return feed


class TestTheFeedsSealedFiles(Fixtures):
    def test_a_missing_or_damaged_or_unsealed_file_reads_as_nothing(self, folder: Path) -> None:
        assert FeedFiles.sealed("state.json", "feed-state") is None
        (folder / "state.json").write_text("{not json", encoding="utf-8")
        assert FeedFiles.sealed("state.json", "feed-state") is None
        (folder / "state.json").write_text(json.dumps({"fresh_at": 5}), encoding="utf-8")
        assert FeedFiles.sealed("state.json", "feed-state") is None

    def test_a_sealed_file_of_another_kind_is_not_read_as_this_one(self, folder: Path) -> None:
        Kit.seal(folder, "state.json", "feed-root", {"fresh_at": 5})
        assert FeedFiles.sealed("state.json", "feed-state") is None

    def test_the_freshness_time_is_read_and_a_value_that_is_not_a_number_is_zero(
        self, folder: Path
    ) -> None:
        assert FeedFiles.fresh_at() == 0
        Kit.seal(folder, "state.json", "feed-state", {"fresh_at": 1234.9})
        assert FeedFiles.fresh_at() == 1234
        Kit.seal(folder, "state.json", "feed-state", {"fresh_at": "yesterday"})
        assert FeedFiles.fresh_at() == 0
        Kit.seal(folder, "state.json", "feed-state", {"fresh_at": [1]})
        assert FeedFiles.fresh_at() == 0


class TestTheRootTheStoreTrusts(Fixtures):
    def test_the_pinned_root_is_used_when_no_verified_one_is_kept(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pinned = tmp_path / "feed-root.json"
        pinned.write_text(json.dumps({"analysis_root": V["root"]}), encoding="utf-8")
        monkeypatch.setattr(store, "ROOT_FILE", pinned)
        assert FeedFiles.root() == {"analysis_root": V["root"]}

    @pytest.mark.parametrize("text", [None, "{not json", "[1, 2]", '"text"'])
    def test_a_pinned_root_that_is_missing_or_not_an_object_is_no_root(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str | None
    ) -> None:
        pinned = tmp_path / "feed-root.json"
        if text is not None:
            pinned.write_text(text, encoding="utf-8")
        monkeypatch.setattr(store, "ROOT_FILE", pinned)
        assert FeedFiles.root() is None

    def test_no_root_given_means_the_one_the_install_holds(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(FeedFiles, "root", staticmethod(lambda: None))
        assert AnalysisStore.root_key(None) is None


class TestKeptLists(Fixtures):
    def test_lists_kept_below_the_floor_are_refused_by_name(self) -> None:
        kept = {
            "certificates": [],
            "revocations": V["lists"]["serial1"],
            "delegated": None,
            "floor": [2, ""],
        }
        with pytest.raises(Exception, match="below the floor"):
            AnalysisStore.revocation_state(kept, ROOT)

    def test_kept_lists_at_the_floor_rebuild_the_state_and_keep_it(self) -> None:
        kept = {
            "certificates": [],
            "revocations": V["lists"]["serial2"],
            "delegated": None,
            "floor": [2, ""],
        }
        assert AnalysisStore.revocation_state(kept, ROOT).floor[0] == 2


class TestMergingASection(Fixtures):
    @staticmethod
    def with_root(monkeypatch: pytest.MonkeyPatch, root: RootKey | None = ROOT) -> None:
        monkeypatch.setattr(AnalysisStore, "root_key", staticmethod(lambda document: root))

    @pytest.mark.parametrize(
        "section", [["a"], "text", {"unexpected": 1}, {"certificates": [], "extra": 1}]
    )
    def test_a_section_that_is_not_the_known_shape_is_a_named_refusal(self, section: Any) -> None:
        with pytest.raises(FeedError, match="malformed"):
            AnalysisStore.merge(AnalysisStore.empty(), section, {})

    def test_no_section_changes_nothing(self) -> None:
        kept = AnalysisStore.empty()
        AnalysisStore.merge(kept, None, {})
        assert kept == AnalysisStore.empty()

    def test_keys_in_a_feed_whose_root_pins_no_analysis_root_are_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.with_root(monkeypatch, None)
        with pytest.raises(FeedError, match="pins no analysis root"):
            AnalysisStore.merge(AnalysisStore.empty(), {"certificates": []}, {})

    def test_certificates_that_are_not_a_list_are_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.with_root(monkeypatch)
        with pytest.raises(FeedError, match="refused: certificates"):
            AnalysisStore.merge(AnalysisStore.empty(), {"certificates": "epoch1"}, {})

    def test_kept_certificates_are_replayed_and_a_new_one_is_added_once(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.with_root(monkeypatch)
        kept = AnalysisStore.empty()
        section = {
            "certificates": [V["certificates"]["epoch1"]],
            "revocations": V["lists"]["serial2"],
        }
        AnalysisStore.merge(kept, section, {})
        AnalysisStore.merge(kept, section, {})
        assert kept["certificates"] == [V["certificates"]["epoch1"]]
        assert kept["floor"][0] == 2

    def test_a_certificate_the_root_did_not_issue_is_a_named_refusal(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.with_root(monkeypatch)
        with pytest.raises(FeedError, match="were refused"):
            AnalysisStore.merge(
                AnalysisStore.empty(), {"certificates": [V["certificates"]["by_stranger"]]}, {}
            )

    def test_what_is_kept_survives_a_save_and_a_load(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.with_root(monkeypatch)
        kept = AnalysisStore.empty()
        AnalysisStore.merge(
            kept,
            {"certificates": [V["certificates"]["epoch1"]], "revocations": V["lists"]["serial2"]},
            {},
        )
        AnalysisStore.save(kept)
        assert AnalysisStore.load() == kept
        assert AnalysisStore.load() != AnalysisStore.empty()


class TestTheGatesTrust(Fixtures):
    def test_no_root_means_no_trust(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(AnalysisStore, "root_key", staticmethod(lambda document: None))
        assert AnalysisGate._trust() is None

    def test_kept_lists_below_their_floor_mean_no_trust(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(AnalysisStore, "root_key", staticmethod(lambda document: ROOT))
        kept = {
            "certificates": [],
            "revocations": V["lists"]["serial1"],
            "delegated": None,
            "floor": [3, ""],
        }
        monkeypatch.setattr(AnalysisStore, "load", classmethod(lambda cls: kept))
        assert AnalysisGate._trust() is None

    def test_a_root_and_good_kept_files_give_a_trust_that_has_the_certificates(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(AnalysisStore, "root_key", staticmethod(lambda document: ROOT))
        kept = {
            "certificates": [V["certificates"]["epoch1"]],
            "revocations": V["lists"]["serial2"],
            "delegated": None,
            "floor": [2, ""],
        }
        monkeypatch.setattr(AnalysisStore, "load", classmethod(lambda cls: kept))
        assert isinstance(AnalysisGate._trust(), AnalysisTrust)


class TestKeepingRecords(Fixtures):
    def test_records_that_are_not_the_services_pass_through_untouched_beside_the_services(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.believing(monkeypatch)
        plain = {"id": "OSV-1", "name": "x", "versions": ["1"]}
        kept = AnalysisGate.keep([plain, Kit.record()], "npm", confirmed=True, now=NOW)
        assert kept[0] == plain
        assert kept[1]["analysis"]["verdict"] == "malicious"

    def test_a_record_claiming_the_services_id_without_its_origin_is_dropped_and_counted(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.believing(monkeypatch)
        assert (
            AnalysisGate.keep([Kit.record(origin="elsewhere")], "npm", confirmed=True, now=NOW)
            == []
        )
        assert AnalysisStore.refused == {"the record id is not the signed record's": 1}

    def test_with_no_trust_every_service_record_is_dropped_and_counted_and_others_stay(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(AnalysisGate, "_trust", staticmethod(lambda: None))
        plain = {"id": "OSV-1"}
        assert AnalysisGate.keep([Kit.record(), plain], "npm", confirmed=False, now=NOW) == [plain]
        assert AnalysisStore.refused == {"no analysis trust": 1}

    @pytest.mark.parametrize("versions", [[], ["1.0.0", "1.0.1"], "1.0.0", [1], None])
    def test_a_verdict_must_name_exactly_one_version(
        self, monkeypatch: pytest.MonkeyPatch, versions: Any
    ) -> None:
        Kit.believing(monkeypatch)
        assert (
            AnalysisGate.keep([Kit.record(versions=versions)], "npm", confirmed=False, now=NOW)
            == []
        )
        assert AnalysisStore.refused == {"a verdict names exactly one version": 1}

    def test_an_incomplete_verdict_is_never_kept_and_is_not_a_refusal(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.believing(monkeypatch)
        assert AnalysisGate.keep([Kit.record("incomplete")], "npm", confirmed=False, now=NOW) == []
        assert AnalysisStore.refused == {}

    def test_a_confirmed_section_keeps_only_two_agreeing_malicious_runs(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.believing(monkeypatch)
        assert (
            AnalysisGate.keep(
                [Kit.record("suspicious_npm", name="odd-thing")], "npm", confirmed=True, now=NOW
            )
            == []
        )
        assert AnalysisStore.refused == {"a confirmed record needs two agreeing malicious runs": 1}

    def test_a_sample_hash_that_is_not_text_is_treated_as_absent_not_a_crash(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.believing(monkeypatch)
        kept = AnalysisGate.keep([Kit.record(sha256=5)], "npm", confirmed=True, now=NOW)
        assert [r["analysis"]["verdict"] for r in kept] == ["malicious"]
        assert AnalysisStore.refused == {}

    def test_the_clock_is_read_when_none_is_given(self, monkeypatch: pytest.MonkeyPatch) -> None:
        Kit.believing(monkeypatch)
        monkeypatch.setattr(store.time, "time", lambda: float(NOW))
        assert len(AnalysisGate.keep([Kit.record()], "npm", confirmed=True)) == 1
