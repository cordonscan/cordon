"""The full bundle's `analysis.json` as the feed reads it: absent, unreadable, not JSON, and the records it holds for one
ecosystem when the file is not the shape it should be."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from cordon_scanner.intel.advisories.advisories import AdvisoryFiles
from cordon_scanner.intel.malware.feed import FeedError, FeedStore

if TYPE_CHECKING:
    from pathlib import Path


class Kit:
    @staticmethod
    def serving(monkeypatch: pytest.MonkeyPatch, path: Path | None) -> None:
        monkeypatch.setattr(AdvisoryFiles, "trusted_user_file", staticmethod(lambda name: path))


class TestTheBundledFile:
    def test_a_bundle_with_no_analysis_file_has_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.serving(monkeypatch, None)
        assert FeedStore._bundled_analysis() is None
        assert FeedStore._bundled_analysis_records("npm") == []

    def test_a_file_that_is_not_json_is_a_named_feed_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        file = tmp_path / "analysis.json"
        file.write_text("{not json", encoding="utf-8")
        Kit.serving(monkeypatch, file)
        with pytest.raises(FeedError, match=r"analysis\.json is not valid JSON"):
            FeedStore._bundled_analysis()

    def test_a_file_that_cannot_be_read_is_the_same_named_feed_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.serving(monkeypatch, tmp_path / "missing.json")
        with pytest.raises(FeedError, match=r"analysis\.json is not valid JSON"):
            FeedStore._bundled_analysis()

    def test_a_file_that_cannot_be_read_gives_no_records_instead_of_stopping_the_scan(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Kit.serving(monkeypatch, tmp_path / "missing.json")
        assert FeedStore._bundled_analysis_records("npm") == []


class TestTheRecordsItHolds:
    @pytest.mark.parametrize(
        ("document", "expected"),
        [
            ({"records": {"npm": [{"id": "a"}, 5, "x", {"id": "b"}]}}, [{"id": "a"}, {"id": "b"}]),
            ({"records": {"pypi": [{"id": "a"}]}}, []),
            ({"records": {"npm": "not a list"}}, []),
            ({"records": ["npm"]}, []),
            ({"records": None}, []),
            ([{"id": "a"}], []),
            ("text", []),
        ],
    )
    def test_only_the_dict_records_listed_for_the_ecosystem_are_returned(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        document: Any,
        expected: list[dict[str, str]],
    ) -> None:
        file = tmp_path / "analysis.json"
        file.write_text(json.dumps(document), encoding="utf-8")
        Kit.serving(monkeypatch, file)
        assert FeedStore._bundled_analysis_records("npm") == expected
