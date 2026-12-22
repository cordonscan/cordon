"""The CVE List baseline as it is fetched and read: only a release naming its baseline with a digest is
downloaded, the download is held to that SHA-256 and to a size ceiling, a baseline holding no record archive is
refused, and records give their severity, description and products in each form the schema allows."""

from __future__ import annotations

import hashlib
import io
import json
import zipfile

import pytest

from cordon_scanner.intel.advisories import cve_list
from cordon_scanner.intel.advisories.cve_list import CveList, CveListError

ASSET = "https://github.com/CVEProject/cvelistV5/releases/download/x/2026-11-28_all_CVEs_at_midnight.zip.zip"


class Release:
    """Helpers for test_cve_list_sources.py: GitHub's release record and the asset, served in memory."""

    @staticmethod
    def serve(monkeypatch: pytest.MonkeyPatch, releases: object, body: bytes = b"") -> list[str]:
        """Serves `releases` as GitHub's release list (one release dict is a list of one); the
        URLs downloaded, in order, are returned."""
        listed = [releases] if isinstance(releases, dict) else releases
        fetched: list[str] = []

        def urlopen(request, timeout: float = 0) -> io.BytesIO:
            if request.full_url == cve_list.RELEASES:
                return io.BytesIO(json.dumps(listed).encode())
            fetched.append(request.full_url)
            return io.BytesIO(body)

        monkeypatch.setattr(cve_list.urllib.request, "urlopen", urlopen)
        return fetched

    @staticmethod
    def asset(
        body: bytes,
        digest: str | None = None,
        url: str = ASSET,
        published: str = "2026-12-21T00:37:10Z",
    ) -> dict[str, object]:
        return {
            "published_at": published,
            "assets": [
                {"name": "other.zip"},
                {
                    "name": url.rsplit("/", 1)[1],
                    "digest": digest or "sha256:" + hashlib.sha256(body).hexdigest(),
                    "browser_download_url": url,
                },
            ],
        }

    @staticmethod
    def end_of_day(published: str = "2026-12-21T00:39:01Z") -> dict[str, object]:
        """The release GitHub calls latest for a while after midnight: the day's delta, no baseline."""
        return {
            "published_at": published,
            "assets": [
                {
                    "name": "2026-12-20_delta_CVEs_at_end_of_day.zip",
                    "digest": "sha256:" + "1" * 64,
                    "browser_download_url": "https://github.com/x/2026-12-20_delta_CVEs_at_end_of_day.zip",
                }
            ],
        }


class TestTheBaselineDownload:
    def test_a_baseline_matching_its_digest_is_kept(self, monkeypatch, tmp_path) -> None:
        Release.serve(monkeypatch, Release.asset(b"zip bytes"), b"zip bytes")
        assert CveList.fetch(tmp_path).read_bytes() == b"zip bytes"

    def test_a_release_naming_no_baseline_with_a_digest_is_refused(
        self, monkeypatch, tmp_path
    ) -> None:
        Release.serve(monkeypatch, {"assets": [{"name": "x_all_CVEs_at_midnight.zip.zip"}]})
        with pytest.raises(CveListError, match="names a baseline with a digest"):
            CveList.fetch(tmp_path)

    def test_when_the_newest_release_is_the_end_of_day_delta_the_one_before_it_gives_the_baseline(
        self, monkeypatch, tmp_path
    ) -> None:
        fetched = Release.serve(
            monkeypatch, [Release.end_of_day(), Release.asset(b"zip bytes")], b"zip bytes"
        )
        assert CveList.fetch(tmp_path).read_bytes() == b"zip bytes"
        assert fetched == [ASSET]

    def test_the_newest_baseline_is_taken_whatever_order_the_list_comes_in(
        self, monkeypatch, tmp_path
    ) -> None:
        older = ASSET.replace("2026-11-28", "2026-11-27")
        fetched = Release.serve(
            monkeypatch,
            [
                Release.asset(b"zip bytes", url=older, published="2026-11-27T00:30:00Z"),
                Release.end_of_day(),
                Release.asset(b"zip bytes", published="2026-11-28T00:30:00Z"),
            ],
            b"zip bytes",
        )
        CveList.fetch(tmp_path)
        assert fetched == [ASSET]

    def test_a_draft_or_pre_release_is_never_read(self, monkeypatch, tmp_path) -> None:
        draft = {**Release.asset(b"zip bytes", published="2026-12-22T00:00:00Z"), "draft": True}
        early = {
            **Release.asset(b"zip bytes", published="2026-12-22T00:00:01Z"),
            "prerelease": True,
        }
        Release.serve(monkeypatch, [draft, early, Release.end_of_day()], b"zip bytes")
        with pytest.raises(CveListError, match="names a baseline with a digest"):
            CveList.fetch(tmp_path)

    def test_an_answer_that_is_not_a_list_is_refused(self, monkeypatch, tmp_path) -> None:
        def urlopen(request, timeout: float = 0) -> io.BytesIO:
            return io.BytesIO(json.dumps({"message": "rate limited"}).encode())

        monkeypatch.setattr(cve_list.urllib.request, "urlopen", urlopen)
        with pytest.raises(CveListError, match="not a list"):
            CveList.fetch(tmp_path)

    def test_a_baseline_that_does_not_match_its_digest_is_removed(
        self, monkeypatch, tmp_path
    ) -> None:
        Release.serve(monkeypatch, Release.asset(b"x", "sha256:" + "0" * 64), b"other bytes")
        with pytest.raises(CveListError, match="does not match"):
            CveList.fetch(tmp_path)
        assert not (tmp_path / "cve-list-baseline.zip").exists()

    def test_a_baseline_past_the_ceiling_is_refused(self, monkeypatch, tmp_path) -> None:
        Release.serve(monkeypatch, Release.asset(b"x" * 64), b"x" * 64)
        monkeypatch.setattr(cve_list, "MAX_BASELINE_BYTES", 8)
        with pytest.raises(CveListError, match="larger than expected"):
            CveList.fetch(tmp_path)


class TestTheBaselinesRecords:
    def test_a_baseline_without_a_record_archive_is_refused(self, tmp_path) -> None:
        baseline = tmp_path / "baseline.zip"
        with zipfile.ZipFile(baseline, "w") as outer:
            outer.writestr("README.md", b"no records")
        with pytest.raises(CveListError, match="no record archive"):
            list(CveList.records(baseline))


class TestARecord:
    def test_a_record_rated_by_no_one_has_no_severity_and_no_english_description(self) -> None:
        record = {
            "containers": {"cna": {"metrics": [{}], "descriptions": [{"lang": "fr", "value": "x"}]}}
        }
        assert CveList.severity(record) == "" and CveList.description(record) == ""

    def test_an_adps_rating_is_used_when_the_cna_gives_none(self) -> None:
        record = {
            "containers": {
                "cna": {},
                "adp": [{"metrics": [{"cvssV3_1": {"baseSeverity": "HIGH"}}]}],
            }
        }
        assert CveList.severity(record) == "high"

    @pytest.mark.parametrize(
        ("cpe", "product"),
        [
            ("cpe:2.3:o:linux:kernel:6.1", None),
            ("cpe:2.3:a:x", None),
            ("cpe:/a:acme:tool:1.2", ("acme:tool", "1.2")),
            ("cpe:/a:acme:tool", ("acme:tool", "*")),
            ("cpe:/a:acme", None),
            ("purl:x", None),
        ],
    )
    def test_each_cpe_form_reads_as_its_product(
        self, cpe: str, product: tuple[str, str] | None
    ) -> None:
        assert CveList.product(cpe) == product

    def test_an_entry_with_no_application_cpe_states_no_range(self) -> None:
        record = {
            "containers": {
                "cna": {"affected": [{"cpes": ["cpe:2.3:o:linux:kernel:6.1:*"], "versions": []}]}
            }
        }
        assert list(CveList.ranges(record)) == []

    def test_an_inclusive_upper_bound_is_kept_and_a_wildcard_one_dropped(self) -> None:
        affected = {
            "cpes": ["cpe:2.3:a:acme:tool:*"],
            "versions": [
                {"status": "affected", "version": "1.0", "lessThanOrEqual": "1.4"},
                {"status": "affected", "version": "0", "lessThanOrEqual": "*"},
                {"status": "affected", "version": "2.0"},
                {"status": "affected", "version": "n/a"},
            ],
        }
        record = {"containers": {"cna": {"affected": [affected]}}}
        assert list(CveList.ranges(record)) == [
            ("acme:tool", {"versionStartIncluding": "1.0", "versionEndIncluding": "1.4"}),
            ("acme:tool", {}),
            ("acme:tool", {"v": "2.0"}),
        ]
