"""`scripts/checks/fetch_fdroid_apks.py`: the GPL apps a test job reads are the ones whose SHA-256 is recorded, and only from F-Droid.

The jobs fetch them into the runner's temporary folder; a download that is not the recorded file is deleted and fails the job.
These tests serve fake files from a stand-in for f-droid.org, so nothing is downloaded.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from support import ROOT

_spec = importlib.util.spec_from_file_location(
    "fetch_fdroid_apks", ROOT / "scripts" / "checks" / "fetch_fdroid_apks.py"
)
assert _spec is not None and _spec.loader is not None
fetcher = importlib.util.module_from_spec(_spec)
sys.modules["fetch_fdroid_apks"] = fetcher
_spec.loader.exec_module(fetcher)
Apps = fetcher.Apps
Mismatch = fetcher.Mismatch
Unavailable = fetcher.Unavailable

TABLE = (
    ROOT / "tests" / "unit" / "data" / "rule_reference" / "android" / "fdroid" / "PROVENANCE.tsv"
)
HEADER = "file\tsha256\tsource\tlicence\tpackage\tversion\n"


class Served:
    """A stand-in for the repository host: each URL answers with the bytes given for it."""

    def __init__(self, files: dict[str, bytes]) -> None:
        self.files = files
        self.asked: list[str] = []

    def __call__(self, url: str, timeout: float = 0):
        self.asked.append(url)
        return io.BytesIO(self.files[url])


class Table:
    @staticmethod
    def write(tmp_path: Path, *rows: tuple[str, bytes, str, str]) -> Path:
        """Rows of (file, content, source, licence); the recorded hash is the content's."""
        lines = [
            f"{name}\t{hashlib.sha256(body).hexdigest()}\t{source}\t{licence}\tpkg\t1\n"
            for name, body, source, licence in rows
        ]
        path = tmp_path / "PROVENANCE.tsv"
        path.write_text(HEADER + "".join(lines), encoding="utf-8")
        return path


GPL = "https://f-droid.org/repo/a.gpl_1.apk"
MIT = "https://f-droid.org/repo/b.mit_2.apk"


class TestOnlyTheGplAppsAreFetched:
    def test_a_permissively_licensed_app_is_committed_and_not_fetched(
        self, tmp_path, monkeypatch
    ) -> None:
        table = Table.write(
            tmp_path,
            ("a.gpl_1.apk", b"gpl", GPL, "GPL-3.0-only"),
            ("b.mit_2.apk", b"mit", MIT, "MIT"),
        )
        served = Served({GPL: b"gpl"})
        monkeypatch.setattr(urllib.request, "urlopen", served)
        fetched = Apps.fetch(table, tmp_path / "apks")
        assert [p.name for p in fetched] == ["a.gpl_1.apk"] and served.asked == [GPL]
        assert fetched[0].read_bytes() == b"gpl"

    def test_the_committed_table_has_twelve_to_fetch_and_all_from_f_droid(self) -> None:
        rows = Apps.rows(TABLE)
        assert len(rows) == 12
        assert all(row["source"].startswith("https://f-droid.org/repo/") for row in rows)
        assert all(row["licence"].startswith("GPL") for row in rows)


class TestAFileThatDoesNotMatchItsRecordedHash:
    def test_it_is_deleted_and_the_job_fails(self, tmp_path, monkeypatch) -> None:
        table = Table.write(tmp_path, ("a.gpl_1.apk", b"gpl", GPL, "GPL-3.0-only"))
        monkeypatch.setattr(urllib.request, "urlopen", Served({GPL: b"changed"}))
        with pytest.raises(Mismatch, match="expected"):
            Apps.fetch(table, tmp_path / "apks")
        assert list((tmp_path / "apks").iterdir()) == []


class TestARowThatAsksForAnotherPlace:
    @pytest.mark.parametrize(
        "source",
        [
            "http://f-droid.org/repo/a.apk",
            "https://example.com/repo/a.apk",
            "https://f-droid.org.evil.test/repo/a.apk",
        ],
    )
    def test_only_the_f_droid_repository_is_fetched(self, tmp_path, source) -> None:
        table = Table.write(tmp_path, ("a.apk", b"x", source, "GPL-3.0-only"))
        with pytest.raises(Mismatch, match=re.escape("not https://f-droid.org/repo/")):
            Apps.rows(table)

    def test_a_name_that_climbs_out_of_the_folder_is_refused(self, tmp_path) -> None:
        table = Table.write(
            tmp_path, ("../a.apk", b"x", "https://f-droid.org/repo/a.apk", "GPL-3.0-only")
        )
        with pytest.raises(Mismatch, match="plain file name"):
            Apps.rows(table)


class Answers:
    """A stand-in host that gives, for each request, the next answer in turn: bytes, or an exception to raise."""

    def __init__(self, *answers: object) -> None:
        self.answers = list(answers)
        self.asked = 0

    def __call__(self, url: str, timeout: float = 0):
        self.asked += 1
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        if isinstance(answer, Broken):
            return answer
        return io.BytesIO(answer)


class Broken(io.RawIOBase):
    """A download whose connection drops after the first bytes have been written."""

    def __init__(self) -> None:
        self.sent = False

    def read(self, size: int = -1) -> bytes:
        if not self.sent:
            self.sent = True
            return b"part of the file"
        raise ConnectionResetError("dropped mid-download")

    def __enter__(self) -> Broken:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class Http:
    @staticmethod
    def error(code: int) -> urllib.error.HTTPError:
        return urllib.error.HTTPError(GPL, code, "status", {}, io.BytesIO(b""))  # type: ignore[arg-type]


class TestAnOutageOfFDroid:
    @pytest.fixture
    def waited(self, monkeypatch) -> list[int]:
        waits: list[int] = []
        monkeypatch.setattr(Apps, "sleep", staticmethod(waits.append))
        return waits

    def test_a_server_error_is_tried_again_and_the_file_arrives(
        self, tmp_path, monkeypatch, waited
    ) -> None:
        table = Table.write(tmp_path, ("a.gpl_1.apk", b"gpl", GPL, "GPL-3.0-only"))
        host = Answers(Http.error(502), Http.error(503), b"gpl")
        monkeypatch.setattr(urllib.request, "urlopen", host)
        fetched = Apps.fetch(table, tmp_path / "apks")
        assert fetched[0].read_bytes() == b"gpl" and host.asked == 3 and waited == [5, 15]

    def test_an_error_that_is_tried_again_is_closed(self, tmp_path, monkeypatch, waited) -> None:
        # An HTTP error holds its response; left open, it is a leaked file that Python 3.14 reports at the next test.
        table = Table.write(tmp_path, ("a.gpl_1.apk", b"gpl", GPL, "GPL-3.0-only"))
        refused = Http.error(503)
        monkeypatch.setattr(urllib.request, "urlopen", Answers(refused, b"gpl"))
        Apps.fetch(table, tmp_path / "apks")
        assert refused.fp.closed

    @pytest.mark.parametrize(
        "failure",
        [
            Http.error(429),
            urllib.error.URLError("refused"),
            TimeoutError("slow"),
            ConnectionResetError(),
        ],
    )
    def test_a_rate_limit_or_a_lost_connection_is_tried_again(
        self, tmp_path, monkeypatch, waited, failure
    ) -> None:
        table = Table.write(tmp_path, ("a.gpl_1.apk", b"gpl", GPL, "GPL-3.0-only"))
        monkeypatch.setattr(urllib.request, "urlopen", Answers(failure, b"gpl"))
        assert Apps.fetch(table, tmp_path / "apks")[0].read_bytes() == b"gpl" and waited == [5]

    def test_an_outage_that_lasts_fails_as_unavailable_after_four_attempts(
        self, tmp_path, monkeypatch, waited
    ) -> None:
        table = Table.write(tmp_path, ("a.gpl_1.apk", b"gpl", GPL, "GPL-3.0-only"))
        host = Answers(Http.error(502), Http.error(502), Http.error(502), Http.error(502))
        monkeypatch.setattr(urllib.request, "urlopen", host)
        with pytest.raises(Unavailable, match="did not answer after 4 attempts"):
            Apps.fetch(table, tmp_path / "apks")
        assert host.asked == 4 and waited == [5, 15, 45]
        assert list((tmp_path / "apks").iterdir()) == []

    def test_a_missing_file_is_not_tried_again(self, tmp_path, monkeypatch, waited) -> None:
        table = Table.write(tmp_path, ("a.gpl_1.apk", b"gpl", GPL, "GPL-3.0-only"))
        host = Answers(Http.error(404), b"gpl")
        monkeypatch.setattr(urllib.request, "urlopen", host)
        with pytest.raises(urllib.error.HTTPError) as raised:
            Apps.fetch(table, tmp_path / "apks")
        # The error raised to the caller holds its response; this test is that caller and closes it, else Python
        # 3.14 and later report the leaked file at the next test on the worker.
        raised.value.close()
        assert host.asked == 1 and waited == [] and raised.value.fp.closed

    def test_a_changed_file_is_not_tried_again(self, tmp_path, monkeypatch, waited) -> None:
        table = Table.write(tmp_path, ("a.gpl_1.apk", b"gpl", GPL, "GPL-3.0-only"))
        host = Answers(b"changed", b"gpl")
        monkeypatch.setattr(urllib.request, "urlopen", host)
        with pytest.raises(Mismatch, match="expected"):
            Apps.fetch(table, tmp_path / "apks")
        assert host.asked == 1 and waited == []

    def test_a_download_cut_off_part_way_leaves_no_partial_file(
        self, tmp_path, monkeypatch, waited
    ) -> None:
        table = Table.write(tmp_path, ("a.gpl_1.apk", b"gpl", GPL, "GPL-3.0-only"))
        monkeypatch.setattr(
            urllib.request, "urlopen", Answers(Broken(), Broken(), Broken(), Broken())
        )
        with pytest.raises(Unavailable):
            Apps.fetch(table, tmp_path / "apks")
        assert list((tmp_path / "apks").iterdir()) == []
