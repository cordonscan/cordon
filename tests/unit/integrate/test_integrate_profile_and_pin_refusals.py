"""The refusals of a signed profile (a body that is not an envelope, an unknown key, a document of another type, a mode
nobody knows) and of a scanner pin (an unreadable file, pypi.org unreachable, an answer with no files)."""

from __future__ import annotations

import base64
import io
import json
import urllib.error
from typing import TYPE_CHECKING, Any

import pytest

from cordon_scanner.foundation.errors import ConfigError
from cordon_scanner.integrate.pin import ScannerPin
from cordon_scanner.integrate.profile import PROFILE_TYPE, Profiles
from kits.feedkit import FeedKit

if TYPE_CHECKING:
    from pathlib import Path

SEED = b"\x07" * 32
KEYS = {"org-key": FeedKit.public_key(SEED).hex()}
GOOD = {"type": PROFILE_TYPE, "org": "acme", "mode": "warn", "fail_on": "high"}


class Kit:
    @staticmethod
    def envelope(payload: bytes, signatures: Any = None) -> bytes:
        if signatures is None:
            signatures = [{"keyid": "org-key", "sig": FeedKit.sign(SEED, payload).hex()}]
        return json.dumps(
            {"payload": base64.b64encode(payload).decode(), "signatures": signatures}
        ).encode()


class TestProfileRefusals:
    @pytest.mark.parametrize(
        "document",
        [
            b"not json",
            b"[]",
            json.dumps({"payload": "!!!", "signatures": []}).encode(),
            json.dumps({"signatures": []}).encode(),
        ],
    )
    def test_a_body_that_is_not_a_signed_envelope_is_refused_by_name(self, document: bytes) -> None:
        with pytest.raises(ConfigError, match="not a signed profile envelope"):
            Profiles.verify(document, KEYS)

    def test_signatures_that_are_not_entries_or_name_no_pinned_key_are_skipped_and_the_profile_is_refused(
        self,
    ) -> None:
        payload = json.dumps(GOOD).encode()
        mixed = [
            "not a mapping",
            {"keyid": "stranger", "sig": "00"},
            {"keyid": "org-key", "sig": "zz"},
        ]
        with pytest.raises(ConfigError, match="not signed by a pinned"):
            Profiles.verify(Kit.envelope(payload, mixed), KEYS)
        with pytest.raises(ConfigError, match="not signed by a pinned"):
            Profiles.verify(Kit.envelope(payload, "a string"), KEYS)

    def test_a_valid_entry_after_the_ones_to_skip_is_used(self) -> None:
        payload = json.dumps(GOOD).encode()
        good = {"keyid": "org-key", "sig": FeedKit.sign(SEED, payload).hex()}
        profile = Profiles.verify(
            Kit.envelope(payload, ["junk", {"keyid": "stranger", "sig": "00"}, good]), KEYS
        )
        assert (profile.mode, profile.key_id) == ("warn", "org-key")

    def test_signed_content_that_is_not_json_is_refused(self) -> None:
        with pytest.raises(ConfigError, match="not JSON"):
            Profiles.verify(Kit.envelope(b"\xff not json"), KEYS)

    @pytest.mark.parametrize(
        "body", [{**GOOD, "type": "something.else"}, ["a list"], {"org": "acme"}]
    )
    def test_a_signed_document_of_another_type_is_refused(self, body: Any) -> None:
        with pytest.raises(ConfigError, match=r"is not a cordon\.integrate-profile/v1 document"):
            Profiles.verify(Kit.envelope(json.dumps(body).encode()), KEYS)

    @pytest.mark.parametrize("change", [{"mode": "loud"}, {"fail_on": "none"}])
    def test_a_mode_or_threshold_cordon_does_not_know_is_refused(
        self, change: dict[str, str]
    ) -> None:
        with pytest.raises(ConfigError, match="not one Cordon knows"):
            Profiles.verify(Kit.envelope(json.dumps({**GOOD, **change}).encode()), KEYS)


class Reply(io.BytesIO):
    def __enter__(self) -> Reply:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class TestPinRefusals:
    def test_a_pin_file_that_cannot_be_read_names_the_path(self, tmp_path: Path) -> None:
        with pytest.raises(ConfigError, match="cannot read the pin file"):
            ScannerPin.from_file(tmp_path / "missing.txt")

    def test_a_published_version_is_pinned_by_the_hashes_pypi_lists_sorted(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        body = {
            "urls": [
                {"digests": {"sha256": "b" * 64}},
                {"digests": {"sha256": "a" * 64}},
                {"digests": {}},
                {},
            ]
        }
        asked: list[str] = []

        def answer(url: str, timeout: float) -> Reply:
            asked.append(url)
            return Reply(json.dumps(body).encode())

        monkeypatch.setattr("urllib.request.urlopen", answer)
        pin = ScannerPin.from_pypi("0.8.0")
        assert pin == ScannerPin("0.8.0", ("a" * 64, "b" * 64))
        assert asked == ["https://pypi.org/pypi/cordon-scanner/0.8.0/json"]

    @pytest.mark.parametrize("failure", [urllib.error.URLError("no route"), OSError("down")])
    def test_pypi_unreachable_is_a_named_refusal(
        self, monkeypatch: pytest.MonkeyPatch, failure: Exception
    ) -> None:
        def fail(url: str, timeout: float) -> Reply:
            raise failure

        monkeypatch.setattr("urllib.request.urlopen", fail)
        with pytest.raises(ConfigError, match=r"cannot read the hashes of cordon-scanner 0\.8\.0"):
            ScannerPin.from_pypi("0.8.0")

    def test_an_answer_that_is_not_json_or_lists_no_files_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("urllib.request.urlopen", lambda url, timeout: Reply(b"<html>"))
        with pytest.raises(ConfigError, match="cannot read the hashes"):
            ScannerPin.from_pypi("0.8.0")
        monkeypatch.setattr("urllib.request.urlopen", lambda url, timeout: Reply(b'{"urls": []}'))
        with pytest.raises(ConfigError, match="lists no files"):
            ScannerPin.from_pypi("0.8.0")
