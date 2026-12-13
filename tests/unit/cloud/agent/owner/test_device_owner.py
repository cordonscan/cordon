"""A device report says who owns the device's work as the platform's own keyed hash of the git author address, and never the address.

The hash is `hex(HMAC-SHA256(ownership key, lower-cased address))[:16]`, what the platform makes of an author, with the id of the key
that made it. With no git address, or no key received yet, the field is absent and says why; a rotated key changes the hash and its id.
"""

from __future__ import annotations

import base64
import json
import os
import stat
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.agent.owner.device_owner import DeviceOwner
from cordon_scanner.cloud.agent.report_queue import ReportQueue
from cordon_scanner.cloud.device import DeviceInventory
from cordon_scanner.cloud.local_store import LocalStore
from cordon_scanner.foundation.files.atomic import AtomicFile
from cordon_scanner.foundation.paths import StatePaths

#: What the platform's `OwnershipKeyService.author_hash` gives for this key and address (pinned in inventory/tests/services/test_the_author_hash_is_a_fixed_function_the_device_agent_repeats.py).
SECRET = base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=")
ADDRESS = "Ada.Lovelace@Example.com"
PLATFORM_HASH = "a92abc83902280fc"
KEY_ID = "ok-1a2b3c4d"
OTHER_SECRET = base64.urlsafe_b64encode(bytes(range(32, 64))).decode().rstrip("=")


class Answers:
    @staticmethod
    def with_key(secret: str = SECRET, key_id: str = KEY_ID) -> dict[str, Any]:
        return {"receipt": "r-1", "ownership_key": {"key": secret, "key_id": key_id}}


class TestTheHashIsThePlatformsOwn:
    def test_it_matches_what_the_platform_makes_of_the_same_address_and_key(
        self, tmp_path: Path
    ) -> None:
        assert DeviceOwner.keep(Answers.with_key())
        fields = DeviceOwner.fields(ADDRESS)
        assert fields == {"owner": {"hash": PLATFORM_HASH, "key_id": KEY_ID}}

    def test_case_and_surrounding_space_in_the_address_do_not_change_it(
        self, tmp_path: Path
    ) -> None:
        DeviceOwner.keep(Answers.with_key())
        assert DeviceOwner.fields(f"  {ADDRESS.upper()}\n") == DeviceOwner.fields(ADDRESS.lower())

    def test_a_rotated_key_changes_the_hash_and_its_id(self, tmp_path: Path) -> None:
        DeviceOwner.keep(Answers.with_key())
        before = DeviceOwner.fields(ADDRESS)["owner"]
        DeviceOwner.keep(Answers.with_key(OTHER_SECRET, "ok-99887766"))
        after = DeviceOwner.fields(ADDRESS)["owner"]
        assert after["key_id"] == "ok-99887766" and after["hash"] != before["hash"]
        assert len(after["hash"]) == 16

    def test_a_different_address_is_a_different_hash(self, tmp_path: Path) -> None:
        DeviceOwner.keep(Answers.with_key())
        assert DeviceOwner.fields("grace@example.com") != DeviceOwner.fields(ADDRESS)


class TestTheKeyIsKeptPrivately:
    def test_it_is_kept_beside_the_install_key_readable_by_its_owner_only(self) -> None:
        assert DeviceOwner.keep(Answers.with_key())
        path = DeviceOwner.path()
        assert path.parent == StatePaths.key_dir() and path.is_file()
        if os.name != "nt":
            assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert DeviceOwner.load() is not None

    def test_a_key_with_another_id_replaces_it_and_the_same_one_is_not_written_again(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        writes: list[Path] = []
        real = AtomicFile.write
        monkeypatch.setattr(
            AtomicFile,
            "write",
            staticmethod(lambda path, data: writes.append(path) or real(path, data)),
        )
        DeviceOwner.keep(Answers.with_key())
        DeviceOwner.keep(Answers.with_key())
        assert len(writes) == 1
        DeviceOwner.keep(Answers.with_key(OTHER_SECRET, "ok-99887766"))
        assert len(writes) == 2 and DeviceOwner.load().key_id == "ok-99887766"  # type: ignore[union-attr]
        assert json.loads(DeviceOwner.path().read_text(encoding="utf-8"))["key"] == OTHER_SECRET

    def test_a_link_in_its_place_is_not_read(self, tmp_path: Path) -> None:
        DeviceOwner.keep(Answers.with_key())
        elsewhere = tmp_path / "elsewhere"
        elsewhere.write_text(DeviceOwner.path().read_text(encoding="utf-8"), encoding="utf-8")
        DeviceOwner.path().unlink()
        try:
            DeviceOwner.path().symlink_to(elsewhere)
        except OSError:  # no links to make here: nothing to read through
            return
        assert DeviceOwner.load() is None

    def test_keeping_and_using_it_prints_and_logs_nothing(
        self, capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
    ) -> None:
        DeviceOwner.keep(Answers.with_key())
        DeviceOwner.fields(ADDRESS)
        seen = capsys.readouterr()
        assert SECRET not in seen.out + seen.err + caplog.text


class TestNothingIsGuessed:
    def test_no_git_address_is_absent_with_the_reason(self, tmp_path: Path) -> None:
        DeviceOwner.keep(Answers.with_key())
        assert DeviceOwner.fields("  ") == {"owner_absent": DeviceOwner.NO_EMAIL}

    def test_no_key_yet_is_absent_with_the_reason(self, tmp_path: Path) -> None:
        assert DeviceOwner.fields(ADDRESS) == {"owner_absent": DeviceOwner.NO_KEY}

    @pytest.mark.parametrize(
        "answer",
        [
            {},
            {"ownership_key": None},
            {"ownership_key": {"key": SECRET}},
            {"ownership_key": {"key": SECRET, "key_id": "not-a-key-id"}},
            {"ownership_key": {"key": "AAAA", "key_id": KEY_ID}},
            {"ownership_key": {"key": "!!!", "key_id": KEY_ID}},
            {"ownership_key": {"key": 5, "key_id": KEY_ID}},
        ],
    )
    def test_an_answer_that_is_not_a_key_keeps_nothing(
        self, tmp_path: Path, answer: dict[str, Any]
    ) -> None:
        assert DeviceOwner.keep(answer) is False
        assert DeviceOwner.load() is None

    def test_a_missing_git_gives_an_empty_address(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        from cordon_scanner.foundation.errors import SourceError
        from cordon_scanner.sources.git import GitRepository

        def absent() -> str:
            raise SourceError("git is not installed")

        monkeypatch.setattr(GitRepository, "binary", staticmethod(absent))
        assert DeviceOwner.git_email(tmp_path) == ""

    def test_the_address_is_read_from_git_config(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "gitconfig"))
        monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
        (tmp_path / "gitconfig").write_text(f"[user]\n\temail = {ADDRESS}\n", encoding="utf-8")
        assert DeviceOwner.git_email(tmp_path) == ADDRESS
        (tmp_path / "gitconfig").write_text("", encoding="utf-8")
        assert DeviceOwner.git_email(tmp_path) == ""


class TestTheReportCarriesTheHashAndNeverTheAddress:
    def test_no_address_or_name_is_anywhere_in_the_report_body(self, tmp_path: Path) -> None:
        DeviceOwner.keep(Answers.with_key())
        payload = DeviceInventory.collect(home=tmp_path, owner=DeviceOwner.fields(ADDRESS))
        body = json.dumps(payload, sort_keys=True)
        assert payload["device"]["owner"] == {"hash": PLATFORM_HASH, "key_id": KEY_ID}
        for secret in (ADDRESS, ADDRESS.lower(), "Lovelace", "example.com", SECRET):
            assert secret not in body

    def test_an_absent_owner_travels_as_its_reason(self, tmp_path: Path) -> None:
        payload = DeviceInventory.collect(home=tmp_path, owner=DeviceOwner.fields(""))
        assert (
            "owner" not in payload["device"]
            and payload["device"]["owner_absent"] == DeviceOwner.NO_EMAIL
        )

    def test_a_report_without_the_owner_asked_for_carries_neither(self, tmp_path: Path) -> None:
        device = DeviceInventory.collect(home=tmp_path)["device"]
        assert "owner" not in device and "owner_absent" not in device

    def test_the_key_the_platform_answers_with_is_kept_for_the_next_report(
        self, tmp_path: Path
    ) -> None:
        store = LocalStore(tmp_path)

        def answer(
            method: str, url: str, *, body: bytes | None, headers: dict[str, str]
        ) -> tuple[int, bytes]:
            return 202, json.dumps(Answers.with_key()).encode()

        receipt = ReportQueue.deliver(
            {"device": {"install_id": "abc"}},
            store,
            url="https://x.example",
            token="t",
            transport=answer,
        )
        assert receipt == "r-1"
        assert DeviceOwner.fields(ADDRESS) == {"owner": {"hash": PLATFORM_HASH, "key_id": KEY_ID}}
