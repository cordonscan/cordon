"""Who owns this device's work, as the platform's own hash of the git author address.

The answer to a device report carries `ownership_key: {key, key_id}`: the organisation's secret for ownership hashes. The agent
keeps it beside the install's own key (`StatePaths.key_dir`), readable by its owner only, and replaces it when an answer brings
another key id. It is never printed, logged or put in a report. The report then carries, beside the install-keyed `user`,

    owner: {hash, key_id}   hash = hex(HMAC-SHA256(ownership key, lower-cased git config user.email))[:16]

which is exactly what the platform computes of an author (`OwnershipKeyService.author_hash`), so the platform can match a
device to the people its repositories name. No address or name leaves the device: only the keyed hash and which key made it.
With no git address, or no key received yet, the field is absent and `owner_absent` says why; nothing is guessed.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar, Final

from cordon_scanner.foundation.errors import SourceError
from cordon_scanner.foundation.files.atomic import AtomicFile
from cordon_scanner.foundation.paths import StatePaths
from cordon_scanner.sources.git import GIT_TIMEOUT, GitRepository

if TYPE_CHECKING:
    from collections.abc import Mapping

KEY_NAME: Final = ".cordon-ownership-key"


@dataclass(frozen=True, slots=True)
class OwnerKey:
    secret: bytes
    key_id: str


class DeviceOwner:
    KEY_ID: ClassVar[re.Pattern[str]] = re.compile(r"ok-[0-9a-f]{8}")
    MIN_BYTES: ClassVar[int] = 16
    HASH_HEX: ClassVar[int] = 16
    NO_EMAIL: ClassVar[str] = "git has no user.email on this device"
    NO_KEY: ClassVar[str] = (
        "no ownership key has come from the platform yet (it arrives in the answer to a report)"
    )

    @classmethod
    def parse(cls, found: object) -> OwnerKey | None:
        """The key an `ownership_key` answer names, or None when it is not one."""
        if not isinstance(found, dict):
            return None
        secret, key_id = found.get("key"), found.get("key_id")
        if (
            not isinstance(secret, str)
            or not isinstance(key_id, str)
            or not cls.KEY_ID.fullmatch(key_id)
        ):
            return None
        try:
            raw = base64.urlsafe_b64decode(secret + "=" * (-len(secret) % 4))
        except (binascii.Error, ValueError):
            return None
        return OwnerKey(raw, key_id) if len(raw) >= cls.MIN_BYTES else None

    @staticmethod
    def path() -> Path:
        return StatePaths.key_dir() / KEY_NAME

    @classmethod
    def keep(cls, answer: Mapping[str, Any]) -> bool:
        """Keep the ownership key of a device report's answer; False when it carries none or the directory cannot be written.
        A key with another id replaces the one kept; the same key is not written again."""
        found = answer.get("ownership_key")
        key = cls.parse(found)
        if key is None or not isinstance(found, dict):
            return False
        if cls.load() == key:
            return True
        body = json.dumps(
            {"key": found["key"], "key_id": key.key_id}, sort_keys=True, separators=(",", ":")
        )
        try:
            path = cls.path()
            path.parent.mkdir(parents=True, exist_ok=True)
            AtomicFile.write(path, body)
        except OSError:
            return False
        return True

    @classmethod
    def load(cls) -> OwnerKey | None:
        try:
            path = cls.path()
            if path.is_symlink() or not path.is_file():
                return None
            return cls.parse(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            return None

    @staticmethod
    def hashed(email: str, key: OwnerKey) -> str:
        """The platform's `author_hash`: HMAC-SHA256 of the lower-cased address under the key, first 16 hex characters."""
        return hmac.new(
            key.secret, (email or "").strip().lower().encode(), hashlib.sha256
        ).hexdigest()[: DeviceOwner.HASH_HEX]

    @staticmethod
    def git_email(home: Path | None = None) -> str:
        """The address `git config user.email` gives for this user, or empty when git or the setting is absent."""
        try:
            done = subprocess.run(  # noqa: S603 - absolute path, fixed argv, no shell
                [GitRepository.binary(), "config", "--get", "user.email"],
                cwd=home or Path.home(),
                capture_output=True,
                timeout=GIT_TIMEOUT,
                check=False,
                text=True,
                env=GitRepository._environment(),
            )
        except (
            subprocess.TimeoutExpired,
            OSError,
            SourceError,
        ):  # no git here is an absent address, not a failed report
            return ""
        return done.stdout.strip() if done.returncode == 0 else ""

    @classmethod
    def fields(cls, email: str | None = None) -> dict[str, Any]:
        """What the report's `device` gains: `owner` (the hash and its key id), or `owner_absent` with the reason."""
        address = cls.git_email() if email is None else email
        if not address.strip():
            return {"owner_absent": cls.NO_EMAIL}
        key = cls.load()
        if key is None:
            return {"owner_absent": cls.NO_KEY}
        return {"owner": {"hash": cls.hashed(address, key), "key_id": key.key_id}}


__all__ = ["DeviceOwner", "OwnerKey"]
