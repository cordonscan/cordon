"""The per-install key a secret's evidence hash is computed with.

A secret finding's evidence is a hash of the matched value, and it travels into SARIF, CI logs and
cloud uploads. An unsalted SHA-256 of a short or partly known credential is recoverable by
guessing offline: hash every candidate, compare. Keyed with a secret that never leaves the machine,
the hash still identifies the same value within one install -- which is all deduplication, the
history pass and the issuer check use it for -- and says nothing to anyone without the key.

The key lives beside the scan cache's own key (`ScanCache.key_dir`, owner-only), created once.
Where that directory cannot be written, a per-process key is used: the hash is then stable for one
run, which is still everything the scanner itself needs.
"""

from __future__ import annotations

import contextlib
import hmac
import os
import secrets
import threading
import time
from pathlib import Path

from cordon_scanner.foundation.paths import StatePaths

KEY_NAME = ".cordon-evidence-key"
KEY_BYTES = 32


class EvidenceKey:
    """The key, loaded or created once per process."""

    _key: bytes | None = None
    _lock = threading.Lock()

    @classmethod
    def key(cls) -> bytes:
        with cls._lock:
            if cls._key is None:
                cls._key = cls._load_or_create() or secrets.token_bytes(KEY_BYTES)
            return cls._key

    @classmethod
    def _load_or_create(cls) -> bytes | None:
        try:
            directory = StatePaths.key_dir()
            path = directory / KEY_NAME
            if path.is_file() and not path.is_symlink():
                raw = cls._read_published(path)
                if raw is not None:
                    return raw
            directory.mkdir(parents=True, exist_ok=True)
            return cls._create(path)
        except OSError:
            return None

    #: How long a reader waits for another process that is publishing the key (seconds, in steps).
    PUBLISH_WAIT = (0.01, 0.02, 0.05, 0.1, 0.2, 0.4)

    @classmethod
    def _create(cls, path: Path) -> bytes | None:
        """Publish a fresh key whole, or read the one another process published.

        The key is written to a private temporary file first and only then linked into place, so the
        name never points at a half-written key: parallel scan workers starting together each read the
        same 32 bytes, and a secret's evidence hash is the same in every worker and every run."""
        fresh = secrets.token_bytes(KEY_BYTES)
        temporary = path.with_name(f"{KEY_NAME}.{os.getpid()}.{secrets.token_hex(4)}")
        try:
            descriptor = os.open(
                temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600
            )
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(fresh)
                handle.flush()
                os.fsync(handle.fileno())
            try:
                os.link(temporary, path)
                return fresh
            except FileExistsError:
                return cls._read_published(path)
            except OSError:
                # No hard links here (some network and FAT file systems): fall back to an exclusive create.
                return cls._create_exclusive(path, fresh)
        finally:
            with contextlib.suppress(OSError):
                temporary.unlink()

    @classmethod
    def _create_exclusive(cls, path: Path, fresh: bytes) -> bytes | None:
        try:
            descriptor = os.open(
                path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600
            )
        except FileExistsError:
            return cls._read_published(path)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(fresh)
        return fresh

    @classmethod
    def _read_published(cls, path: Path) -> bytes | None:
        """The key another process published; a writer still mid-way is waited for, briefly.

        A read that fails is waited out the same way: on Windows a file another process is linking or closing refuses a
        read for a moment (a sharing violation, `PermissionError`). Giving up on it left this process with a key of its
        own, and every seal another process made, and every seal this one made for another to check, then failed."""
        for pause in (0.0, *cls.PUBLISH_WAIT):
            if pause:
                time.sleep(pause)
            try:
                raw = path.read_bytes()
            except OSError:
                continue
            if len(raw) == KEY_BYTES:
                return raw
        return None

    @classmethod
    def digest(cls, raw: bytes) -> str:
        return "hmac-sha256:" + hmac.new(cls.key(), raw, "sha256").hexdigest()
