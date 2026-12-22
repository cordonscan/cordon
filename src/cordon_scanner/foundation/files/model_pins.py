"""Model files by pinned hash: a model whose bytes are not the ones pinned is refused, never loaded or fallen back from.

`model-pins.json` (in `foundation/data`) names each model file Cordon ships or loads, with its SHA-256 and size, and for
a file that must also be signed (a trained adapter) the id of the key that signs it; the keys are pinned beside them,
as P-256 public points. `ModelPins.verify` reads the file and refuses, by a code, when:

    no_pin            the file's name has no pin (a model nobody pinned is not loaded)
    size              its size is not the pinned size
    hash              its SHA-256 is not the pinned one
    unsigned          its pin names a signer and no signature was given
    unknown_signer    its pin names a key the manifest does not hold
    signature         the signature does not verify under that key

A signature signs `cordon-model-v1`, the file's name and its SHA-256, one per line, so it binds the name as well as the
bytes and a large file is hashed once. Verification only: nothing here holds a secret.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, ClassVar, Final

from cordon_scanner.foundation.paths import PackagePaths
from cordon_scanner.foundation.signatures.ecdsa import Ecdsa

PINS_FILE: Final = PackagePaths.data("foundation") / "model-pins.json"


class ModelRefused(Exception):
    """A model file is not the one pinned. `code` says which check refused it; the message never carries its bytes."""

    def __init__(self, code: str, name: str) -> None:
        super().__init__(f"model {name!r} refused: {code}")
        self.code = code
        self.name = name


class ModelPins:
    DOMAIN: ClassVar[bytes] = b"cordon-model-v1"
    SHA256: ClassVar[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")
    HEX: ClassVar[re.Pattern[str]] = re.compile(r"^[0-9a-f]{1,64}$")
    CHUNK: ClassVar[int] = 1 << 20

    def __init__(self, manifest: dict[str, Any]) -> None:
        models = manifest.get("models")
        keys = manifest.get("keys", {})
        if not isinstance(models, dict) or not isinstance(keys, dict):
            raise ValueError("a model pin manifest holds `models` and `keys` objects")
        for name, pin in models.items():
            if not (
                isinstance(pin, dict)
                and isinstance(pin.get("sha256"), str)
                and self.SHA256.match(pin["sha256"])
                and isinstance(pin.get("size"), int)
                and not isinstance(pin.get("size"), bool)
                and pin["size"] >= 0
                and isinstance(pin.get("signer", ""), str)
            ):
                raise ValueError(
                    f"the pin of {name!r} is not a sha256, a size and an optional signer"
                )
        self.models: dict[str, dict[str, Any]] = models
        self.keys: dict[str, Any] = keys

    @classmethod
    def shipped(cls) -> ModelPins:
        return cls(json.loads(PINS_FILE.read_text(encoding="utf-8")))

    @classmethod
    def digest(cls, path: Path) -> tuple[str, int]:
        hasher = hashlib.sha256()
        size = 0
        with path.open("rb") as handle:
            while chunk := handle.read(cls.CHUNK):
                hasher.update(chunk)
                size += len(chunk)
        return hasher.hexdigest(), size

    @classmethod
    def statement(cls, name: str, sha256: str) -> bytes:
        return b"\n".join((cls.DOMAIN, name.encode("utf-8"), sha256.encode("ascii")))

    def key(self, key_id: str) -> tuple[Any, tuple[int, int]] | None:
        found = self.keys.get(key_id)
        if not isinstance(found, dict) or found.get("curve") != "P-256":
            return None
        x, y = found.get("x"), found.get("y")
        if not (
            isinstance(x, str) and isinstance(y, str) and self.HEX.match(x) and self.HEX.match(y)
        ):
            return None
        return (Ecdsa.P256, (int(x, 16), int(y, 16)))

    def verify(self, path: Path, *, signature: bytes | None = None, name: str | None = None) -> str:
        """The file's SHA-256 when it is the pinned model; `ModelRefused` otherwise. `name` defaults to the file's."""
        name = name or path.name
        pin = self.models.get(name)
        if pin is None:
            raise ModelRefused("no_pin", name)
        sha256, size = self.digest(path)
        if size != pin["size"]:
            raise ModelRefused("size", name)
        if sha256 != pin["sha256"]:
            raise ModelRefused("hash", name)
        signer = pin.get("signer", "")
        if signer:
            if signature is None:
                raise ModelRefused("unsigned", name)
            key = self.key(signer)
            if key is None:
                raise ModelRefused("unknown_signer", name)
            if not Ecdsa.verify(key, self.statement(name, sha256), signature, "sha256"):
                raise ModelRefused("signature", name)
        return sha256


__all__ = ["PINS_FILE", "ModelPins", "ModelRefused"]
