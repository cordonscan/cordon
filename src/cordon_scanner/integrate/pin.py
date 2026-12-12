"""The scanner release a generated pipeline installs, pinned by the sha256 of every published file.

The pin ships inside the package (`data/scanner-pin.txt`), so writing an integration needs no
network. A wheel cannot carry its own hash, so the pin is always that of the newest release when
this version was built; `--pin-file` takes a newer one, for example the `requirements.txt` a release
publishes.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from importlib import resources
from typing import TYPE_CHECKING, ClassVar

from cordon_scanner.foundation.errors import ConfigError
from cordon_scanner.foundation.network.downloads import Download

if TYPE_CHECKING:
    from pathlib import Path


@dataclass(frozen=True, slots=True)
class ScannerPin:
    version: str
    hashes: tuple[str, ...]

    _REQUIREMENT = re.compile(r"^cordon-scanner==([0-9][0-9A-Za-z.+-]*)\b")
    _HASH = re.compile(r"--hash=sha256:([0-9a-f]{64})\b")

    @classmethod
    def packaged(cls) -> ScannerPin:
        text = resources.files("cordon_scanner.integrate").joinpath("data/scanner-pin.txt")
        return cls.parse(text.read_text(encoding="utf-8"))

    @classmethod
    def from_file(cls, path: Path) -> ScannerPin:
        try:
            return cls.parse(path.read_text(encoding="utf-8"))
        except OSError as exc:
            raise ConfigError(f"cannot read the pin file {path}: {exc}") from exc

    @classmethod
    def parse(cls, text: str) -> ScannerPin:
        version = next(
            (
                m.group(1)
                for line in text.splitlines()
                if (m := cls._REQUIREMENT.match(line.strip()))
            ),
            None,
        )
        hashes = tuple(dict.fromkeys(cls._HASH.findall(text)))
        if version is None or not hashes:
            raise ConfigError(
                "a pin file needs a `cordon-scanner==VERSION` line and at least one "
                "`--hash=sha256:...`"
            )
        return cls(version, hashes)

    #: The first release with each capability a generated file relies on.
    FIRST: ClassVar[dict[str, tuple[int, int]]] = {
        "install_guard": (0, 8),
        "agent_hook": (0, 8),
        "agent_hook_formats": (0, 8),
        "guard_shims": (0, 8),
    }

    @staticmethod
    def release(version: str) -> tuple[int, int]:
        """(major, minor) of a version string; a pre-release counts as its release."""
        parts = [int("".join(c for c in p if c.isdigit()) or 0) for p in version.split(".")[:2]]
        parts += [0, 0]
        return parts[0], parts[1]

    def supports(self, capability: str) -> bool:
        return self.release(self.version) >= self.FIRST[capability]

    def needs(self, capability: str) -> str:
        first = self.FIRST[capability]
        return (
            f"needs cordon-scanner {first[0]}.{first[1]} or later; this project pins {self.version}"
        )

    @classmethod
    def from_pypi(cls, version: str, *, timeout: float = 20.0) -> ScannerPin:
        """The pin for a published version, read from pypi.org's public JSON for that version only.
        Nothing about the project is sent."""
        import json
        import urllib.error
        import urllib.request

        url = f"https://pypi.org/pypi/cordon-scanner/{version}/json"
        try:
            with urllib.request.urlopen(url, timeout=timeout) as response:
                document = json.loads(Download.read(response, 8 * 1024 * 1024))
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise ConfigError(
                f"cannot read the hashes of cordon-scanner {version} from pypi.org: {exc}"
            ) from exc
        hashes = tuple(
            sorted(
                str(f["digests"]["sha256"]) for f in document.get("urls", ()) if f.get("digests")
            )
        )
        if not hashes:
            raise ConfigError(f"pypi.org lists no files for cordon-scanner {version}")
        return cls(version, hashes)

    def requirements(self) -> str:
        """The pin as pip reads it: one requirement, every allowed file's hash."""
        rows = [f"cordon-scanner=={self.version} \\"]
        rows += [f"    --hash=sha256:{h} \\" for h in self.hashes[:-1]]
        rows.append(f"    --hash=sha256:{self.hashes[-1]}")
        return "\n".join(rows) + "\n"


__all__ = ["ScannerPin"]
