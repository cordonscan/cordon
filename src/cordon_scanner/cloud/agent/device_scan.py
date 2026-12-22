"""The scan of an install's bytes on the device, when the bytes are there (BP-8-12).

The package resolver already downloads the archive the install names (never run) to learn its digest. It keeps those bytes, by digest, for
the one run; the scan source reads them with the scanner's own read, in the same workers the command line uses, in a private temporary
folder that is removed afterwards. Nothing is executed. An artifact whose bytes the device does not hold has no answer here, which the
gatherer records as missing evidence (R200), as before."""

from __future__ import annotations

import re
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.runtime import ScanEvidence

if TYPE_CHECKING:
    from collections.abc import Callable

    from cordon_scanner.decide.decision.evidence import ArtifactRef


class HeldArchives:
    """The archives the resolver downloaded in this run, by digest."""

    def __init__(self) -> None:
        self._by_digest: dict[str, tuple[str, bytes]] = {}

    def keep(self, digest: str, filename: str, data: bytes) -> None:
        self._by_digest[digest] = (filename, data)

    def get(self, digest: str | None) -> tuple[str, bytes] | None:
        return self._by_digest.get(digest) if digest is not None else None


class DeviceScan:
    SAFE: ClassVar[re.Pattern[str]] = re.compile(r"[^A-Za-z0-9._-]")

    @classmethod
    def source(cls, held: HeldArchives) -> Callable[[ArtifactRef], ScanEvidence | None]:
        def scanned(artifact: ArtifactRef) -> ScanEvidence | None:
            found = held.get(artifact.digest)
            return cls.read(*found) if found is not None else None

        return scanned

    @classmethod
    def read(cls, filename: str, data: bytes) -> ScanEvidence:
        from cordon_scanner import Scanner
        from cordon_scanner.decide.decision.legacy import LegacyBridge
        from cordon_scanner.foundation.config.settings import Config

        name = cls.SAFE.sub("_", Path(filename).name)[:100] or "package.bin"
        config = Config.default().with_overrides(use_cache=False, offline=True)
        with tempfile.TemporaryDirectory(prefix="cordon-device-scan-") as folder:
            target = Path(folder) / name
            target.write_bytes(data)
            result = Scanner(config).scan(target)
        facts: Any = LegacyBridge.evidence(result, config.policy, datetime.now(UTC).date())
        return ScanEvidence(findings=facts.findings, gaps=facts.gaps, complete=facts.complete)


__all__ = ["DeviceScan", "HeldArchives"]
