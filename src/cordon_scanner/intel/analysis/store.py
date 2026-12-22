"""Sandbox verdicts in the feed: what this install keeps of the analysis service's certificates and revocation lists, and
the gate every feed record from the service passes before a scan may use it.

A verified delta (or the full bundle) carries `analysis: {certificates: [...], revocations: <list> | null,
delegated: <list> | null}`. The certificates and lists are checked against the analysis root pinned in the feed's root
as they arrive; one that does not verify, rolls back, equivocates or drops an entry refuses the whole update, so the
intel goes stale and the scan says so rather than silently keep an older view. What was accepted is kept sealed by this
install, with the highest list serial ever accepted, so a restart cannot be fed an older list.

Every record whose `origin` is `cordon-analysis` is then believed only by `AnalysisTrust` (signature, epoch, binding to
the exact ecosystem, name and version, expiry, revocations). A record that is not believed is dropped and counted; a
believed one is annotated with what the service found. Nothing here can remove or lower another record: the gate only
ever drops the service's own records.
"""

from __future__ import annotations

import json
import time
from typing import TYPE_CHECKING, Any, ClassVar, Final

from cordon_scanner.foundation.files.atomic import AtomicFile
from cordon_scanner.foundation.files.seal import LocalSeal
from cordon_scanner.foundation.paths import PackagePaths
from cordon_scanner.intel.analysis.trust import (
    AnalysisRefused,
    AnalysisTrust,
    RevocationState,
    RootKey,
)
from cordon_scanner.intel.base import FeedError
from cordon_scanner.intel.malware.feed_roles import FeedRoles

if TYPE_CHECKING:
    from pathlib import Path

ORIGIN: Final = "cordon-analysis"
#: The feed's pinned root, shipped with the package (the same file `feed.ROOT_FILE` names).
ROOT_FILE: Final = PackagePaths.data("intel") / "feed-root.json"


class FeedFiles:
    """The feed's own sealed files, read here without importing the feed (which imports this module)."""

    @staticmethod
    def directory() -> Path:
        from cordon_scanner.intel.advisories.advisories import AdvisoryFiles

        return AdvisoryFiles.user_sync_dir() / "feed"

    @staticmethod
    def sealed(name: str, kind: str) -> dict[str, Any] | None:
        try:
            raw = json.loads((FeedFiles.directory() / name).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not LocalSeal.valid(kind, raw):
            return None
        value = LocalSeal.unsealed(raw)
        return value if isinstance(value, dict) else None

    @staticmethod
    def root() -> dict[str, Any] | None:
        """The root this install verified through the chain, else the pinned one."""
        verified = FeedFiles.sealed("root.json", "feed-root")
        if verified is not None:
            return verified
        try:
            pinned = json.loads(ROOT_FILE.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return pinned if isinstance(pinned, dict) else None

    @staticmethod
    def fresh_at() -> int:
        state = FeedFiles.sealed("state.json", "feed-state") or {}
        try:
            return int(float(state.get("fresh_at", 0)))
        except (TypeError, ValueError):
            return 0


ID_PREFIX: Final = "cordon-analysis:"


class AnalysisStore:
    FILE: ClassVar[str] = "analysis.json"
    BUNDLED: ClassVar[str] = "analysis.json"
    SEAL: ClassVar[str] = "feed-analysis"
    #: Refusals since the process started, by reason; reported in the intel status.
    refused: ClassVar[dict[str, int]] = {}

    @staticmethod
    def empty() -> dict[str, Any]:
        return {"certificates": [], "revocations": None, "delegated": None, "floor": [0, ""]}

    @classmethod
    def load(cls) -> dict[str, Any]:
        value = FeedFiles.sealed(cls.FILE, cls.SEAL)
        return value if value is not None else cls.empty()

    @classmethod
    def save(cls, kept: dict[str, Any]) -> None:
        directory = FeedFiles.directory()
        directory.mkdir(parents=True, exist_ok=True)
        AtomicFile.write(
            directory / cls.FILE, FeedRoles.canonical(LocalSeal.sealed(cls.SEAL, kept))
        )

    @staticmethod
    def root_key(root: object) -> RootKey | None:
        if root is None:
            root = FeedFiles.root()
        return RootKey.from_feed_root(root)

    @classmethod
    def revocation_state(cls, kept: dict[str, Any], root: RootKey) -> RevocationState:
        floor = kept.get("floor") or [0, ""]
        held = RevocationState(root, floor=(int(floor[0]), str(floor[1])))
        # Replaying what was kept rebuilds the state; the floor stops the replay going below what was seen.
        held.floor = (0, "")
        if kept.get("revocations"):
            held.accept_root(kept["revocations"])
        if kept.get("delegated"):
            held.accept_delegated(kept["delegated"])
        stored = (int(floor[0]), str(floor[1]))
        if held.floor[0] < stored[0]:
            raise AnalysisRefused("kept lists are below the floor")
        held.floor = max(held.floor, stored)
        return held

    @classmethod
    def merge(cls, kept: dict[str, Any], section: object, root_document: object) -> None:
        """Fold one delta's (or the full bundle's) `analysis` section in. Raises `FeedError` on anything refused."""
        if section is None:
            return
        if not isinstance(section, dict) or not set(section) <= {
            "certificates",
            "revocations",
            "delegated",
            "records",
        }:
            raise FeedError("a delta's analysis section is malformed")
        root = cls.root_key(root_document)
        if root is None:
            raise FeedError(
                "the feed carries sandbox verdict keys but its root pins no analysis root"
            )
        try:
            held = cls.revocation_state(kept, root)
            if section.get("revocations"):
                held.accept_root(section["revocations"])
                kept["revocations"], kept["delegated"] = section["revocations"], None
            if section.get("delegated"):
                held.accept_delegated(section["delegated"])
                kept["delegated"] = section["delegated"]
            trust = AnalysisTrust(root, held, published_at=0)
            for document in kept["certificates"]:
                trust.add_certificate(document)
            certificates = section.get("certificates") or []
            if not isinstance(certificates, list):
                raise AnalysisRefused("certificates")
            for document in certificates:
                trust.add_certificate(document)
                if document not in kept["certificates"]:
                    kept["certificates"].append(document)
            kept["floor"] = list(held.floor)
        except AnalysisRefused as exc:
            raise FeedError(f"the feed's sandbox verdict keys were refused: {exc}") from None


class AnalysisGate:
    """Keeps a feed record from the analysis service only if it is believed."""

    @staticmethod
    def _trust() -> AnalysisTrust | None:
        root = AnalysisStore.root_key(FeedFiles.root())
        if root is None:
            return None
        kept = AnalysisStore.load()
        try:
            held = AnalysisStore.revocation_state(kept, root)
            trust = AnalysisTrust(root, held, published_at=FeedFiles.fresh_at())
            for document in kept.get("certificates", []):
                trust.add_certificate(document)
        except AnalysisRefused:
            return None
        return trust

    @staticmethod
    def is_analysis(record: object) -> bool:
        """The service's records, by origin or by id: a record claiming either passes the gate or is dropped."""
        return isinstance(record, dict) and (
            record.get("origin") == ORIGIN or str(record.get("id", "")).startswith(ID_PREFIX)
        )

    @staticmethod
    def count(reason: str) -> None:
        AnalysisStore.refused[reason] = AnalysisStore.refused.get(reason, 0) + 1

    @classmethod
    def keep(
        cls,
        records: list[dict[str, Any]],
        ecosystem: str,
        *,
        confirmed: bool,
        now: float | None = None,
    ) -> list[dict[str, Any]]:
        """`records` without the service's records that are not believed. `confirmed` is the malicious section: there
        only a malicious verdict from two agreeing runs counts; in the provisional section a malicious single run or a
        suspicious verdict holds the version for review. An incomplete verdict is never kept: it says nothing."""
        if not any(cls.is_analysis(r) for r in records):
            return records
        trust = cls._trust()
        moment = int(time.time() if now is None else now)
        out: list[dict[str, Any]] = []
        for record in records:
            if not cls.is_analysis(record):
                out.append(record)
                continue
            versions = record.get("versions")
            if trust is None:
                cls.count("no analysis trust")
                continue
            if (
                not isinstance(versions, list)
                or len(versions) != 1
                or not isinstance(versions[0], str)
            ):
                cls.count("a verdict names exactly one version")
                continue
            sample = record.get("sha256")
            try:
                believed = trust.believe(
                    record.get("signed_verdict"),
                    ecosystem=ecosystem,
                    name=str(record.get("name", "")),
                    version=versions[0],
                    sample_sha256=sample if isinstance(sample, str) else None,
                    now=moment,
                )
            except AnalysisRefused as exc:
                cls.count(str(exc))
                continue
            if (
                record.get("origin") != ORIGIN
                or record.get("id") != ID_PREFIX + believed.record_sha256
            ):
                # The id names the signed record, so everything downstream may rely on it.
                cls.count("the record id is not the signed record's")
                continue
            if believed.verdict == "incomplete":
                continue
            if confirmed and not (believed.verdict == "malicious" and believed.run_count == 2):
                cls.count("a confirmed record needs two agreeing malicious runs")
                continue
            out.append(
                {
                    **record,
                    "analysis": {
                        "verdict": believed.verdict,
                        "runs": believed.run_count,
                        "evidence": believed.evidence,
                        "record_sha256": believed.record_sha256,
                        "expires_at": believed.expires_at,
                    },
                }
            )
        return out
