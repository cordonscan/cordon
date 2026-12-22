"""What the device asks of the signed feed it already holds: known malware (BP-8-12) and revoked digests (BP-13-15, scanner half).

Both read the feed state the scanner applied (`FeedStore.read_overlay`: sealed on disk, verified when it was installed); there is no second
snapshot format. Nothing here touches a network.

Intel, for an artifact: a confirmed malicious record that names the artifact's digest is an exact match; failing that, one that names the same
ecosystem, the same normalised name and the exact version is a match by name, and says so in `source` (`feed:digest` or `feed:name+version`),
because the malicious-package records are keyed that way and a name hit is weaker than a digest hit. A withdrawn record matches nothing (the feed's own fold removes it).

Revoked: the feed carries a list of revoked digests as the records of the pseudo-ecosystem `revoked` (each with `digests` and, as every feed record needs, an `id` and a `name` that labels it); a digest on it
that is not withdrawn is revoked. A feed that cannot be read says nothing here, which the gatherer records as missing evidence.
"""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Any, ClassVar, Final

from cordon_scanner.decide.decision.evidence import ArtifactRef, IntelMatch

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

REVOKED_ECOSYSTEM: Final = "revoked"


class DeviceIntel:
    DIGEST: ClassVar[re.Pattern[str]] = re.compile(r"^(?:sha256:)?([0-9a-fA-F]{64})$")

    @classmethod
    def key(cls, digest: object) -> str | None:
        found = cls.DIGEST.match(digest) if isinstance(digest, str) else None
        return found.group(1).lower() if found else None

    @classmethod
    def records(cls, ecosystem: str) -> list[dict[str, Any]]:
        """The confirmed malicious records in force for one ecosystem: withdrawn ones are left out."""
        from cordon_scanner.intel.registry import FeedStore

        cls.readable(FeedStore.overlay_path(ecosystem))
        upserts, _ = FeedStore.read_overlay(
            ecosystem
        )  # a withdrawal has already removed its record
        return [r for r in upserts if r.get("malicious")]

    @staticmethod
    def readable(path: Path) -> None:
        """An overlay file that is there must be this install's own and whole; otherwise the feed is not read and the source fails
        (`FeedStore.read_overlay` would answer with nothing, which is not the same as the feed saying nothing)."""
        from cordon_scanner.intel.registry import FeedStore

        if not path.exists():
            return
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as problem:
            raise OSError(f"the feed overlay {path.name} cannot be read") from problem
        if not FeedStore.seal_holds("feed-overlay", document):
            raise OSError(f"the feed overlay {path.name} is not this install's own")

    @classmethod
    def match(cls, artifact: ArtifactRef) -> tuple[IntelMatch, ...]:
        ecosystem = artifact.ecosystem
        if ecosystem is None:
            return ()
        records = cls.records(ecosystem)
        digest = cls.key(artifact.digest)
        for record in records:
            if digest is not None and digest in {cls.key(d) for d in record.get("digests") or ()}:
                return (cls.mapped(record, "feed:digest"),)
        name = cls.folded(ecosystem, artifact.subject_id)
        for record in records:
            if (
                artifact.version is not None
                and artifact.version in (record.get("versions") or ())
                and name is not None
                and cls.folded(ecosystem, str(record.get("name", ""))) == name
            ):
                return (cls.mapped(record, "feed:name+version"),)
        return ()

    @classmethod
    def mapped(cls, record: dict[str, Any], how: str) -> IntelMatch:
        when = record.get("published") or record.get("first_seen") or cls.feed_built_at()
        return IntelMatch(
            kind="known_malware", id=str(record["id"]), source=how, first_seen=str(when)
        )

    @staticmethod
    def feed_built_at() -> str:
        """When a record has no date and was not stamped (it came in a full bundle): the issue time of the feed this install last verified.
        Never a made-up date: with none, the source fails and the evidence is missing."""
        from cordon_scanner.intel.malware.feed import FeedState
        from cordon_scanner.intel.registry import FeedStore

        built = FeedState.load(FeedStore.state_dir()).built_at
        if not built:
            raise OSError("the feed has no issue time to date a record by")
        return built

    @staticmethod
    def folded(ecosystem: str, subject: str) -> str | None:
        """The ecosystem's own folding of a name; a subject id (`pkg:npm/left-pad`) is reduced to its name first."""
        from cordon_scanner.ecosystems.registry import EcosystemRegistry

        found = EcosystemRegistry.get(ecosystem)
        if found is None:
            return None
        name = subject.rsplit("/", 1)[-1] if subject.startswith("pkg:") else subject
        return found.normalize_name(name)

    @classmethod
    def revoked(cls, artifact: ArtifactRef) -> bool:
        digest = cls.key(artifact.digest)
        if digest is None:
            return False
        for record in cls.records_of_revoked():
            if digest in {cls.key(d) for d in record.get("digests") or ()}:
                return True
        return False

    @classmethod
    def records_of_revoked(cls) -> list[dict[str, Any]]:
        from cordon_scanner.intel.registry import FeedStore

        cls.readable(FeedStore.overlay_path(REVOKED_ECOSYSTEM))
        upserts, _ = FeedStore.read_overlay(REVOKED_ECOSYSTEM)
        return list(upserts)

    @classmethod
    def intel_source(cls) -> Callable[[ArtifactRef], tuple[IntelMatch, ...]]:
        return cls.match

    @classmethod
    def revoked_source(cls) -> Callable[[ArtifactRef], bool]:
        return cls.revoked


__all__ = ["REVOKED_ECOSYSTEM", "DeviceIntel"]
