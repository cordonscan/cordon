"""The tenant's kill list: what an artifact is matched against to be a hard stop (R103).

The list rides in the signed policy bundle as `lists.kill`, a flat list of strings of three kinds:

    pkg:npm/left-pad            every version of the package
    pkg:npm/left-pad@1.3.2      that one release
    sha256:<64 lowercase hex>   one archive, by its digest

An entry of any other shape matches nothing, so a malformed line never blocks by accident."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, ClassVar

if TYPE_CHECKING:
    from collections.abc import Iterable

    from cordon_scanner.decide.decision.evidence import ArtifactRef


class KillList:
    NAME: ClassVar[str] = "kill"
    DIGEST: ClassVar[re.Pattern[str]] = re.compile(r"sha256:[0-9a-f]{64}")

    @classmethod
    def entries(cls, lists: object) -> frozenset[str]:
        """The entries of a policy's `lists`: strings only, nothing else is read."""
        found = lists.get(cls.NAME) if isinstance(lists, dict) else None
        if not isinstance(found, (list, tuple)):
            return frozenset()
        return frozenset(e for e in found if isinstance(e, str))

    @classmethod
    def matches(cls, entries: Iterable[str], artifact: ArtifactRef) -> bool:
        """Whether the artifact's digest, its subject (every version) or its subject at its version is an entry."""
        listed = entries if isinstance(entries, (set, frozenset)) else frozenset(entries)
        if (
            artifact.digest is not None
            and artifact.digest in listed
            and cls.DIGEST.fullmatch(artifact.digest)
        ):
            return True
        if artifact.subject_id in listed:
            return True
        return (
            artifact.version is not None and f"{artifact.subject_id}@{artifact.version}" in listed
        )


__all__ = ["KillList"]
