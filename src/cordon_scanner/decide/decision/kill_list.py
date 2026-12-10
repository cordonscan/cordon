"""The tenant's kill list: what an artifact is matched against to be a hard stop (R103).

The list rides in the signed policy bundle as `lists.kill`, a flat list of strings of three kinds:

    pkg:npm/left-pad            every version of the package
    pkg:npm/left-pad@1.3.2      that one release
    sha256:<64 lowercase hex>   one archive, by its digest

A package is compared by its canonical id (`CanonicalIds`, the rules the platform writes the list under), so `pkg:npm/@acme/tool`,
`pkg:npm/%40acme/tool` and `pkg:pypi/Django_Rest` against `pkg:pypi/django-rest` are the same subject; a miss of a hard stop for a
spelling is the worst gap a kill list can have. An entry of any other shape matches nothing, so a malformed line never blocks by accident.
The one `Decider` reads it for every point, so the hook, the build gate, admission and the pull request check cannot differ."""

from __future__ import annotations

import re
from dataclasses import replace
from typing import TYPE_CHECKING, ClassVar

from cordon_scanner.contracts.subjects import CanonicalIds, InvalidSubject, SubjectKind

if TYPE_CHECKING:
    from cordon_scanner.decide.decision.evidence import ArtifactRef, EvidenceSet
    from cordon_scanner.decide.decision.table import CompiledPolicy


class KillList:
    NAME: ClassVar[str] = "kill"
    DIGEST: ClassVar[re.Pattern[str]] = re.compile(r"sha256:[0-9a-f]{64}")
    PERCENT: ClassVar[re.Pattern[str]] = re.compile(r"%([0-9A-Fa-f]{2})")
    NOISE: ClassVar[re.Pattern[str]] = re.compile(r"[^a-z0-9]")

    @classmethod
    def package(cls, text: str) -> tuple[str, str | None] | None:
        """`(canonical subject id, version)` of a package written `pkg:<type>/<name>[@version]` in any of its spellings, or None when `text`
        is not one the canonical rules accept. The version is None when none is written."""
        if not text.startswith("pkg:"):
            return None
        kind, _, rest = text[4:].partition("/")
        rest = cls.decoded(rest)
        head, slash, last = rest.rpartition("/")
        name, at, version = last.partition("@")
        if not name or (at and not version):
            return None
        path = f"{head}{slash}{name}"
        try:
            canonical = CanonicalIds.canonical_id(
                SubjectKind.PACKAGE, {"ecosystem": kind, "name": path}
            )
        except InvalidSubject:
            return None
        return canonical, (version if at else None)

    @classmethod
    def decoded(cls, text: str) -> str:
        """`text` with each `%XX` that is ASCII written as its character."""
        if "%" not in text:
            return text
        return cls.PERCENT.sub(lambda m: chr(int(m[1], 16)) if int(m[1], 16) < 128 else m[0], text)

    @classmethod
    def entries(cls, lists: object) -> frozenset[str]:
        """The entries of a policy's `lists`: strings only, nothing else is read."""
        found = lists.get(cls.NAME) if isinstance(lists, dict) else None
        if not isinstance(found, (list, tuple)):
            return frozenset()
        return frozenset(e for e in found if isinstance(e, str))

    @classmethod
    def matches(cls, entries: frozenset[str], artifact: ArtifactRef) -> bool:
        """Whether the artifact's digest, its subject (every version) or its subject at its version is an entry."""
        if artifact.digest is not None and artifact.digest in entries:
            return True
        if artifact.subject_id in entries:
            return True
        named = cls.package(artifact.subject_id)
        if named is None:
            return False
        subject = named[0]
        # Canonicalising changes case, runs of `-_.` and which characters are percent-encoded, never the letters and digits of a name: an
        # entry whose decoded letters and digits do not hold the artifact's name's is not this package, so it is not parsed.
        flat = cls.NOISE.sub("", cls.decoded(subject.rpartition("/")[2]).lower())
        for entry in entries:
            if not entry.startswith("pkg:"):
                continue
            if flat not in cls.NOISE.sub("", cls.decoded(entry).lower()):
                continue
            listed = cls.package(entry)
            if listed is None or listed[0] != subject:
                continue
            if listed[1] is None or listed[1] == artifact.version:
                return True
        return False

    @classmethod
    def applied(
        cls, policy: CompiledPolicy, artifact: ArtifactRef, evidence: EvidenceSet
    ) -> EvidenceSet:
        """`evidence` with `kill_listed` set when the policy's kill list names the artifact."""
        if not policy.lists:
            return evidence
        hit = cls.matches(cls.entries(policy.lists), artifact)
        return replace(evidence, kill_listed=True) if hit else evidence


__all__ = ["KillList"]
