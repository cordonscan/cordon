"""The build gate for one change: what a pull request adds, decided, with the evidence that decided each artifact.

The dependency graph at the base revision and at the head is read (lockfiles, manifests, workflow actions pinned by ref,
images); each artifact the head adds or changes is given its evidence in order -- the intelligence snapshot, then a scan of
the release, then verified provenance -- and the one decision function is asked about it at the `ci_gate` point. What no
source could answer is named in the document, never left out, so a decision made without a scan says so."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, ClassVar

from cordon_scanner.decide.build_gate import BuildGate
from cordon_scanner.decide.decision.compiler import PolicyCompiler
from cordon_scanner.decide.decision.evidence import (
    ArtifactRef,
    EvidenceSet,
    FindingFact,
    IntelMatch,
)
from cordon_scanner.decide.decision.pipeline import Completeness
from cordon_scanner.decide.decision.policy_source import PolicySource
from cordon_scanner.decide.decision.table import CompiledPolicy

SCHEMA = "cordon.gate/v1"


@dataclass(frozen=True)
class Gathered:
    """The evidence of one artifact and which sources answered and which did not."""

    evidence: EvidenceSet
    answered: tuple[str, ...]
    missing: tuple[str, ...]


@dataclass
class GateRun:
    base: str
    clock: datetime
    environment: str = "ci"
    online: bool = False
    changes: Sequence[Any] = ()
    policy: CompiledPolicy | None = None
    notes: list[str] = field(default_factory=list)

    #: A finding's category as a decision reads it; anything else a release scan says is suspicious.
    CATEGORIES: ClassVar[frozenset[str]] = frozenset(
        {"malicious", "suspicious", "vulnerable", "policy", "operational"}
    )

    @staticmethod
    def baseline(scope: str = "ci") -> CompiledPolicy:
        """Every shortfall blocks, naming the missing evidence: what is asked when no organisation policy is given."""
        return PolicyCompiler.compile(
            PolicySource.from_json(
                {
                    "policy_schema": 2,
                    "id": "cordon/strict-baseline",
                    "version": 1,
                    "scope": [scope],
                    "rules": [],
                    "defaults": {"default": "block", "on_incomplete": {"*": "block"}},
                }
            )
        )

    @staticmethod
    def policy_from(path: Path) -> CompiledPolicy:
        import json

        policy = CompiledPolicy.from_json(json.loads(path.read_text(encoding="utf-8")))
        policy.verify()
        return policy

    @staticmethod
    def artifact(change: Any) -> ArtifactRef:
        """The subject a change is about: an action, an image or a package, by the id its kind has."""
        if change.ecosystem == "actions":
            return ArtifactRef(
                kind="ci_action",
                subject_id=f"ci:github/{change.name}",
                version=change.new,
                ecosystem="actions",
            )
        if change.ecosystem == "image":
            digest = change.new if str(change.new).startswith("sha256:") else None
            return ArtifactRef(
                kind="container_image",
                subject_id=f"pkg:oci/{change.name}",
                version=change.new,
                digest=digest,
                ecosystem="image",
            )
        return ArtifactRef(
            kind="package",
            subject_id=f"pkg:{change.ecosystem}/{change.name}",
            version=change.new,
            ecosystem=change.ecosystem,
        )

    def gather(self, change: Any, policy: CompiledPolicy) -> Gathered:
        """Intelligence first (offline, always), then the release scan (only with `--online`), then provenance (no source
        yet: named missing when the policy reads it)."""
        answered, missing = ["intel"], []
        seen = self.clock.strftime("%Y-%m-%dT%H:%M:%SZ")
        intel = tuple(
            IntelMatch(kind="known_malware", id=str(item), source="bundled", first_seen=seen)
            for item in change.malicious
        ) + tuple(
            IntelMatch(kind="advisory", id=str(item), source="bundled", first_seen=seen)
            for item, _ in change.vulnerable
        )
        findings: tuple[FindingFact, ...] = ()
        if self.online and change.release:
            answered.append("scan")
            findings = tuple(
                FindingFact(
                    rule_id=rule,
                    severity=severity if severity in FindingFact.SEVERITIES else "medium",
                    confidence="high",
                    category=change.categories.get(rule, "suspicious")
                    if change.categories.get(rule) in self.CATEGORIES
                    else "suspicious",
                    domain="release",
                )
                for rule, severity, _message in change.release
            )
        elif self.online and change.compared:
            answered.append("scan")
        else:
            missing.append("scan")
        if Completeness.reads_provenance(policy):
            missing.append("provenance")
        evidence = EvidenceSet(
            findings=findings,
            intel=intel,
            complete="scan" in answered,
            required_missing=tuple(sorted(missing)),
        )
        return Gathered(evidence, tuple(answered), tuple(missing))

    def run(self) -> dict[str, Any]:
        policy = self.policy or self.baseline()
        added = [c for c in self.changes if c.new is not None]
        gathered = {(c.ecosystem, c.name, c.new): self.gather(c, policy) for c in added}
        refs = [(self.artifact(c), c) for c in added]
        by_subject = {
            ref.subject_id + "@" + str(ref.version): gathered[(c.ecosystem, c.name, c.new)]
            for ref, c in refs
        }
        verdict = BuildGate.locked(
            [ref for ref, _ in refs],
            lambda ref: by_subject[ref.subject_id + "@" + str(ref.version)].evidence,
            policy,
            self.clock,
            environment=self.environment,
        )
        artifacts = []
        for (ref, change), (_, decision) in zip(refs, verdict.decisions, strict=True):
            found = by_subject[ref.subject_id + "@" + str(ref.version)]
            artifacts.append(
                {
                    "subject": ref.subject_id,
                    "kind": ref.kind,
                    "ecosystem": change.ecosystem,
                    "name": change.name,
                    "version": change.new,
                    "was": change.old,
                    "change": change.kind,
                    "path": change.path,
                    "line": change.line,
                    "state": decision.state,
                    "reason_codes": list(decision.reason_codes),
                    "evidence": list(found.answered),
                    "missing": list(found.missing),
                }
            )
        return {
            "schema": SCHEMA,
            "base": self.base,
            "environment": self.environment,
            "online": self.online,
            "policy": policy.sha256 if hasattr(policy, "sha256") else "",
            "state": verdict.state,
            "passes": verdict.passes,
            "artifacts": sorted(artifacts, key=lambda a: (a["subject"], str(a["version"]))),
        }
