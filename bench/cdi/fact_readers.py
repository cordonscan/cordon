"""The readers of the legitimate fact store: the shipped verdict model's own fact makers, one reader each.

    layout     VerdictFeatures._layout: what the file list says
    manifest   _manifest_facts with _skill_claim and _purpose (and what _manifest_facts itself runs)
    source     source_facts with _dependencies_used: the modules and abilities the code shows
    rules      rules with evidence: what the findings say

A reader's version is the digest of the functions it runs, read from the head's own tree and hashed as the feature
schema hashes a piece (docstrings left out, dumped as Python 3.12 writes it), so a head that changes one function
changes only the versions of the readers that run it. The term version is the digest of the feature names: facts are
read against their names, and only adding, removing or renaming one changes them all.

A unit's content is one JSON document: `files` ([path, size]), `manifests` ({path: text}), `sources` ([path, text])
and `findings` ([rule, severity, confidence, category, path]). The verdict functions are called as they are; where
one does not take the content, the reader builds its arguments.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, ClassVar

from bench.cdi.factstore import Reader


class FactReaders:
    #: Where the verdict facts are written: the schema's record of the class, followed to where it lives now.
    CLASS: ClassVar[tuple[str, str]] = ("decide/verdict.py", "VerdictFeatures")
    #: Each reader and every function it runs.
    PIECES: ClassVar[dict[str, tuple[str, ...]]] = {
        "layout": ("_layout",),
        "manifest": (
            "_manifest_facts",
            "_skill_claim",
            "_purpose",
            "_dependencies_used",
            "source_facts",
            "wanted_dependencies",
        ),
        "source": ("source_facts", "_dependencies_used", "wanted_dependencies"),
        "rules": ("rules", "evidence"),
    }

    @classmethod
    def file(cls, tree: Path) -> Path:
        from cordon_scanner.decide.feature_schema import FeatureSchema

        return tree / FeatureSchema.source(*cls.CLASS)

    @classmethod
    def versions(cls, tree: Path) -> dict[str, str]:
        """Each reader's version in the `cordon_scanner` package at `tree`: the digest of its functions there."""
        from cordon_scanner.decide.feature_schema import FeatureSchema

        path = cls.file(tree)
        out = {}
        for name, pieces in cls.PIECES.items():
            digest = hashlib.sha256()
            for piece in pieces:
                dotted = f"{cls.CLASS[1]}.{piece}"
                node = FeatureSchema._node(path, dotted)
                digest.update(f"{dotted}\n".encode())
                digest.update(FeatureSchema.dump(FeatureSchema._without_docstrings(node)).encode())
            out[name] = digest.hexdigest()[:16]
        return out

    @staticmethod
    def term_version(tree: Path) -> str:
        """The digest of the feature names the facts are read against."""
        from cordon_scanner.decide.feature_schema import FeatureSchema

        return "terms-" + hashlib.sha256(json.dumps(FeatureSchema.names()).encode()).hexdigest()[:16]

    @classmethod
    def readers(cls, tree: Path) -> list[Reader]:
        versions = cls.versions(tree)
        made = {"layout": cls._layout, "manifest": cls._manifest, "source": cls._source, "rules": cls._rules}
        return [Reader(name, versions[name], made[name]) for name in cls.PIECES]

    @staticmethod
    def _unit(content: bytes) -> dict[str, Any]:
        return json.loads(content.decode("utf-8"))

    @classmethod
    def _read(cls, unit: dict[str, Any]) -> list[tuple[str, frozenset[str], frozenset[str]]]:
        from cordon_scanner.decide.verdict_features import VerdictFeatures

        wanted = VerdictFeatures.wanted_dependencies(cls._manifests(unit))
        return [(p, *VerdictFeatures.source_facts(text.encode("utf-8"), wanted)) for p, text in unit.get("sources", [])]

    @staticmethod
    def _manifests(unit: dict[str, Any]) -> dict[str, bytes]:
        return {path: text.encode("utf-8") for path, text in (unit.get("manifests") or {}).items()}

    @classmethod
    def _layout(cls, content: bytes) -> dict[str, float]:
        from cordon_scanner.decide.verdict_features import VerdictFeatures

        return VerdictFeatures._layout([(p, int(s)) for p, s in cls._unit(content).get("files", [])])

    @classmethod
    def _manifest(cls, content: bytes) -> dict[str, float]:
        from cordon_scanner.decide.verdict_features import VerdictFeatures

        unit = cls._unit(content)
        features: dict[str, float] = {"hook": 0.0}
        manifests = cls._manifests(unit)
        VerdictFeatures._manifest_facts(features, manifests, cls._read(unit))
        VerdictFeatures._skill_claim(features, manifests)
        return features

    @classmethod
    def _source(cls, content: bytes) -> dict[str, Any]:
        from cordon_scanner.decide.verdict_features import VerdictFeatures
        from cordon_scanner.foundation.formats.scanned_json import ScannedJson

        unit = cls._unit(content)
        read = cls._read(unit)
        manifest: dict[str, Any] = {}
        for path, data in sorted(cls._manifests(unit).items(), key=lambda kv: kv[0].count("/")):
            if path.rsplit("!", 1)[-1].endswith("package.json"):
                try:
                    parsed = ScannedJson.loads(data)
                except (ValueError, RecursionError):
                    continue
                manifest = parsed if isinstance(parsed, dict) else {}
                break
        features: dict[str, float] = {}
        VerdictFeatures._dependencies_used(features, manifest, read)
        return {"files": [[p, sorted(named), sorted(shows)] for p, named, shows in read], **features}

    @classmethod
    def _rules(cls, content: bytes) -> dict[str, float]:
        from cordon_scanner.decide.verdict_features import VerdictFeatures

        findings = [(str(r), int(s), int(c), str(k), str(p)) for r, s, c, k, p in cls._unit(content).get("findings", [])]
        return VerdictFeatures.evidence(findings, {})


__all__ = ["FactReaders"]
