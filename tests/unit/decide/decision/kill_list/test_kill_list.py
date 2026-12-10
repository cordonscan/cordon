"""The kill list matches a package by its canonical id, so the spelling an entry or an artifact is written in never hides a hard stop.

The parity table is what the platform's own `SubjectIds` gives for each spelling (it builds subject ids with these very rules); the same
table is held against it in the backend's tests, so the two sides cannot drift. Then every enforcement point that decides under a policy
reads the list: the single question of each point, `decide --lock`, `--release` and `--admission`, and the build gate."""

from __future__ import annotations

import argparse
import io
import json
from datetime import UTC, datetime
from typing import Any, ClassVar

import pytest

from cordon_scanner.cli.commands.decision.decide import DecideCommand
from cordon_scanner.contracts.digests import ArtifactDigests
from cordon_scanner.decide.build_gate import BuildGate
from cordon_scanner.decide.decision.compiler import PolicyCompiler
from cordon_scanner.decide.decision.evidence import ArtifactRef, EvidenceSet
from cordon_scanner.decide.decision.kill_list import KillList
from cordon_scanner.decide.decision.policy_source import PolicySource

NOW = datetime(2026, 12, 10, tzinfo=UTC)


class Spellings:
    #: (as written, canonical subject id, version written with it)
    TABLE: ClassVar[list[tuple[str, str, str | None]]] = [
        ("pkg:npm/@acme/left-pad", "pkg:npm/%40acme/left-pad", None),
        ("pkg:npm/%40acme/left-pad", "pkg:npm/%40acme/left-pad", None),
        ("pkg:pypi/Django_Rest", "pkg:pypi/django-rest", None),
        ("pkg:pypi/django.rest", "pkg:pypi/django-rest", None),
        ("pkg:pypi/DJANGO--rest", "pkg:pypi/django-rest", None),
        ("pkg:npm/Left-Pad", "pkg:npm/left-pad", None),
        (
            "pkg:maven/org.apache.commons/commons-lang3",
            "pkg:maven/org.apache.commons/commons-lang3",
            None,
        ),
        ("pkg:npm/@acme/left-pad@1.3.2", "pkg:npm/%40acme/left-pad", "1.3.2"),
        ("pkg:npm/%40acme/left-pad@1.3.2", "pkg:npm/%40acme/left-pad", "1.3.2"),
        ("pkg:npm/left-pad@1.3.2", "pkg:npm/left-pad", "1.3.2"),
        # the backend's catalogue test PARITY rows, verbatim
        ("pkg:npm/@acme/left-pad@1.2.0", "pkg:npm/%40acme/left-pad", "1.2.0"),
        (
            "pkg:maven/org.apache.commons/commons-lang3@3.14.0",
            "pkg:maven/org.apache.commons/commons-lang3",
            "3.14.0",
        ),
    ]


class TestTheCanonicalFormsAgreeWithThePlatforms:
    @pytest.mark.parametrize(("written", "canonical", "version"), Spellings.TABLE)
    def test_each_spelling_has_the_platforms_canonical_id(
        self, written: str, canonical: str, version: str | None
    ) -> None:
        assert KillList.package(written) == (canonical, version)

    @pytest.mark.parametrize(
        "text", ["sha256:" + "a" * 64, "mcp:npm/x", "pkg:", "pkg:npm/", "pkg:npm/x@", "left-pad"]
    )
    def test_what_is_not_a_package_has_no_canonical_id(self, text: str) -> None:
        assert KillList.package(text) is None


class TestAnEntryAndAnArtifactInAnySpellingMeet:
    @staticmethod
    def artifact(subject: str, version: str | None = "1.3.2") -> ArtifactRef:
        return ArtifactRef(kind="package", subject_id=subject, version=version)

    @pytest.mark.parametrize(
        ("entry", "subject"),
        [
            ("pkg:npm/%40acme/left-pad", "pkg:npm/@acme/left-pad"),
            ("pkg:npm/@acme/left-pad", "pkg:npm/%40acme/left-pad"),
            ("pkg:pypi/django-rest", "pkg:pypi/Django_Rest"),
            ("pkg:pypi/Django.Rest", "pkg:pypi/django-rest"),
            ("pkg:npm/%40acme/left-pad@1.3.2", "pkg:npm/@acme/left-pad"),
            ("pkg:npm/Left-Pad", "pkg:npm/left-pad"),
        ],
    )
    def test_the_same_subject_in_another_spelling_matches(self, entry: str, subject: str) -> None:
        assert KillList.matches(frozenset({entry}), self.artifact(subject))

    @pytest.mark.parametrize(
        ("entry", "subject", "version"),
        [
            ("pkg:npm/%40acme/left-pad", "pkg:npm/@other/left-pad", "1.3.2"),
            ("pkg:pypi/django-rest", "pkg:pypi/django-rest-framework", "1.3.2"),
            ("pkg:npm/%40acme/left-pad@1.3.2", "pkg:npm/@acme/left-pad", "1.3.3"),
            ("pkg:npm/%40acme/left-pad@1.3.2", "pkg:npm/@acme/left-pad", None),
            ("pkg:npm/left-pad", "pkg:pypi/left-pad", "1.3.2"),
        ],
    )
    def test_a_near_miss_does_not(self, entry: str, subject: str, version: str | None) -> None:
        assert not KillList.matches(frozenset({entry}), self.artifact(subject, version))


class TestANameWhoseCanonicalFormEncodesACharacter:
    """`a+b` is `a%2Bb` once canonical: an entry and an artifact written either way meet (the match is on canonical forms only)."""

    @pytest.mark.parametrize(
        ("entry", "subject"),
        [
            ("pkg:generic/a+b", "pkg:generic/a%2Bb"),
            ("pkg:generic/a%2Bb", "pkg:generic/a+b"),
            ("pkg:nuget/A+B", "pkg:nuget/a%2Bb"),
            ("pkg:nuget/a%2Bb", "pkg:nuget/A+B"),
            ("pkg:golang/github.com/x/a+b", "pkg:golang/github.com/x/a%2Bb"),
            ("pkg:pypi/a%2Bb@1.3.2", "pkg:pypi/A+B"),
        ],
    )
    def test_each_spelling_matches_the_other(self, entry: str, subject: str) -> None:
        artifact = ArtifactRef(kind="package", subject_id=subject, version="1.3.2")
        assert KillList.matches(frozenset({entry}), artifact)

    def test_a_different_encoded_name_does_not(self) -> None:
        artifact = ArtifactRef(kind="package", subject_id="pkg:generic/a%2Bc")
        assert not KillList.matches(frozenset({"pkg:generic/a+b"}), artifact)


class TestACostThatFitsTheHookPath:
    def test_a_thousand_entries_are_matched_in_a_few_milliseconds(self) -> None:
        import time

        entries = frozenset(
            [f"pkg:npm/%40scope{i}/tool-{i}@1.{i}" for i in range(500)]
            + [f"pkg:pypi/Some_Name{i}" for i in range(500)]
        )
        artifact = ArtifactRef(kind="package", subject_id="pkg:npm/@acme/left-pad", version="1.3.2")
        started = time.perf_counter()
        for _ in range(20):
            assert not KillList.matches(entries, artifact)
        per_call = (time.perf_counter() - started) / 20
        assert per_call < 0.02, f"{per_call * 1000:.1f} ms for 1,000 entries"

    def test_the_entry_that_is_the_artifact_is_found_among_a_thousand(self) -> None:
        entries = frozenset(
            [f"pkg:npm/%40scope{i}/tool-{i}@1.{i}" for i in range(999)] + ["pkg:pypi/Django.Rest"]
        )
        artifact = ArtifactRef(kind="package", subject_id="pkg:pypi/django_rest")
        assert KillList.matches(entries, artifact)


class Points:
    KILLED = "pkg:npm/%40acme/left-pad"
    SUBJECT = "pkg:npm/@acme/left-pad"  # what a device builds from the raw name
    DIGEST = ArtifactDigests.of_bytes(b"left-pad")

    @classmethod
    def policy(cls, kill: list[str] | None = None) -> dict[str, Any]:
        source: dict[str, Any] = {
            "policy_schema": 2,
            "id": "acme/policy",
            "version": 1,
            "scope": ["acme"],
            "rules": [],
            "defaults": {"default": "allow", "on_incomplete": {"*": "warn"}},
        }
        if kill is not None:
            source["lists"] = {"kill": kill}
        return PolicyCompiler.compile(PolicySource.from_json(source)).to_json()

    @classmethod
    def artifact(cls) -> dict[str, Any]:
        return {
            "kind": "package",
            "subject_id": cls.SUBJECT,
            "digest": cls.DIGEST,
            "version": "1.3.2",
            "ecosystem": "npm",
            "released_at": "2020-01-01T00:00:00Z",
        }

    @classmethod
    def question(cls, kill: list[str] | None, **more: Any) -> dict[str, Any]:
        return {
            "policy": cls.policy(kill),
            "clock": "2026-12-10T00:00:00Z",
            "context": {"environment": "production"},
            **more,
        }

    @staticmethod
    def run(question: dict[str, Any], point: str, **flags: bool) -> tuple[int, dict[str, Any]]:
        out = io.StringIO()
        args = argparse.Namespace(**{"point": point, "lock": False, "release": False, **flags})
        code = DecideCommand.run(args, io.StringIO(json.dumps(question)), out)
        return code, json.loads(out.getvalue())


class TestEveryPointReadsTheList:
    @pytest.mark.parametrize(
        "point",
        ["ide", "cli", "agent_hook", "firewall", "ci_gate", "deploy_admission", "inventory_sweep"],
    )
    def test_a_single_question_at_each_point_is_r103(self, point: str) -> None:
        question = Points.question([Points.KILLED], artifact=Points.artifact(), evidence={})
        _, out = Points.run(question, point)
        assert out["state"] == "BLOCK" and "R103" in out["reason_codes"], (point, out)

    @pytest.mark.parametrize("point", ["ide", "ci_gate"])
    def test_the_same_question_with_no_list_is_not_blocked(self, point: str) -> None:
        question = Points.question([], artifact=Points.artifact(), evidence={})
        _, out = Points.run(question, point)
        assert "R103" not in out["reason_codes"]

    def test_the_lock_gate_blocks_the_listed_artifact_and_not_the_other(self) -> None:
        other = {
            **Points.artifact(),
            "subject_id": "pkg:npm/right-pad",
            "digest": ArtifactDigests.of_bytes(b"x"),
        }
        question = Points.question(
            [Points.KILLED], artifacts=[Points.artifact(), other], evidence={}
        )
        code, out = Points.run(question, "ci_gate", lock=True)
        by_subject = {d["subject"]: d["decision"] for d in out["decisions"]}
        assert code == 1 and by_subject[Points.SUBJECT]["state"] == "BLOCK"
        assert "R103" in by_subject[Points.SUBJECT]["reason_codes"]
        assert "R103" not in by_subject["pkg:npm/right-pad"]["reason_codes"]

    def test_the_release_gate_blocks_a_listed_release_even_with_full_provenance(self) -> None:
        question = Points.question(
            [f"{Points.KILLED}@1.3.2"],
            artifact=Points.artifact(),
            provenance={"slsa_level": 3},
            sbom=True,
        )
        code, out = Points.run(question, "ci_gate", release=True)
        assert code == 1 and "R103" in json.dumps(out)

    def test_the_admission_answer_refuses_a_listed_image_digest(self) -> None:
        digest = "sha256:" + "ab" * 32
        image = f"r.example/app@{digest}"
        review = {
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": "u",
                "object": {"kind": "Pod", "spec": {"containers": [{"image": image}]}},
            },
        }
        question = Points.question([digest], review=review, evidence={image: {}})
        code, out = Points.run(question, "deploy_admission", admission=True)
        assert (
            code == 0
            and out["response"]["allowed"] is False
            and image in out["response"]["status"]["message"]
        )
        clean = Points.question([], review=review, evidence={image: {}})
        assert (
            Points.run(clean, "deploy_admission", admission=True)[1]["response"]["allowed"] is True
        )

    def test_the_build_gate_called_directly_reads_it(self) -> None:
        from cordon_scanner.decide.decision.table import CompiledPolicy

        policy = CompiledPolicy.from_json(Points.policy([Points.KILLED]))
        artifact = ArtifactRef(kind="package", subject_id=Points.SUBJECT, version="1.3.2")
        verdict = BuildGate.locked(
            [artifact],
            lambda a: EvidenceSet(),
            policy,
            NOW,
            point="ci_gate",
            environment="production",
        )
        assert not verdict.passes and "R103" in verdict.decisions[0][1].reason_codes
