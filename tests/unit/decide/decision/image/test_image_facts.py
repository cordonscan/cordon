"""What a container image does when it runs is a policy field: `image.runs_as_root`, `image.exposed_ports` and `image.setuid_files`.

The facts come with the artifact, from the newest scan of the image's bytes. A rule on them decides an image the same way in `decide()`
and in the exports. An image whose facts are not known, under a policy that reads them, is never allowed by their absence: it says so
(R208) at the policy's level for gaps. A package is never given image facts, and a policy that never reads them asks nothing of an image.
"""

from __future__ import annotations

import pytest

from cordon_scanner.contracts.reason_codes import ReasonCodes
from cordon_scanner.contracts.reason_templates import ReasonTemplates
from cordon_scanner.decide.decision.evidence import ArtifactRef, EvidenceSet, ImageFacts
from cordon_scanner.decide.decision.records import DecisionError
from cordon_scanner.decide.export.facts import ExportFacts
from cordon_scanner.decide.export.reference import ExportReference
from cordon_scanner.decide.export.table import ExportTable
from unit.decide.decision.test_decider import CLOCK, F

IMAGE = "pkg:oci/library/redis"


class Image:
    @staticmethod
    def artifact(facts: ImageFacts | None = None) -> ArtifactRef:
        return F.artifact(kind="container_image", subject_id=IMAGE, ecosystem=None, image=facts)

    @staticmethod
    def root(
        root: bool = True, ports: tuple[str, ...] = ("6379/tcp",), setuid: int = 0
    ) -> ImageFacts:
        return ImageFacts(runs_as_root=root, exposed_ports=ports, setuid_files=setuid)

    @staticmethod
    def rule(when: dict[str, object], rule_id: str = "no-root-images") -> dict[str, object]:
        return {"id": rule_id, "tier": "deny", "then": "block", "reason": "R700", "when": when}

    @classmethod
    def policy(cls, on_gaps: str = "block", when: dict[str, object] | None = None):
        return F.policy(
            rules=[cls.rule(when or {"image.runs_as_root": True})], defaults={"on_gaps": on_gaps}
        )

    @classmethod
    def decide(cls, artifact: ArtifactRef, policy=None):
        return F.decide(policy=policy or cls.policy(), artifact=artifact)


class TestTheRecord:
    def test_the_facts_come_and_go_by_json_with_the_artifact(self) -> None:
        artifact = Image.artifact(Image.root(ports=("22/tcp", "6379/tcp"), setuid=2))
        again = ArtifactRef.from_json(artifact.to_json())
        assert again == artifact and again.image == Image.root(
            ports=("22/tcp", "6379/tcp"), setuid=2
        )

    def test_an_image_whose_facts_are_not_known_writes_the_record_it_always_did(self) -> None:
        assert "image" not in Image.artifact().to_json()
        assert ArtifactRef.from_json({**Image.artifact().to_json(), "image": None}).image is None

    def test_a_package_is_never_given_image_facts(self) -> None:
        with pytest.raises(DecisionError, match=r"ArtifactRef\.image"):
            F.artifact(image=Image.root())

    @pytest.mark.parametrize(
        ("facts", "field"),
        [
            ({"runs_as_root": "yes"}, "runs_as_root"),
            ({"runs_as_root": True, "setuid_files": -1}, "setuid_files"),
            ({"runs_as_root": True, "setuid_files": True}, "setuid_files"),
            ({"runs_as_root": True, "exposed_ports": [6379]}, "exposed_ports"),
        ],
    )
    def test_facts_of_the_wrong_shape_are_refused(
        self, facts: dict[str, object], field: str
    ) -> None:
        with pytest.raises(DecisionError, match=f"ImageFacts.{field}"):
            ImageFacts.from_json(facts)


class TestARuleOnTheFactsDecides:
    def test_a_no_root_rule_blocks_an_image_that_runs_as_root_and_names_itself(self) -> None:
        decision = Image.decide(Image.artifact(Image.root(True)))
        assert decision.state == "BLOCK" and "R700" in decision.reason_codes

    def test_a_no_root_rule_leaves_an_image_that_runs_as_a_named_user(self) -> None:
        decision = Image.decide(Image.artifact(Image.root(False)))
        assert decision.state == "ALLOW" and "R700" not in decision.reason_codes

    def test_a_rule_on_a_port_blocks_only_the_image_that_listens_on_it(self) -> None:
        policy = Image.policy(when={"image.exposed_ports": "22/tcp"})
        assert (
            Image.decide(Image.artifact(Image.root(False, ("22/tcp", "80/tcp"))), policy).state
            == "BLOCK"
        )
        assert Image.decide(Image.artifact(Image.root(False, ("80/tcp",))), policy).state == "ALLOW"

    def test_a_rule_on_setuid_files_counts_them(self) -> None:
        policy = Image.policy(when={"image.setuid_files": ">0"})
        assert Image.decide(Image.artifact(Image.root(False, setuid=1)), policy).state == "BLOCK"
        assert Image.decide(Image.artifact(Image.root(False, setuid=0)), policy).state == "ALLOW"


class TestFactsThatAreNotKnown:
    @pytest.mark.parametrize(("on_gaps", "state"), [("block", "BLOCK"), ("review", "REVIEW")])
    def test_an_image_without_facts_goes_to_the_policys_level_for_gaps(
        self, on_gaps: str, state: str
    ) -> None:
        decision = Image.decide(Image.artifact(), Image.policy(on_gaps=on_gaps))
        assert decision.state == state and "R208" in decision.reason_codes

    def test_at_warn_it_is_still_said(self) -> None:
        decision = Image.decide(Image.artifact(), Image.policy(on_gaps="warn"))
        assert decision.state == "ALLOW" and "R208" in decision.reason_codes

    def test_a_policy_that_never_reads_them_asks_nothing_of_an_image(self) -> None:
        policy = F.policy(
            rules=[Image.rule({"subject.id": "pkg:oci/other"}, "other")],
            defaults={"on_gaps": "block"},
        )
        assert "R208" not in Image.decide(Image.artifact(), policy).reason_codes

    def test_a_package_under_an_image_rule_is_not_short_of_image_facts(self) -> None:
        assert "R208" not in Image.decide(F.artifact()).reason_codes

    def test_the_reason_is_registered_and_has_its_sentence(self) -> None:
        assert ReasonCodes.is_registered("R208")
        assert ReasonTemplates.render("R208", {}) == "what the image does when it runs is not known"


class TestTheExportsAgree:
    @pytest.mark.parametrize(
        "facts",
        [Image.root(True), Image.root(False), None],
        ids=["root", "named-user", "not-known"],
    )
    def test_the_reference_gives_the_state_decide_gives(self, facts: ImageFacts | None) -> None:
        policy = Image.policy(on_gaps="review")
        artifact = Image.artifact(facts)
        document = ExportFacts.of(artifact, F.context(), EvidenceSet(), CLOCK, policy)
        exported, _ = ExportReference.evaluate(ExportTable.of(policy), document)
        assert exported == Image.decide(artifact, policy).state

    def test_the_document_carries_the_facts_and_the_shortfall(self) -> None:
        policy = Image.policy()
        known = ExportFacts.of(
            Image.artifact(Image.root(True)), F.context(), EvidenceSet(), CLOCK, policy
        )
        unknown = ExportFacts.of(Image.artifact(), F.context(), EvidenceSet(), CLOCK, policy)
        assert (
            known["values"]["image.runs_as_root"] is True
            and known["shortfalls"]["image_unknown"] is False
        )
        assert (
            "image.runs_as_root" not in unknown["values"]
            and unknown["shortfalls"]["image_unknown"] is True
        )
