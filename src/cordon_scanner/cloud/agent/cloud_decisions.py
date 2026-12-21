"""The platform's decision for an artifact, asked at the agent hook after a local denial (flow 9.3): how an approval reaches the retry.

A call the policy sends to review or blocks is denied and an approval request is queued. When an approver approves that digest, the
platform's next decision for it is an ALLOW with the approval as its reason (R901). The device cannot learn that from its own bundle,
so the hook, after a local denial, asks `POST /v1/decide` once; the answer is taken only as a signed decision: a DSSE envelope that a
key delegated for a decision role signed, for this very subject and digest, under the tenant root the device pinned. An answer that
does not verify, an unreachable platform or any refusal is no answer, and the local denial stands. The runtime uses a platform decision
only when it was made under the policy the device holds (`Gatherer`).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud import CloudEndpoint, CloudError
from cordon_scanner.cloud.agent.decision_envelope import DecisionEnvelope
from cordon_scanner.cloud.bundle_chain import BundleError
from cordon_scanner.cloud.transport import CloudTransport, Transport
from cordon_scanner.decide.decision.outcome import Decision
from cordon_scanner.decide.decision.records import DecisionError
from cordon_scanner.decide.decision.v2 import DecisionV2

if TYPE_CHECKING:
    from collections.abc import Callable
    from datetime import datetime

    from cordon_scanner.decide.decision.evidence import ArtifactRef


@dataclass(frozen=True, slots=True)
class CloudAsk:
    """How a device asks the platform: its token and base URL, the environment it decides for and the agent product it speaks for."""

    token: str
    environment: str
    url: str | None = None
    product: str = "claude-code"
    transport: Transport | None = None


class CloudDecisions:
    POINT: ClassVar[str] = "agent_hook"

    @classmethod
    def source(
        cls,
        pins: tuple[bytes, Any, str],
        now: datetime,
        ask: CloudAsk,
        decision_delegation: object = None,
        ages: Callable[[], dict[str, int]] | None = None,
    ) -> CloudSource:
        """A decision source for the runtime: the verified platform decision for an artifact, or None.

        Under a root the customer holds, `decision_delegation` is the one the policy key signed (kept by the bundle puller): a decision
        verifies through it. Without one, a decision key the root did not name itself is not trusted."""
        root, delegation, tenant = pins
        reviews: dict[str, str] = {}

        def decide(artifact: ArtifactRef) -> tuple[Decision | None, dict[str, Any] | None]:
            if artifact.digest is None:
                return None, None
            try:
                response = CloudTransport.request(
                    "POST",
                    f"{CloudEndpoint.base_url(ask.url)}/v1/decide",
                    json_body=cls.question(artifact, ask, ages() if ages else None),
                    token=ask.token,
                    transport=ask.transport,
                )
                if response.status != 200:
                    return None, None
                contest = CloudContests.kept(cls.row(response.body, artifact).get("contest"))
                group = CloudReviews.approver_group(cls.row(response.body, artifact))
                if group and len(reviews) < CloudSource.LIMIT:
                    reviews[str(artifact.digest)] = group
                statement = DecisionEnvelope.verify(
                    cls.envelope(response.body, artifact),
                    root_public=root,
                    delegation=delegation,
                    tenant=tenant,
                    now=now,
                    decision_delegation=decision_delegation,
                )
                return cls.decision(statement, artifact), contest
            except (CloudError, BundleError, DecisionError, ValueError, KeyError, TypeError):
                # S2: an answer the device cannot trust is no answer; the local decision stands.
                return None, None

        return CloudSource(decide, reviews)

    @classmethod
    def question(
        cls, artifact: ArtifactRef, ask: CloudAsk, ages: dict[str, int] | None = None
    ) -> dict[str, Any]:
        """The question for `POST /v1/decide`; `ages` are the device's bundle and intel ages, sent on every call so the
        platform's `feed_freshness{client}` has its input. The capabilities the agent declares go with the artifact
        when they are known, so a policy on them is judged by the platform too; unknown ones are left out, never sent
        as an empty list (which would say the agent declares nothing)."""
        asked: dict[str, Any] = {
            "subject": artifact.subject_id,
            "version": artifact.version or "",
            "digest": artifact.digest,
        }
        if artifact.capabilities is not None:
            asked["capabilities"] = list(artifact.capabilities)
        return {
            "artifacts": [asked],
            "context": {
                "point": cls.POINT,
                "environment": ask.environment,
                "actor": f"agent:{ask.product}",
                **(ages or {}),
            },
            "mode": "cached_only",
        }

    @staticmethod
    def row(body: dict[str, Any], artifact: ArtifactRef) -> dict[str, Any]:
        """The platform's answer to the one artifact asked about (`data.decisions[0]`)."""
        data = body.get("data")
        answers = data.get("decisions") if isinstance(data, dict) else body.get("decisions")
        if (
            not isinstance(answers, list)
            or len(answers) != 1
            or answers[0].get("digest") != artifact.digest
        ):
            raise ValueError("the answer is not about the artifact asked")
        row: dict[str, Any] = answers[0]
        return row

    @staticmethod
    def envelope(body: dict[str, Any], artifact: ArtifactRef) -> object:
        """The envelope of the answer to the one artifact asked about. The platform answers `{status, message, data:
        {decisions, incomplete}}` (`POST /v1/decide`); an artifact it has not read is in `incomplete` and has no
        decision, which is no answer here."""
        data = body.get("data")
        answers = data.get("decisions") if isinstance(data, dict) else body.get("decisions")
        if not isinstance(answers, list):
            raise ValueError("the answer carries no decisions")
        if len(answers) != 1 or answers[0].get("digest") != artifact.digest:
            raise ValueError("the answer is not about the artifact asked")
        return answers[0]["envelope"]

    @staticmethod
    def decision(statement: dict[str, Any], artifact: ArtifactRef) -> Decision:
        subject = statement["subject"]
        algorithm, _, value = str(artifact.digest).partition(":")
        if (
            len(subject) != 1
            or subject[0]["name"] != artifact.subject_id
            or subject[0]["digest"] != {algorithm: value}
        ):
            raise ValueError("the decision is about another subject or digest")
        if statement.get("predicateType") == DecisionV2.PREDICATE:
            return DecisionV2.read(statement["predicate"])
        return Decision.from_json(statement["predicate"])


class CloudReviews:
    """Who decides a call the platform sent to review: the approver group its answer names, cut short. It is not part
    of the signed decision and decides nothing; the hook only says it."""

    TEXT: ClassVar[int] = 80

    @classmethod
    def approver_group(cls, row: dict[str, Any]) -> str:
        explanation = row.get("explanation")
        review = explanation.get("review") if isinstance(explanation, dict) else None
        group = review.get("approver_group") if isinstance(review, dict) else None
        if not isinstance(group, str):
            return ""
        return "".join(c for c in group if c.isprintable())[: cls.TEXT].strip()


class CloudContests:
    """What the platform said beside a refusal it answered: how the person stopped can contest it (an allowed version to
    use instead, an exception, a false-positive report, the appeal). It is not part of the signed decision and decides
    nothing; the hook only repeats it, cut to its known fields and each field short."""

    TEXT: ClassVar[int] = 200
    LINKS: ClassVar[tuple[str, ...]] = ("exception", "false_positive", "appeal")

    @classmethod
    def kept(cls, raw: Any) -> dict[str, Any] | None:
        if not isinstance(raw, dict):
            return None
        kept: dict[str, Any] = {"alternative": None}
        alternative = raw.get("alternative")
        if isinstance(alternative, dict) and isinstance(alternative.get("version"), str):
            runs_in = alternative.get("runs_in")
            kept["alternative"] = {
                "version": alternative["version"][: cls.TEXT],
                "runs_in": runs_in if isinstance(runs_in, int) and runs_in >= 0 else 0,
            }
        for key in cls.LINKS:
            link = raw.get(key)
            if not isinstance(link, dict):
                return None
            kept[key] = {
                "path": str(link.get("path", ""))[: cls.TEXT],
                "label": str(link.get("label", ""))[: cls.TEXT],
            }
        return kept

    @classmethod
    def sentence(cls, contest: dict[str, Any]) -> str:
        """The four ways as one sentence for an agent to show: the version to use instead, then each path's label."""
        alternative = contest.get("alternative")
        parts = [
            f"use version {alternative['version']}, already run in {alternative['runs_in']} repositories"
            if alternative
            else "no other version is in use here"
        ]
        parts += [
            str(contest[key]["label"]) for key in cls.LINKS if contest.get(key, {}).get("label")
        ]
        return "To contest it: " + "; ".join(parts) + "."


class CloudSource:
    """The runtime's cloud source (`Sources.cloud`): asks the platform for an artifact's decision, and keeps, for this
    source's life (one hook run), what the platform said beside each refusal (`contest_of`)."""

    LIMIT: ClassVar[int] = 64

    def __init__(
        self,
        decide: Callable[[ArtifactRef], tuple[Decision | None, dict[str, Any] | None]],
        reviews: dict[str, str] | None = None,
    ) -> None:
        self._decide = decide
        self._reviews = reviews if reviews is not None else {}
        self._contests: dict[str, dict[str, Any]] = {}

    def __call__(self, artifact: ArtifactRef) -> Decision | None:
        decision, contest = self._decide(artifact)
        if contest is not None and artifact.digest and len(self._contests) < self.LIMIT:
            self._contests[str(artifact.digest)] = contest
        return decision

    def contest_of(self, digest: str | None) -> dict[str, Any] | None:
        return self._contests.get(digest) if digest else None

    def approver_of(self, digest: str | None) -> str:
        """The approver group the platform named for a call it sent to review, or empty."""
        return self._reviews.get(digest, "") if digest else ""


__all__ = ["CloudAsk", "CloudContests", "CloudDecisions", "CloudReviews", "CloudSource"]
