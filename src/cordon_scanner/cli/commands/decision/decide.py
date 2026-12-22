"""`decide`: the decision function, asked from a file or a pipe by something that is not the scanner.

An editor extension, a CI step or a hook gives the question as JSON on standard input (the compiled policy, the artifact, its
evidence, the time and the context; an extension just installed gives its `folder` and name instead of the evidence, see
`decide_folder.py`) and gets the decision as JSON on standard output, from the same `PointRuntime.ask` every
enforcement point uses, so the answer does not depend on who asks. `--lock` decides every artifact of a lock at the build gate
and `--release` decides a release on its provenance; both exit 1 when the gate does not pass.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, ClassVar, TextIO

from cordon_scanner.foundation.errors import ConfigError, ExitCode


class DecideCommand:
    @staticmethod
    def add_parser(sub: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
        from cordon_scanner.decide.points import PointRuntime

        decide = sub.add_parser("decide", help="ask the decision function: JSON in, a decision out")
        decide.add_argument(
            "--point",
            choices=PointRuntime.POINTS,
            default="cli",
            help="where the question comes from",
        )
        mode = decide.add_mutually_exclusive_group()
        mode.add_argument(
            "--lock", action="store_true", help="decide every artifact of a lock at the build gate"
        )
        mode.add_argument(
            "--release", action="store_true", help="decide a release on its provenance"
        )
        mode.add_argument(
            "--serve",
            action="store_true",
            help="stay running: one question per line on standard input, one answer per line on standard output",
        )
        mode.add_argument(
            "--admission",
            action="store_true",
            help="answer a Kubernetes AdmissionReview: every image of the workload is decided",
        )

    #: Where a workload keeps its pod spec: a pod itself, a Deployment-like template, a CronJob's job template.
    POD_SPECS: ClassVar[tuple[tuple[str, ...], ...]] = (
        ("spec",),
        ("spec", "template", "spec"),
        ("spec", "jobTemplate", "spec", "template", "spec"),
    )
    CONTAINERS: ClassVar[tuple[str, ...]] = ("initContainers", "containers", "ephemeralContainers")

    @classmethod
    def images(cls, workload: Any) -> list[str]:
        """The distinct image references of a workload's containers, in the order they are listed."""
        found: dict[str, None] = {}
        for path in cls.POD_SPECS:
            node = workload
            for key in path:
                node = node.get(key) if isinstance(node, dict) else None
            if not isinstance(node, dict):
                continue
            for kind in cls.CONTAINERS:
                for container in node.get(kind) or []:
                    image = container.get("image") if isinstance(container, dict) else None
                    if isinstance(image, str) and image:
                        found.setdefault(image, None)
        return list(found)

    @classmethod
    def _admission(
        cls,
        question: dict[str, Any],
        policy: Any,
        clock: Any,
        keywords: dict[str, Any],
        out: TextIO,
    ) -> int:
        """The webhook's answer to an AdmissionReview: allowed only when every image of the workload passes at the deploy admission point."""
        from cordon_scanner.decide.build_gate import BuildGate
        from cordon_scanner.decide.decision.evidence import ArtifactRef, EvidenceSet

        review = question["review"]
        request = review["request"]
        evidence = question.get("evidence", {})
        artifacts = []
        for image in cls.images(request.get("object") or {}):
            digest = image.partition("@")[2] if "@sha256:" in image else None
            artifacts.append(
                ArtifactRef(kind="container_image", subject_id=f"image:{image}", digest=digest)
            )
        verdict = BuildGate.locked(
            artifacts,
            lambda artifact: EvidenceSet.from_json(
                evidence[artifact.subject_id.removeprefix("image:")]
            ),
            policy,
            clock,
            point="deploy_admission",
            **keywords,
        )
        refused = [
            a.subject_id.removeprefix("image:")
            for a, d in verdict.decisions
            if d.state in ("BLOCK", "REVIEW")
        ]
        response: dict[str, Any] = {"uid": request.get("uid", ""), "allowed": verdict.passes}
        if not verdict.passes:
            response["status"] = {"message": "Cordon refused: " + ", ".join(refused)}
        out.write(
            json.dumps(
                {
                    "apiVersion": review.get("apiVersion", "admission.k8s.io/v1"),
                    "kind": "AdmissionReview",
                    "response": response,
                },
                sort_keys=True,
            )
            + "\n"
        )
        return int(ExitCode.CLEAN)

    @classmethod
    def serve(cls, args: argparse.Namespace, stdin: TextIO, out: TextIO) -> int:
        """A long-lived `decide` for an editor: each input line is a question, each output line its answer, in order.

        Every question is answered by `run`, so the answer is the one a fresh process gives; what stays is the loaded scanner,
        which a folder question would otherwise build again. A question that cannot be read is answered `{"error": ...}` on its
        line and the loop goes on; the loop ends when the input does."""
        import io

        for line in stdin:
            if not line.strip():
                continue
            answer = io.StringIO()
            try:
                one = argparse.Namespace(**{**vars(args), "serve": False})
                cls.run(one, io.StringIO(line), answer)
                text = answer.getvalue().strip()
            except ConfigError as problem:
                text = json.dumps({"error": str(problem)}, sort_keys=True)
            except Exception as problem:  # noqa: BLE001 -- a question must never end the worker
                text = json.dumps({"error": f"{type(problem).__name__}: {problem}"}, sort_keys=True)
            out.write(text.replace("\n", " ") + "\n")
            out.flush()
        return int(ExitCode.CLEAN)

    @classmethod
    def run(
        cls, args: argparse.Namespace, stdin: TextIO | None = None, stdout: TextIO | None = None
    ) -> int:
        from cordon_scanner.decide.build_gate import BuildGate
        from cordon_scanner.decide.decision.evidence import (
            ArtifactRef,
            Context,
            EvidenceSet,
            Provenance,
        )
        from cordon_scanner.decide.decision.records import DecisionError, Instants
        from cordon_scanner.decide.decision.table import CompiledPolicy
        from cordon_scanner.decide.points import PointRuntime

        out = stdout or sys.stdout
        if getattr(args, "serve", False):
            return cls.serve(args, stdin or sys.stdin, out)
        source: str | None = None
        try:
            question = json.loads((stdin or sys.stdin).read())
            if question.get("fail_mode") is True:
                from cordon_scanner.cli.commands.decision.decide_folder import FolderQuestion

                out.write(json.dumps(FolderQuestion.fail_mode(), sort_keys=True) + "\n")
                return int(ExitCode.CLEAN)
            if "folder" in question:
                from cordon_scanner.cli.commands.decision.decide_folder import FolderQuestion

                question, source = FolderQuestion.complete(question)
            policy = CompiledPolicy.from_json(question["policy"])
            policy.verify()
            clock = Instants.parse(question["clock"])
            context = Context.from_json({**question.get("context", {}), "point": args.point})
            keywords: dict[str, Any] = {
                "environment": context.environment,
                "scope_path": context.scope_path,
            }
            if getattr(args, "admission", False):
                return cls._admission(question, policy, clock, keywords, out)
            if args.lock:
                artifacts = [ArtifactRef.from_json(item) for item in question["artifacts"]]
                evidence = question.get("evidence", {})
                verdict = BuildGate.locked(
                    artifacts,
                    lambda artifact: EvidenceSet.from_json(evidence[artifact.subject_id]),
                    policy,
                    clock,
                    **keywords,
                )
                return cls._gate(verdict, out)
            if args.release:
                provenance = question.get("provenance")
                verdict = BuildGate.release(
                    ArtifactRef.from_json(question["artifact"]),
                    Provenance.from_json(provenance) if provenance is not None else None,
                    policy,
                    clock,
                    sbom=bool(question.get("sbom", False)),
                    evidence=EvidenceSet.from_json(question["evidence"])
                    if "evidence" in question
                    else None,
                    **keywords,
                )
                return cls._gate(verdict, out)
            decision = PointRuntime.ask(
                args.point,
                ArtifactRef.from_json(question["artifact"]),
                EvidenceSet.from_json(question.get("evidence", {})),
                policy,
                clock,
                actor=context.actor,
                relation=context.relation,
                online=context.online,
                bundle_age_s=context.bundle_age_s,
                intel_age_s=context.intel_age_s,
                **keywords,
            )
        except (ValueError, KeyError, TypeError, DecisionError) as problem:
            raise ConfigError(
                f"the question is not one the decision function can read: {problem}"
            ) from problem
        document = decision.to_json()
        if source is not None:
            document = {
                **document,
                "policy_source": source,
                "ide_fail_mode": policy.defaults.ide_fail_mode(),
            }
        out.write(json.dumps(document, sort_keys=True) + "\n")
        return int(ExitCode.CLEAN)

    @staticmethod
    def _gate(verdict: Any, out: TextIO) -> int:
        document = {
            "state": verdict.state,
            "passes": verdict.passes,
            "decisions": [
                {"subject": artifact.subject_id, "decision": decision.to_json()}
                for artifact, decision in verdict.decisions
            ],
        }
        out.write(json.dumps(document, sort_keys=True) + "\n")
        return int(ExitCode.CLEAN if verdict.passes else ExitCode.FINDINGS)
