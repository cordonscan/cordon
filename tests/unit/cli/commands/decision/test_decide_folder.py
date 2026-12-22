"""`decide --folder`: the install check of an editor extension is the decision function asked at the IDE point (row BP-8-1).

The folder an extension was unpacked in is scanned offline and its findings are the evidence; the policy is the caller's, else
the held bundle's, else the configuration's. The answer is the decision any other point gives for the same evidence and policy.
"""

from __future__ import annotations

import argparse
import io
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner import Scanner
from cordon_scanner.cli.commands.decision.decide import DecideCommand
from cordon_scanner.cli.commands.decision.decide_folder import FolderQuestion
from cordon_scanner.decide.decision.compiler import PolicyCompiler
from cordon_scanner.decide.decision.legacy import LegacyBridge
from cordon_scanner.decide.decision.policy_source import PolicySource
from cordon_scanner.decide.points import PointRuntime
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.foundation.errors import ConfigError
from unit.cli.test_cli_decides_like_decide import FIXTURES, Fixture


class Ask:
    @staticmethod
    def question(folder: Path, **given: Any) -> dict[str, Any]:
        return {"folder": str(folder), "extension": "acme.tool", "marketplace": "vscode", **given}

    @staticmethod
    def run(folder: Path, **given: Any) -> dict[str, Any]:
        out = io.StringIO()
        args = argparse.Namespace(point="ide", lock=False, release=False)
        code = DecideCommand.run(args, io.StringIO(json.dumps(Ask.question(folder, **given))), out)
        assert code == 0
        document: dict[str, Any] = json.loads(out.getvalue())
        return document

    @staticmethod
    def strict() -> dict[str, Any]:
        """A policy that blocks whatever it is asked about."""
        return PolicyCompiler.compile(
            PolicySource.from_json(
                {
                    "policy_schema": 2,
                    "id": "acme/strict",
                    "version": 1,
                    "scope": ["acme"],
                    "rules": [],
                    "defaults": {"default": "block", "on_incomplete": {"*": "block"}},
                }
            )
        ).to_json()

    @staticmethod
    def permissive() -> dict[str, Any]:
        return PolicyCompiler.compile(
            PolicySource.from_json(
                {
                    "policy_schema": 2,
                    "id": "acme/permissive",
                    "version": 1,
                    "scope": ["acme"],
                    "rules": [],
                    "defaults": {"default": "allow", "on_incomplete": {"*": "warn"}},
                }
            )
        ).to_json()

    @staticmethod
    def source(
        identifier: str, default: str, ide_fail: str | None = None, on_incomplete: str | None = None
    ) -> dict[str, Any]:
        defaults: dict[str, Any] = {
            "default": default,
            "on_incomplete": {"*": on_incomplete or default},
        }
        if ide_fail is not None:
            defaults["degrade"] = {"ide_fail": ide_fail}
        return {
            "policy_schema": 2,
            "id": identifier,
            "version": 1,
            "scope": ["acme"],
            "rules": [],
            "defaults": defaults,
        }

    @staticmethod
    def decision(document: dict[str, Any]) -> Any:
        from cordon_scanner.decide.decision.outcome import Decision

        return Decision.from_json(
            {k: v for k, v in document.items() if k not in ("policy_source", "ide_fail_mode")}
        )

    @staticmethod
    def answer(question: dict[str, Any]) -> dict[str, Any]:
        out = io.StringIO()
        assert (
            DecideCommand.run(
                argparse.Namespace(point="ide", lock=False, release=False),
                io.StringIO(json.dumps(question)),
                out,
            )
            == 0
        )
        document: dict[str, Any] = json.loads(out.getvalue())
        return document


class NoBundle:
    """No policy bundle held on this machine unless a test says so."""

    @pytest.fixture(autouse=True)
    def no_bundle(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("CORDON_CONFIG_DIR", str(tmp_path / "config"))


class TestTheFolderIsScannedAndDecidedAtTheIdePoint(NoBundle):
    def test_a_clean_extension_is_allowed(self, tmp_path: Path) -> None:
        folder = Fixture.package(tmp_path / "clean", FIXTURES["clean"])
        answer = Ask.run(folder)
        assert answer["state"] == "ALLOW" and answer["policy_source"] == "config"
        assert answer["context"]["point"] == "ide"

    def test_an_extension_with_a_hostile_file_is_blocked_with_its_reasons(
        self, tmp_path: Path
    ) -> None:
        folder = Fixture.package(tmp_path / "hostile", FIXTURES["a dropper"])
        answer = Ask.run(folder)
        assert answer["state"] == "BLOCK" and answer["reason_codes"]

    def test_the_answer_is_the_one_every_other_point_gives_for_the_same_evidence(
        self, tmp_path: Path
    ) -> None:
        for body in FIXTURES.values():
            folder = Fixture.package(tmp_path / f"f{abs(hash(body))}", body)
            config = Config.default().with_overrides(use_cache=False, offline=True)
            evidence = LegacyBridge.evidence(
                Scanner(config).scan(folder), config.policy, datetime.now(UTC).date()
            )
            answer = Ask.run(folder)
            for point in ("ide", "cli", "ci_gate"):
                other = PointRuntime.ask(
                    point,
                    FolderQuestion.artifact("acme.tool", "vscode"),
                    evidence,
                    LegacyBridge.compiled(config.policy),
                    datetime.now(UTC),
                    environment=FolderQuestion.ENVIRONMENT,
                )
                assert PointRuntime.content(other) == PointRuntime.content(Ask.decision(answer)), (
                    point
                )

    def test_the_artifact_is_the_extension_by_its_canonical_name(self) -> None:
        artifact = FolderQuestion.artifact("Acme.Tool", "openvsx")
        assert (artifact.kind, artifact.subject_id) == ("ide_extension", "ext:openvsx/acme.tool")


class TestWhichPolicyDecides(NoBundle):
    def test_the_policy_the_caller_sends_wins(self, tmp_path: Path) -> None:
        folder = Fixture.package(tmp_path / "clean", FIXTURES["clean"])
        blocked = Ask.run(folder, policy=Ask.strict())
        allowed = Ask.run(folder, policy=Ask.permissive())
        assert (blocked["state"], blocked["policy_source"]) == ("BLOCK", "question")
        assert (allowed["state"], allowed["policy_source"]) == ("ALLOW", "question")

    def test_a_held_bundle_decides_when_the_caller_sends_none(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        folder = Fixture.package(tmp_path / "clean", FIXTURES["clean"])
        held = PolicyCompiler.compile(PolicySource.from_json(Ask.source("acme/held", "block")))
        monkeypatch.setattr(FolderQuestion, "held_policy", staticmethod(lambda now: held))
        answer = Ask.run(folder)
        assert (answer["state"], answer["policy_source"]) == ("BLOCK", "bundle")

    def test_the_callers_policy_beats_a_held_bundle(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        folder = Fixture.package(tmp_path / "clean", FIXTURES["clean"])
        held = PolicyCompiler.compile(PolicySource.from_json(Ask.source("acme/held", "block")))
        monkeypatch.setattr(FolderQuestion, "held_policy", staticmethod(lambda now: held))
        assert Ask.run(folder, policy=Ask.permissive())["policy_source"] == "question"

    def test_a_machine_never_pulled_for_holds_no_bundle(self) -> None:
        assert FolderQuestion.held_policy(datetime.now(UTC)) is None


class TestWhatIsRefused(NoBundle):
    def test_a_name_that_is_not_publisher_dot_name(self, tmp_path: Path) -> None:
        folder = Fixture.package(tmp_path / "clean", FIXTURES["clean"])
        for name in ("noDot", ".x", "a b.c", "a.b/../c", ""):
            with pytest.raises(ConfigError):
                Ask.run(folder, extension=name)

    def test_a_marketplace_that_is_not_known(self, tmp_path: Path) -> None:
        folder = Fixture.package(tmp_path / "clean", FIXTURES["clean"])
        with pytest.raises(ConfigError):
            Ask.run(folder, marketplace="elsewhere")

    def test_a_folder_that_is_not_there(self, tmp_path: Path) -> None:
        with pytest.raises(ConfigError):
            Ask.run(tmp_path / "missing")

    def test_a_folder_asked_for_without_the_extensions_name(self, tmp_path: Path) -> None:
        folder = Fixture.package(tmp_path / "clean", FIXTURES["clean"])
        question = Ask.question(folder)
        del question["extension"]
        with pytest.raises(ConfigError):
            DecideCommand.run(
                argparse.Namespace(point="ide", lock=False, release=False),
                io.StringIO(json.dumps(question)),
                io.StringIO(),
            )

    def test_a_question_that_is_not_json(self, tmp_path: Path) -> None:
        Fixture.package(tmp_path / "clean", FIXTURES["clean"])
        args = argparse.Namespace(point="ide", lock=False, release=False)
        with pytest.raises(ConfigError):
            DecideCommand.run(args, io.StringIO("{not json"), io.StringIO())


class TestEvidenceTheCallerAlreadyHas(NoBundle):
    def test_a_question_with_evidence_keeps_it_and_is_decided_like_any_other(
        self, tmp_path: Path
    ) -> None:
        folder = Fixture.package(tmp_path / "hostile", FIXTURES["a dropper"])
        kept = {"findings": [], "gaps": [], "complete": True}
        answer = Ask.run(folder, evidence=kept, policy=Ask.strict())
        assert answer["state"] == "BLOCK" and answer["policy_source"] == "question"
        clean = Ask.run(folder, evidence=kept, policy=Ask.permissive())
        assert clean["state"] == "ALLOW"

    def test_a_question_that_carries_its_own_artifact_keeps_it(self, tmp_path: Path) -> None:
        """The decision is the one for that artifact: its inputs digest is the digest of the same question asked with no folder."""
        folder = Fixture.package(tmp_path / "clean", FIXTURES["clean"])
        own = FolderQuestion.artifact("other.thing", "openvsx").to_json()
        shared = {"policy": Ask.permissive(), "evidence": {}, "clock": "2026-12-19T10:00:00Z"}
        question = Ask.question(
            folder, artifact=own, context={"environment": "developer"}, **shared
        )
        del question["extension"]
        asked = Ask.answer(question)
        plain = Ask.answer({"artifact": own, "context": {"environment": "developer"}, **shared})
        derived = Ask.answer(
            {
                "artifact": FolderQuestion.artifact("acme.tool", "vscode").to_json(),
                "context": {"environment": "developer"},
                **shared,
            }
        )
        assert asked["inputs_digest"] == plain["inputs_digest"] != derived["inputs_digest"]

    def test_a_question_without_a_folder_is_decided_as_before_and_names_no_source(self) -> None:
        out = io.StringIO()
        question = {
            "policy": Ask.permissive(),
            "artifact": FolderQuestion.artifact("acme.tool", "vscode").to_json(),
            "evidence": {},
            "clock": "2026-12-19T10:00:00Z",
            "context": {"environment": "developer"},
        }
        assert (
            DecideCommand.run(
                argparse.Namespace(point="ide", lock=False, release=False),
                io.StringIO(json.dumps(question)),
                out,
            )
            == 0
        )
        assert "policy_source" not in json.loads(out.getvalue())


class TestWhatTheIdePointDoesWhenNoDecisionCanBeHad(NoBundle):
    def _fail_mode(self) -> dict[str, Any]:
        out = io.StringIO()
        args = argparse.Namespace(point="ide", lock=False, release=False)
        assert DecideCommand.run(args, io.StringIO(json.dumps({"fail_mode": True})), out) == 0
        document: dict[str, Any] = json.loads(out.getvalue())
        return document

    def test_with_no_bundle_it_is_closed_by_the_configuration(self) -> None:
        assert self._fail_mode() == {"ide_fail_mode": "closed", "policy_source": "config"}

    def test_a_held_bundle_says_what_its_policy_says(self, monkeypatch: pytest.MonkeyPatch) -> None:
        for mode, want in (("open", "open"), ("closed", "closed"), (None, "closed")):
            held = PolicyCompiler.compile(
                PolicySource.from_json(Ask.source("acme/held", "block", mode))
            )
            monkeypatch.setattr(
                FolderQuestion, "held_policy", staticmethod(lambda now, held=held: held)
            )
            assert self._fail_mode() == {"ide_fail_mode": want, "policy_source": "bundle"}

    def test_a_decision_carries_the_mode_of_the_policy_that_made_it(self, tmp_path: Path) -> None:
        folder = Fixture.package(tmp_path / "clean", FIXTURES["clean"])
        opened = PolicyCompiler.compile(
            PolicySource.from_json(Ask.source("acme/open", "allow", "open", "warn"))
        ).to_json()
        assert Ask.run(folder, policy=opened)["ide_fail_mode"] == "open"
        assert Ask.run(folder, policy=Ask.permissive())["ide_fail_mode"] == "closed"

    def test_a_question_that_asks_for_no_folder_names_no_mode(self) -> None:
        question = {
            "policy": Ask.permissive(),
            "artifact": FolderQuestion.artifact("acme.tool", "vscode").to_json(),
            "evidence": {},
            "clock": "2026-12-19T10:00:00Z",
            "context": {"environment": "developer"},
        }
        assert "ide_fail_mode" not in Ask.answer(question)


class TestTheFolderIsReadOffline(NoBundle):
    def test_the_scanner_is_built_with_the_network_and_the_intel_feed_off(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The scan is the one `scan --offline` makes. With the feed on, a scan with no network waited ten seconds on the OSV
        refresh (measured), and with one it made a request an install check must never make."""
        import cordon_scanner

        configs: list[Any] = []
        real = cordon_scanner.Scanner
        monkeypatch.setattr(FolderQuestion, "_scanner", None)
        monkeypatch.setattr(
            cordon_scanner, "Scanner", lambda config: (configs.append(config), real(config))[1]
        )
        Ask.run(Fixture.package(tmp_path / "clean", FIXTURES["clean"]))
        assert [(c.offline, c.intel_feed, c.use_cache) for c in configs] == [(True, False, False)]


class TestNoAdvisoryDataIsNotAnIncompleteScan(NoBundle):
    """Row IDE-OFFLINE-INTEL-1: an offline check has no advisory feed, and that is not an unread package. Only content left
    unread makes a scan incomplete for the decision; the absence of advisory data is said in its own reason (R207)."""

    @staticmethod
    def blocks_when_incomplete() -> dict[str, Any]:
        """An organisation that allows by default and blocks whatever is incomplete."""
        return PolicyCompiler.compile(
            PolicySource.from_json(
                Ask.source("acme/strict-on-incomplete", "allow", on_incomplete="block")
            )
        ).to_json()

    @staticmethod
    def scanning(monkeypatch: pytest.MonkeyPatch, **flags: Any) -> None:
        """The scan result an offline check gets, with the flags the engine sets: `complete` is content AND advisory."""
        from cordon_scanner.foundation.results import ScanResult

        result = ScanResult(**flags)
        monkeypatch.setattr(
            FolderQuestion,
            "_scanner",
            type("Fake", (), {"scan": staticmethod(lambda folder: result)})(),
        )

    def test_complete_content_without_advisory_data_is_allowed_with_its_own_reason(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.scanning(monkeypatch, complete=False, content_complete=True, advisory_complete=False)
        answer = Ask.run(tmp_path, policy=self.blocks_when_incomplete())
        assert answer["state"] == "ALLOW"
        assert "R207" in answer["reason_codes"] and "R204" not in answer["reason_codes"]

    def test_content_left_unread_still_blocks_on_incomplete(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.scanning(monkeypatch, complete=False, content_complete=False, advisory_complete=True)
        answer = Ask.run(tmp_path, policy=self.blocks_when_incomplete())
        assert answer["state"] == "BLOCK" and "R204" in answer["reason_codes"]

    def test_content_left_unread_and_no_advisory_data_blocks_with_both_reasons(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.scanning(monkeypatch, complete=False, content_complete=False, advisory_complete=False)
        answer = Ask.run(tmp_path, policy=self.blocks_when_incomplete())
        assert answer["state"] == "BLOCK"
        assert {"R204", "R207"} <= set(answer["reason_codes"])

    def test_a_scan_with_advisory_data_says_nothing_about_it(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.scanning(monkeypatch)
        answer = Ask.run(tmp_path, policy=self.blocks_when_incomplete())
        assert answer["state"] == "ALLOW" and "R207" not in answer["reason_codes"]

    def test_the_command_line_decides_the_same_evidence_the_same_way(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The CLI's `decide` and the IDE check both build evidence with `LegacyBridge.evidence`: the same scan, the same decision."""
        from cordon_scanner.foundation.results import ScanResult

        result = ScanResult(complete=False, content_complete=True, advisory_complete=False)
        evidence = LegacyBridge.evidence(result, Config.default().policy, datetime.now(UTC).date())
        assert evidence.complete is True and evidence.advisory_gap is True
        via_cli = Ask.answer(
            {
                "artifact": FolderQuestion.artifact("acme.tool", "vscode").to_json(),
                "evidence": evidence.to_json(),
                "policy": self.blocks_when_incomplete(),
                "clock": "2026-12-19T10:00:00Z",
                "context": {"environment": "developer"},
            }
        )
        self.scanning(monkeypatch, complete=False, content_complete=True, advisory_complete=False)
        via_ide = Ask.run(
            tmp_path, policy=self.blocks_when_incomplete(), clock="2026-12-19T10:00:00Z"
        )
        for key in ("state", "reason_codes"):
            assert via_cli[key] == via_ide[key]


class TestAWorkerThatStaysRunning(NoBundle):
    """`decide --serve`: one question per line, one answer per line, each the answer a fresh `decide` gives."""

    def _serve(self, lines: list[str]) -> list[dict[str, Any]]:
        out = io.StringIO()
        args = argparse.Namespace(point="ide", lock=False, release=False, serve=True)
        assert DecideCommand.run(args, io.StringIO("\n".join(lines) + "\n"), out) == 0
        return [json.loads(line) for line in out.getvalue().splitlines()]

    def test_each_line_is_answered_in_order_as_a_fresh_process_would(self, tmp_path: Path) -> None:
        blocked = Fixture.package(tmp_path / "bad", FIXTURES["a dropper"])
        clean = Fixture.package(tmp_path / "clean", FIXTURES["clean"])
        # One clock for every question: without it each answer takes the time it was asked, and a clock bucket that
        # turns between the served answer and the fresh one changes the digest (seen on the slower Windows runners).
        clock = "2026-12-19T10:00:00Z"
        questions = [
            {
                "folder": str(folder),
                "extension": "acme.tool",
                "policy": Ask.permissive(),
                "clock": clock,
            }
            for folder in (clean, blocked, clean)
        ]
        served = self._serve([json.dumps(q) for q in questions])
        alone = [
            Ask.run(Path(q["folder"]), policy=Ask.permissive(), clock=clock) for q in questions
        ]
        assert [a["state"] for a in served] == [a["state"] for a in alone]
        differing = {
            k: sorted(f for f in set(s) | set(a) if s.get(f) != a.get(f))
            for k, (s, a) in enumerate(zip(served, alone, strict=True))
            if s["inputs_digest"] != a["inputs_digest"]
        }
        # Says which fields of which answer a served worker gave otherwise, so a run that differs names what carried over.
        assert not differing, (
            f"served answers differ from a fresh process's in {differing}: {served} != {alone}"
        )

    def test_a_line_that_cannot_be_read_is_answered_with_an_error_and_the_next_one_still_is(
        self, tmp_path: Path
    ) -> None:
        clean = Fixture.package(tmp_path / "clean", FIXTURES["clean"])
        good = json.dumps(
            {"folder": str(clean), "extension": "acme.tool", "policy": Ask.permissive()}
        )
        served = self._serve(
            [
                "not json",
                json.dumps({"folder": str(tmp_path / "missing"), "extension": "acme.tool"}),
                good,
            ]
        )
        assert "error" in served[0] and "error" in served[1] and "state" in served[2]

    def test_blank_lines_are_skipped(self, tmp_path: Path) -> None:
        clean = Fixture.package(tmp_path / "clean", FIXTURES["clean"])
        good = json.dumps(
            {"folder": str(clean), "extension": "acme.tool", "policy": Ask.permissive()}
        )
        assert len(self._serve(["", good, "  "])) == 1

    def test_the_scanner_is_built_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import cordon_scanner

        built: list[int] = []
        real = cordon_scanner.Scanner
        monkeypatch.setattr(FolderQuestion, "_scanner", None)
        monkeypatch.setattr(
            cordon_scanner, "Scanner", lambda config: (built.append(1), real(config))[1]
        )
        clean = Fixture.package(tmp_path / "clean", FIXTURES["clean"])
        good = json.dumps(
            {"folder": str(clean), "extension": "acme.tool", "policy": Ask.permissive()}
        )
        self._serve([good, good, good])
        assert built == [1]
