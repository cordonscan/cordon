"""`gate`: what a change adds is decided, and each artifact's document says which evidence decided it and which was missing."""

from __future__ import annotations

import argparse
import json
import subprocess
from datetime import UTC, datetime

import pytest

from cordon_scanner.cli.commands.decision.gate import GateCommand
from cordon_scanner.cli.commands.review import ChangeReview
from cordon_scanner.cloud.ci.gate_run import GateRun
from cordon_scanner.decide.decision.compiler import PolicyCompiler
from cordon_scanner.decide.decision.policy_source import PolicySource
from cordon_scanner.foundation.errors import ExitCode

SHA = "a" * 40
WORKFLOW = ".github/workflows/ci.yml"


class Repo:
    """A git repository with a lockfile and a workflow, committed, then changed in the working tree."""

    @staticmethod
    def base(root):
        """The repository's HEAD checked out into a fresh folder: the base a change is diffed against."""
        import tempfile
        from pathlib import Path

        from cordon_scanner.cli.commands.review import GraphDiff

        into = Path(tempfile.mkdtemp(prefix="gate-base-"))
        GraphDiff.at_revision(root, "HEAD", into)
        return into

    @staticmethod
    def lock(packages: dict[str, str]) -> str:
        entries = {f"node_modules/{n}": {"version": v} for n, v in packages.items()}
        return json.dumps(
            {
                "name": "app",
                "version": "1.0.0",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "app", "version": "1.0.0", "dependencies": dict(packages)},
                    **entries,
                },
            }
        )

    @staticmethod
    def workflow(*uses: str) -> str:
        steps = "".join(f"      - uses: {item}\n" for item in uses)
        return (
            f"name: ci\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n{steps}"
        )

    @classmethod
    def make(cls, root, before: dict[str, str], after: dict[str, str], actions=((), ())):
        def git(*args: str) -> None:
            subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)

        git("init", "-q")
        git("config", "user.email", "gate@example.test")
        git("config", "user.name", "gate")
        (root / ".github" / "workflows").mkdir(parents=True)
        (root / "package-lock.json").write_text(cls.lock(before), encoding="utf-8")
        (root / WORKFLOW).write_text(cls.workflow(*actions[0]), encoding="utf-8")
        git("add", "-A")
        git("commit", "-qm", "base")
        (root / "package-lock.json").write_text(cls.lock(after), encoding="utf-8")
        (root / WORKFLOW).write_text(cls.workflow(*actions[1]), encoding="utf-8")
        return root

    @staticmethod
    def args(root, **changes) -> argparse.Namespace:
        base = {
            "target": str(root),
            "base": "HEAD",
            "online": False,
            "policy_bundle": None,
            "environment": "ci",
            "output": None,
            "quiet": True,
        }
        return argparse.Namespace(**{**base, **changes})

    @staticmethod
    def allowing():
        return PolicyCompiler.compile(
            PolicySource.from_json(
                {
                    "policy_schema": 2,
                    "id": "test/allow",
                    "version": 1,
                    "scope": ["ci"],
                    "rules": [],
                    "defaults": {"default": "allow", "on_incomplete": {"*": "warn"}},
                }
            )
        )


class TestTheGateDocument:
    def test_an_added_package_decided_with_no_scan_names_the_scan_as_missing_and_fails_the_strict_baseline(
        self, tmp_path, capsys
    ) -> None:
        root = Repo.make(tmp_path, {"ms": "2.0.0"}, {"ms": "2.0.0", "chalk": "5.3.0"})
        code = GateCommand.run(Repo.args(root))
        document = json.loads(capsys.readouterr().out)
        assert code == int(ExitCode.FINDINGS) and document["passes"] is False
        (chalk,) = [a for a in document["artifacts"] if a["name"] == "chalk"]
        assert (chalk["change"], chalk["subject"], chalk["version"]) == (
            "added",
            "pkg:npm/chalk",
            "5.3.0",
        )
        assert (chalk["evidence"], chalk["missing"]) == (["intel"], ["scan"])
        assert chalk["state"] in ("BLOCK", "REVIEW") and chalk["reason_codes"]

    def test_nothing_added_is_a_clean_gate_with_no_artifacts(self, tmp_path, capsys) -> None:
        root = Repo.make(tmp_path, {"ms": "2.0.0"}, {"ms": "2.0.0"})
        assert GateCommand.run(Repo.args(root)) == int(ExitCode.CLEAN)
        document = json.loads(capsys.readouterr().out)
        assert (document["artifacts"], document["passes"], document["schema"]) == (
            [],
            True,
            "cordon.gate/v1",
        )

    def test_the_document_is_written_to_the_file_named_and_not_printed(
        self, tmp_path, capsys
    ) -> None:
        repo = tmp_path / "repo"
        repo.mkdir()
        root = Repo.make(repo, {"ms": "2.0.0"}, {"ms": "2.0.0", "chalk": "5.3.0"})
        out = tmp_path / "gate.json"
        GateCommand.run(Repo.args(root, output=str(out)))
        assert (
            capsys.readouterr().out == ""
            and json.loads(out.read_text(encoding="utf-8"))["base"] == "HEAD"
        )

    def test_a_workflow_action_added_is_decided_as_a_ci_action(self, tmp_path, capsys) -> None:
        root = Repo.make(
            tmp_path, {"ms": "2.0.0"}, {"ms": "2.0.0"}, actions=((), (f"actions/checkout@{SHA}",))
        )
        GateCommand.run(Repo.args(root))
        document = json.loads(capsys.readouterr().out)
        (action,) = [a for a in document["artifacts"] if a["ecosystem"] == "actions"]
        assert (action["kind"], action["subject"]) == ("ci_action", "ci:github/actions/checkout")
        assert action["path"].endswith("ci.yml")


class TestWhatDecidesAnArtifact:
    def test_known_malware_in_the_intel_blocks_whatever_the_policy_allows(
        self, tmp_path, monkeypatch
    ) -> None:
        root = Repo.make(tmp_path, {"ms": "2.0.0"}, {"ms": "2.0.0", "evil": "1.0.0"})

        def marked(changes):
            for change in changes:
                if change.name == "evil":
                    change.malicious.append("MAL-1")

        monkeypatch.setattr(ChangeReview, "advisories", staticmethod(marked))
        from cordon_scanner.cli.commands.review import GraphDiff

        changes = GraphDiff.diff(GraphDiff.graph(Repo.base(root)), GraphDiff.graph(root))
        marked(changes)
        document = GateRun(
            base="HEAD",
            clock=datetime(2026, 12, 1, tzinfo=UTC),
            changes=changes,
            policy=Repo.allowing(),
        ).run()
        (evil,) = [a for a in document["artifacts"] if a["name"] == "evil"]
        assert evil["state"] == "BLOCK" and "R100" in evil["reason_codes"]
        assert document["passes"] is False

    def test_an_allowing_policy_passes_an_added_package_and_still_names_the_missing_scan(
        self, tmp_path
    ) -> None:
        root = Repo.make(tmp_path, {"ms": "2.0.0"}, {"ms": "2.0.0", "chalk": "5.3.0"})
        from cordon_scanner.cli.commands.review import GraphDiff

        changes = GraphDiff.diff(GraphDiff.graph(Repo.base(root)), GraphDiff.graph(root))
        document = GateRun(
            base="HEAD",
            clock=datetime(2026, 12, 1, tzinfo=UTC),
            changes=changes,
            policy=Repo.allowing(),
        ).run()
        (chalk,) = [a for a in document["artifacts"] if a["name"] == "chalk"]
        assert document["passes"] is True and chalk["missing"] == ["scan"]

    def test_a_removed_package_is_not_decided(self, tmp_path) -> None:
        root = Repo.make(tmp_path, {"ms": "2.0.0", "chalk": "5.3.0"}, {"ms": "2.0.0"})
        from cordon_scanner.cli.commands.review import GraphDiff

        changes = GraphDiff.diff(GraphDiff.graph(Repo.base(root)), GraphDiff.graph(root))
        document = GateRun(
            base="HEAD", clock=datetime(2026, 12, 1, tzinfo=UTC), changes=changes
        ).run()
        assert document["artifacts"] == []


class TestTheCommand:
    @pytest.mark.parametrize("flag", ["--base"])
    def test_the_command_is_registered_and_needs_a_base(self, flag: str) -> None:
        from cordon_scanner.cli.parser import CommandParser

        with pytest.raises(SystemExit):
            CommandParser.build().parse_args(["gate"])


class TestTheUpload:
    def test_the_document_goes_up_inside_the_results_with_the_exit_code_of_the_gate(
        self, tmp_path, monkeypatch, capsys
    ) -> None:
        from cordon_scanner.cli.commands.scan.output import ScanOutput

        sent: dict = {}

        def capture(args, result, verdict, target, gate=None):
            sent.update(
                gate=gate, exit_code=verdict.exit_code, reason=verdict.reason, url=args.cloud_url
            )

        monkeypatch.setattr(ScanOutput, "upload", staticmethod(capture))
        root = Repo.make(tmp_path, {"ms": "2.0.0"}, {"ms": "2.0.0", "chalk": "5.3.0"})
        code = GateCommand.run(Repo.args(root, upload=True, cloud_url="https://api.cordon.test"))
        document = json.loads(capsys.readouterr().out)
        assert code == int(ExitCode.FINDINGS) and sent["exit_code"] == code
        assert sent["gate"] == document and sent["url"] == "https://api.cordon.test"
        assert sent["reason"].startswith("gate: ")

    def test_nothing_is_uploaded_without_the_flag(self, tmp_path, monkeypatch) -> None:
        from cordon_scanner.cli.commands.scan.output import ScanOutput

        monkeypatch.setattr(
            ScanOutput,
            "upload",
            staticmethod(lambda *a, **k: pytest.fail("uploaded without --upload")),
        )
        root = Repo.make(tmp_path, {"ms": "2.0.0"}, {"ms": "2.0.0", "chalk": "5.3.0"})
        GateCommand.run(Repo.args(root))
