"""The rollout's own paths with git and the code host replaced by recorders: the developer's checkout, one cloned
repository (skipped, blocked, opened), the pull request body and the state file."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import cordon_scanner.integrate.rollout as rollout_module
from cordon_scanner.foundation.errors import ConfigError
from cordon_scanner.integrate.managed import Change
from cordon_scanner.integrate.rollout import Rollout

CALLS: list[tuple[str, tuple[Any, ...]]] = []


class RecordingGit:
    """Every `git` call, answering `main` to the branch question and an origin url to the remote question."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def run(self, args: list[str], **options: Any) -> str:
        CALLS.append(("git", (tuple(args), tuple(sorted(options)))))
        if args[:2] == ["remote", "get-url"]:
            return "https://github.com/acme/app.git\n"
        if args[:2] == ["rev-parse", "--abbrev-ref"]:
            return self.answer_branch
        return ""

    answer_branch = "main\n"


class RecordingHost:
    def __init__(self, remote: Any, token: str) -> None:
        self.remote = remote
        self.token = token

    @classmethod
    def for_remote(cls, remote: Any) -> RecordingHost:
        return cls(remote, "unused")

    def default_branch(self) -> str:
        return "trunk"

    def git_auth(self) -> dict[str, str]:
        return {"GIT_CONFIG_COUNT": "1"}

    def open_change(self, branch: str, base: str, title: str, body: str) -> str:
        CALLS.append(("pr", (branch, base, title, body)))
        return f"https://github.com/acme/app/pull/7?base={base}"


class FakePlan:
    def __init__(self, changes: list[Any], blocked: bool = False) -> None:
        self.changes = changes
        self.blocked = blocked
        self.applied = 0

    def apply(self) -> None:
        self.applied += 1


class Kit:
    @staticmethod
    def change(path: str, kind: Change = Change.ADD, text: str = "") -> Any:
        lines = [SimpleNamespace(text=part) for part in text.splitlines()]
        return SimpleNamespace(path=path, outcome=SimpleNamespace(change=kind), lines=lines)


class Fixtures:
    @pytest.fixture(autouse=True)
    def recorders(self, monkeypatch: pytest.MonkeyPatch) -> None:
        CALLS.clear()
        RecordingGit.answer_branch = "main\n"
        monkeypatch.setattr(rollout_module, "GitRepository", RecordingGit)
        monkeypatch.setattr(rollout_module, "CodeHost", RecordingHost)


class TestTheDevelopersCheckout(Fixtures):
    def test_a_repository_already_integrated_is_skipped_and_nothing_is_run_but_the_remote_read(
        self,
    ) -> None:
        plan = FakePlan([Kit.change("INTEGRATION.md", Change.UNCHANGED)])
        outcome = Rollout(lambda root: plan).open_here(Path("/repo"))  # type: ignore[arg-type, return-value]
        assert (outcome.repository, outcome.result) == ("acme/app", "skipped")
        assert plan.applied == 0
        assert [c[0] for c in CALLS] == ["git"]

    def test_a_change_is_branched_written_added_committed_pushed_and_opened_against_the_default_branch(
        self,
    ) -> None:
        plan = FakePlan(
            [
                Kit.change("INTEGRATION.md", Change.CREATE, "# Cordon\nwhat ran"),
                Kit.change("a.yml", Change.ADD),
            ]
        )
        outcome = Rollout(lambda root: plan).open_here(Path("/repo"))  # type: ignore[arg-type, return-value]
        assert outcome.result == "opened"
        assert outcome.detail.endswith("base=trunk")
        assert plan.applied == 1
        git_calls = [args[0] for kind, args in CALLS if kind == "git"]
        assert git_calls[1] == ("checkout", "-B", "cordon/integrate")
        assert git_calls[2] == ("add", "--", "INTEGRATION.md", "a.yml")
        assert git_calls[3][:3] == ("commit", "-m", "Set up Cordon")
        assert git_calls[4][:3] == ("push", "--force-with-lease", "origin")
        pr = next(args for kind, args in CALLS if kind == "pr")
        assert pr[3] == "# Cordon\nwhat ran\n"


class TestOneClonedRepository(Fixtures):
    @staticmethod
    def host() -> RecordingHost:
        return RecordingHost(
            SimpleNamespace(kind="github", host="github.com", path="-", clone_url=""), "unused"
        )

    @staticmethod
    def remote_for(monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            rollout_module,
            "Remote",
            lambda kind, host, path: SimpleNamespace(
                kind=kind, host=host, path=path, clone_url=f"https://{host}/{path}.git"
            ),
        )

    def test_a_clone_that_needs_nothing_is_skipped(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.remote_for(monkeypatch)
        plan = FakePlan([Kit.change("a.yml", Change.UNCHANGED)])
        outcome = Rollout(lambda root: plan)._one(self.host(), "acme/x")  # type: ignore[arg-type, return-value]
        assert (outcome.result, outcome.detail) == ("skipped", "already integrated and current")
        assert plan.applied == 0

    def test_a_block_edited_by_hand_there_is_a_failure_that_changes_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.remote_for(monkeypatch)
        plan = FakePlan([Kit.change("a.yml", Change.EDITED_BY_HAND)], blocked=True)
        outcome = Rollout(lambda root: plan)._one(self.host(), "acme/x")  # type: ignore[arg-type, return-value]
        assert outcome.result == "failed"
        assert "edited by hand" in outcome.detail
        assert plan.applied == 0
        assert [args[0][0] for kind, args in CALLS if kind == "git"] == ["clone"]

    def test_a_change_is_committed_without_hooks_pushed_and_opened_against_the_clones_branch(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.remote_for(monkeypatch)
        plan = FakePlan([Kit.change("a.yml", Change.ADD)])
        outcome = Rollout(lambda root: plan)._one(self.host(), "acme/x")  # type: ignore[arg-type, return-value]
        assert outcome.result == "opened"
        assert outcome.detail.endswith("base=main")
        assert plan.applied == 1
        commit = next(args[0] for kind, args in CALLS if kind == "git" and "commit" in args[0])
        assert "--no-verify" in commit
        assert "user.name=cordon-integrate" in commit
        pr = next(args for kind, args in CALLS if kind == "pr")
        assert pr[3] == "Sets up Cordon. Every generated line explains itself."

    def test_a_clone_whose_branch_cannot_be_read_uses_the_hosts_default_branch(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.remote_for(monkeypatch)
        RecordingGit.answer_branch = "\n"
        outcome = Rollout(lambda root: FakePlan([Kit.change("a.yml")]))._one(self.host(), "acme/x")  # type: ignore[arg-type, return-value]
        assert outcome.detail.endswith("base=trunk")


class TestTheStateFile(Fixtures):
    def test_a_state_file_that_is_not_json_is_refused_by_name(self, tmp_path: Path) -> None:
        state = tmp_path / "state.json"
        state.write_text("{not json", encoding="utf-8")
        with pytest.raises(ConfigError, match="is not JSON"):
            Rollout(lambda root: None, state)._load_state()  # type: ignore[arg-type, return-value]

    def test_a_state_file_holding_a_list_is_treated_as_no_progress(self, tmp_path: Path) -> None:
        state = tmp_path / "state.json"
        state.write_text(json.dumps(["a"]), encoding="utf-8")
        assert Rollout(lambda root: None, state)._load_state() == {}  # type: ignore[arg-type, return-value]

    def test_no_state_file_means_nothing_is_saved_and_nothing_is_loaded(self) -> None:
        rollout = Rollout(lambda root: None)  # type: ignore[arg-type, return-value]
        rollout._save_state({"a": {"result": "opened", "detail": "x"}})
        assert rollout._load_state() == {}
