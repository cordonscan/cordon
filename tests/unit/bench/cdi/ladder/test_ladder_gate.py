"""The ladder's merge gate: a detection change made after the gate's start is refused without its record, one made
before it is grandfathered (by patch-id, so a rebase or a cherry-pick does not make it new), and a gate that cannot
say where it starts refuses."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from support import ROOT as REPO

sys.path.insert(0, str(REPO))

from bench.cdi.ladder_gate import CONFIG, GateRefused, LadderGate

GOOD = {
    "ceiling": {"rows": 300, "minutes": 3},
    "fast": {"unseen_gained": 5, "unseen_lost": 0, "benign_n": 2000, "benign_newly_blocked": 1},
    "full": {"malware_lost": 0, "denominator": 5400, "expected_denominator": 5400},
    "paired_gate": {"decision": "pass", "lost": 0},
}
UNSEEN = {"n": 16785, "sha256": "de" * 32}
BENIGN = {"n": 2000, "sha256": "be" * 32}
PINNED = {"unseen": UNSEEN, "benign": BENIGN}
WITH_SETS = {**GOOD, "unseen": UNSEEN, "benign": BENIGN}
RULE = "src/cordon_scanner/detect/code/rule.py"
DOCS = "docs/notes.md"


class Repo:
    """A throwaway repository with its own records folder, committed to with fixed identities and no hooks."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.records = root.parent / "records"
        self.records.mkdir()
        self.root.mkdir()
        self.git("init", "-q", "-b", "main")

    def git(self, *args: str) -> str:
        env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@example.invalid",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@example.invalid",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        done = subprocess.run(
            ["git", "-C", str(self.root), "-c", "core.hooksPath=/dev/null", *args],
            capture_output=True,
            text=True,
            env=env,
            check=True,
        )
        return done.stdout.strip()

    def commit(self, path: str, text: str, message: str) -> str:
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text, encoding="utf-8")
        self.git("add", path)
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD")

    def gate(self, start: str | None, sets: dict | None = None) -> LadderGate:
        config = {"start": start} if sets is None else {"start": start, "sets": sets}
        return LadderGate(self.root, config, self.records)

    def record(self, sha: str, record: dict) -> None:
        patch_id = LadderGate(self.root, {}, self.records).git.patch_ids(f"{sha}^!")[sha]
        (self.records / f"{patch_id}.json").write_text(json.dumps(record), encoding="utf-8")


class WithARepo:
    @pytest.fixture
    def repo(self, tmp_path: Path) -> Repo:
        made = Repo(tmp_path / "repo")
        made.commit(RULE, "rule = 1\n", "the first rule")
        return made


class TestBothSidesOfTheStart(WithARepo):
    def test_a_detection_change_after_the_start_with_no_record_is_refused(self, repo):
        start = repo.commit(DOCS, "the gate starts here\n", "wire the gate")
        late = repo.commit(RULE, "rule = 2\n", "a new detection change")
        assert repo.gate(start).problems() == [
            f"{late[:12]}: a detection change has no ladder record"
        ]

    def test_a_detection_change_before_the_start_passes_without_a_record(self, repo):
        repo.commit(RULE, "rule = 2\n", "an old detection change")
        start = repo.commit(DOCS, "the gate starts here\n", "wire the gate")
        assert repo.gate(start).problems() == []

    def test_with_its_complete_record_the_late_change_passes(self, repo):
        start = repo.commit(DOCS, "the gate starts here\n", "wire the gate")
        late = repo.commit(RULE, "rule = 2\n", "a new detection change")
        repo.record(late, GOOD)
        assert repo.gate(start).problems() == []

    def test_a_record_whose_paired_gate_lost_malware_is_refused(self, repo):
        start = repo.commit(DOCS, "the gate starts here\n", "wire the gate")
        late = repo.commit(RULE, "rule = 2\n", "a new detection change")
        repo.record(late, {**GOOD, "paired_gate": {"decision": "pass", "lost": 1}})
        assert repo.gate(start).problems() == [
            f"{late[:12]}: the paired gate did not pass with lose-0"
        ]

    def test_a_change_outside_the_detection_paths_needs_no_record(self, repo):
        start = repo.commit(DOCS, "the gate starts here\n", "wire the gate")
        repo.commit(DOCS, "more notes\n", "docs only")
        assert repo.gate(start).problems() == []


class TestAPushRecordStandsForTheCommitsItNames(WithARepo):
    """A record measured at the head of a landed push covers the detection commits it lists by full sha, and only
    those: a commit of the same push missing from the list still has no record."""

    @staticmethod
    def push(repo: Repo, head: str, covers: list[str], record: dict) -> None:
        repo.records.mkdir(parents=True, exist_ok=True)
        (repo.records / f"push-{head}.json").write_text(
            json.dumps({**record, "covers": covers}), encoding="utf-8"
        )

    def test_every_commit_the_push_record_names_passes(self, repo):
        start = repo.commit(DOCS, "the gate starts here\n", "wire the gate")
        first = repo.commit(RULE, "rule = 2\n", "a detection change")
        second = repo.commit(RULE, "rule = 3\n", "another detection change")
        self.push(repo, second, [first, second], GOOD)
        assert repo.gate(start).problems() == []

    def test_a_commit_of_the_push_missing_from_its_list_has_no_record(self, repo):
        start = repo.commit(DOCS, "the gate starts here\n", "wire the gate")
        first = repo.commit(RULE, "rule = 2\n", "a detection change")
        second = repo.commit(RULE, "rule = 3\n", "another detection change")
        self.push(repo, second, [second], GOOD)
        assert repo.gate(start).problems() == [
            f"{first[:12]}: a detection change has no ladder record"
        ]

    def test_a_short_sha_names_nothing(self, repo):
        start = repo.commit(DOCS, "the gate starts here\n", "wire the gate")
        late = repo.commit(RULE, "rule = 2\n", "a detection change")
        self.push(repo, late, [late[:12]], GOOD)
        assert repo.gate(start).problems() == [
            f"{late[:12]}: a detection change has no ladder record"
        ]

    def test_a_push_record_is_held_to_its_contents_like_any_record(self, repo):
        start = repo.commit(DOCS, "the gate starts here\n", "wire the gate")
        late = repo.commit(RULE, "rule = 2\n", "a detection change")
        self.push(repo, late, [late], {**GOOD, "paired_gate": {"decision": "pass", "lost": 1}})
        assert repo.gate(start).problems() == [
            f"{late[:12]}: the paired gate did not pass with lose-0"
        ]


class TestARecordIsHeldToTheSetsThePinnedHashesNameThem(WithARepo):
    @pytest.fixture
    def late(self, repo):
        self.start = repo.commit(DOCS, "the gate starts here\n", "wire the gate")
        return repo.commit(RULE, "rule = 2\n", "a new detection change")

    def test_a_record_made_on_the_pinned_sets_passes(self, repo, late):
        repo.record(late, WITH_SETS)
        assert repo.gate(self.start, PINNED).problems() == []

    @pytest.mark.parametrize("name", ["unseen", "benign"])
    def test_a_record_made_on_another_list_is_refused(self, repo, late, name):
        repo.record(late, {**WITH_SETS, name: {**PINNED[name], "sha256": "aa" * 32}})
        assert repo.gate(self.start, PINNED).problems() == [
            f"{late[:12]}: the record's {name} set is not the pinned one"
        ]

    @pytest.mark.parametrize("name", ["unseen", "benign"])
    def test_a_record_made_on_a_set_of_another_size_is_refused(self, repo, late, name):
        repo.record(late, {**WITH_SETS, name: {**PINNED[name], "n": PINNED[name]["n"] - 1}})
        assert repo.gate(self.start, PINNED).problems() == [
            f"{late[:12]}: the record's {name} set is not the pinned one"
        ]

    @pytest.mark.parametrize("name", ["unseen", "benign"])
    def test_a_record_that_names_no_set_is_refused(self, repo, late, name):
        record = {k: v for k, v in WITH_SETS.items() if k != name}
        repo.record(late, record)
        assert repo.gate(self.start, PINNED).problems() == [
            f"{late[:12]}: the record names no {name} set (its n and sha256)"
        ]

    def test_a_set_that_is_not_pinned_refuses_every_record(self, repo, late):
        repo.record(late, WITH_SETS)
        problems = repo.gate(self.start, {**PINNED, "benign": {"n": 2000, "sha256": ""}}).problems()
        assert problems == [f"{late[:12]}: the benign set is not pinned in ladder_gate.json"]

    def test_a_config_that_pins_no_set_at_all_refuses_every_record_too(self, repo, late):
        repo.record(late, WITH_SETS)
        assert len(repo.gate(self.start, {}).problems()) == 2

    def test_a_change_with_no_record_is_one_problem_not_three(self, repo, late):
        assert repo.gate(self.start, PINNED).problems() == [
            f"{late[:12]}: a detection change has no ladder record"
        ]


class TestGrandfatheringIsByPatchId(WithARepo):
    def test_an_old_change_cherry_picked_after_the_start_is_still_grandfathered(self, repo):
        base = repo.git("rev-parse", "HEAD")
        repo.git("checkout", "-q", "-b", "side")
        old = repo.commit(RULE, "rule = 2\n", "an old detection change on a side branch")
        repo.git("checkout", "-q", "main")
        repo.git("merge", "-q", "--no-ff", "-m", "merge the side branch", "side")
        start = repo.commit(DOCS, "the gate starts here\n", "wire the gate")
        # A second branch from before the start carries the same change, picked again after the start.
        repo.git("checkout", "-q", "-b", "again", base)
        repo.commit(
            "docs/other.md",
            "another parent\n",
            "so the pick is a new commit, not the old one again",
        )
        repo.git("cherry-pick", old)
        picked = repo.git("rev-parse", "HEAD")
        assert picked != old
        repo.git("checkout", "-q", "main")
        repo.git("merge", "-q", "--no-ff", "-X", "ours", "-m", "merge the branch again", "again")
        assert picked in repo.git("rev-list", f"{start}..HEAD").split()
        assert repo.gate(start).problems() == []

    def test_a_change_on_a_side_branch_the_merge_leaves_unchanged_is_still_checked(self, repo):
        start = repo.commit(DOCS, "the gate starts here\n", "wire the gate")
        repo.git("checkout", "-q", "-b", "side")
        tried = repo.commit(RULE, "rule = 9\n", "a detection change on a side branch")
        undone = repo.commit(RULE, "rule = 1\n", "and back again")
        repo.git("checkout", "-q", "main")
        repo.git("merge", "-q", "--no-ff", "-m", "merge the side branch", "side")
        assert sorted(repo.gate(start).problems()) == sorted(
            f"{sha[:12]}: a detection change has no ladder record" for sha in (tried, undone)
        )

    def test_a_new_change_with_an_old_date_is_not_grandfathered(self, repo, monkeypatch):
        start = repo.commit(DOCS, "the gate starts here\n", "wire the gate")
        monkeypatch.setenv("GIT_AUTHOR_DATE", "2001-01-01T00:00:00")
        monkeypatch.setenv("GIT_COMMITTER_DATE", "2001-01-01T00:00:00")
        late = repo.commit(RULE, "rule = 3\n", "a new change dated in the past")
        assert repo.gate(start).problems() == [
            f"{late[:12]}: a detection change has no ladder record"
        ]


class TestAGateThatCannotSayWhereItStartsRefuses(WithARepo):
    @pytest.mark.parametrize("start", [None, "", "HEAD", "abc123"])
    def test_no_start_or_not_a_full_sha(self, repo, start):
        with pytest.raises(GateRefused, match="names no start"):
            repo.gate(start).problems()

    def test_a_start_that_is_not_a_commit(self, repo):
        with pytest.raises(GateRefused, match="is not a commit"):
            repo.gate("f" * 40).problems()

    def test_a_start_outside_the_history_of_head(self, repo):
        repo.git("checkout", "-q", "-b", "elsewhere")
        stray = repo.commit(DOCS, "elsewhere\n", "a commit on another branch")
        repo.git("checkout", "-q", "main")
        with pytest.raises(GateRefused, match="not in the history"):
            repo.gate(stray).problems()


class TestTheGateConfig:
    def test_it_names_a_start_commit_in_this_repository(self):
        start = json.loads(CONFIG.read_text(encoding="utf-8"))["start"]
        assert isinstance(start, str) and len(start) == 40

    def test_it_pins_both_ladder_sets_and_the_unseen_one_by_the_hash_the_note_records(self):
        sets = json.loads(CONFIG.read_text(encoding="utf-8"))["sets"]
        assert set(sets) == {"unseen", "benign"}
        assert sets["unseen"] == {
            "n": 16785,
            "sha256": "de88e96cdccd7515258d117cccc2eb8e83a0890ea05bdce1a4f8b26f43b3ddef",
        }
        # The file of 2,000 rows (sha256 55f68737...8ab7) holds two ids twice; the set is pinned as the file is.
        assert sets["benign"] == {
            "n": 2000,
            "sha256": "629c14cb05f1c41e7af674c3890cd48afa439ae0e1ba643774f7c4b0544dfa75",
        }
