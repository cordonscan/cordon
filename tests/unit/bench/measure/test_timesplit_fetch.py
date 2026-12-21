"""`timesplit fetch` on a dataset tree whose history was removed: it clones the history again beside the samples and
keeps the samples it has, then fetches only what was added after the frozen commit.

The dataset here is a local repository of inert fixture files; nothing is fetched from the network."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from support import ROOT as REPO

sys.path.insert(0, str(REPO / "bench" / "tools"))
sys.path.insert(0, str(REPO / "bench" / "suites"))
sys.path.insert(0, str(REPO / "bench"))

from timesplit import GitFailed, TimeSplit


class Dataset:
    @staticmethod
    def git(*args: str, cwd: Path) -> str:
        return subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
            cwd=cwd,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

    @classmethod
    def made(cls, root: Path) -> tuple[Path, str]:
        """A dataset with one sample at the frozen commit and one added after it; the frozen commit's id."""
        source = root / "source"
        (source / "samples" / "npm").mkdir(parents=True)
        cls.git("init", "-q", "-b", "main", cwd=source)
        cls.git("config", "uploadpack.allowFilter", "true", cwd=source)
        (source / "samples" / "npm" / "cordon-fixture-old.zip").write_bytes(b"old fixture bytes")
        cls.git("add", "-A", cwd=source)
        cls.git("commit", "-q", "-m", "frozen", cwd=source)
        frozen = cls.git("rev-parse", "HEAD", cwd=source)
        (source / "samples" / "npm" / "cordon-fixture-new.zip").write_bytes(b"new fixture bytes")
        (source / "samples" / "npm" / "notes.txt").write_bytes(b"not a sample")
        cls.git("add", "-A", cwd=source)
        cls.git("commit", "-q", "-m", "added", cwd=source)
        return source, frozen

    @staticmethod
    def tree_without_history(into: Path, source: Path) -> Path:
        """The dataset's samples at the frozen commit, with `.git` removed, as a kept tree is."""
        tree = into / "dd" / "samples" / "npm"
        tree.mkdir(parents=True)
        (tree / "cordon-fixture-old.zip").write_bytes(
            (source / "samples" / "npm" / "cordon-fixture-old.zip").read_bytes()
        )
        return into / "dd"


class TestFetchOnATreeWithoutHistory:
    def test_the_history_is_cloned_again_and_only_the_added_sample_is_fetched(
        self, tmp_path: Path
    ) -> None:
        source, frozen = Dataset.made(tmp_path)
        into = tmp_path / "f"
        dd = Dataset.tree_without_history(into, source)
        added = TimeSplit.fetch(into, source=source.as_uri(), frozen=frozen)
        assert added == ["samples/npm/cordon-fixture-new.zip"]
        assert (dd / ".git").is_dir()
        assert (
            dd / "samples" / "npm" / "cordon-fixture-new.zip"
        ).read_bytes() == b"new fixture bytes"
        assert not (dd / "samples" / "npm" / "notes.txt").exists()

    def test_the_samples_it_had_are_kept_as_they_were(self, tmp_path: Path) -> None:
        source, frozen = Dataset.made(tmp_path)
        into = tmp_path / "f"
        dd = Dataset.tree_without_history(into, source)
        kept = dd / "samples" / "npm" / "cordon-fixture-old.zip"
        before = kept.stat().st_mtime_ns
        TimeSplit.fetch(into, source=source.as_uri(), frozen=frozen)
        assert kept.read_bytes() == b"old fixture bytes" and kept.stat().st_mtime_ns == before
        assert sorted(p.name for p in into.iterdir()) == ["added.json", "dd"]

    def test_a_tree_inside_another_repository_does_not_read_that_repository(
        self, tmp_path: Path
    ) -> None:
        """With no `.git` of its own, git would walk up to an enclosing repository and diff that one."""
        source, frozen = Dataset.made(tmp_path)
        outer = tmp_path / "outer"
        outer.mkdir()
        Dataset.git("init", "-q", cwd=outer)
        into = outer / "f"
        dd = Dataset.tree_without_history(into, source)
        assert TimeSplit.fetch(into, source=source.as_uri(), frozen=frozen) == [
            "samples/npm/cordon-fixture-new.zip"
        ]
        assert Path(Dataset.git("rev-parse", "--show-toplevel", cwd=dd)).resolve() == dd.resolve()

    def test_every_git_it_runs_names_the_trees_own_repository(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Found by walking up, the repository a git child (the on-demand blob fetch at checkout) works in can be one
        the tree sits in; named, it is the tree's own."""
        source, frozen = Dataset.made(tmp_path)
        outer = tmp_path / "outer"
        outer.mkdir()
        Dataset.git("init", "-q", cwd=outer)
        into = outer / "f"
        dd = Dataset.tree_without_history(into, source)
        seen: list[tuple[str, str | None]] = []
        run = subprocess.run

        def recorded(command, *args, **kwargs):
            if command[:1] == ["git"] and kwargs.get("cwd") == dd:
                env = kwargs.get("env") or {}
                seen.append((command[3], env.get("GIT_DIR")))
            return run(command, *args, **kwargs)

        monkeypatch.setattr(subprocess, "run", recorded)
        TimeSplit.fetch(into, source=source.as_uri(), frozen=frozen)
        assert [verb for verb, _ in seen] == ["fetch", "rev-parse", "diff", "checkout"]
        assert {repository for _, repository in seen} == {str(dd / ".git")}

    def test_a_tree_that_has_its_history_is_fetched_as_before(self, tmp_path: Path) -> None:
        source, frozen = Dataset.made(tmp_path)
        into = tmp_path / "f"
        into.mkdir()
        Dataset.git(
            "clone",
            "-q",
            "--filter=blob:none",
            "--no-checkout",
            source.as_uri(),
            str(into / "dd"),
            cwd=tmp_path,
        )
        assert TimeSplit.fetch(into, source=source.as_uri(), frozen=frozen) == [
            "samples/npm/cordon-fixture-new.zip"
        ]


class TestAFailedGitCommand:
    def test_it_says_what_git_said(self, tmp_path: Path) -> None:
        """A failure names its cause: the Windows runs showed only "exit status 255"."""
        Dataset.git("init", "-q", cwd=tmp_path)
        try:
            TimeSplit.git("rev-parse", "--verify", "no-such-ref^{commit}", cwd=tmp_path)
        except subprocess.CalledProcessError as error:
            assert isinstance(error, GitFailed) and error.returncode != 0
            assert "fatal:" in str(error) and error.stderr.strip() in str(error)
        else:
            raise AssertionError("a ref that does not exist was verified")
