"""SI-R27: a recorded result is rerun from its three hashes alone (scanner commit, image digest, data manifest) and matches; any input
that cannot be had at its hash refuses the rerun before a scan runs."""

from __future__ import annotations

import json
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from support import ROOT as REPO

sys.path.insert(0, str(REPO))

from bench.cdi.reproduce import Canonical, Local, Manifests, Provenance, Refused, Reproduce

IMAGE = "sha256:" + "a" * 64
RESULT = b'{"unit":"u1","blocked":true,"rules":["R1"]}\n{"unit":"u2","blocked":false,"rules":[]}\n'


class Fake:
    """Inputs that hand back what the test planted and record what the rerun asked for."""

    def __init__(
        self,
        result: bytes = RESULT,
        images: tuple[str, ...] = (IMAGE,),
        trees: tuple[str, ...] = (),
    ) -> None:
        self.result, self.images, self.trees, self.scans = result, images, set(trees), 0

    def tree(self, scanner_sha: str, into: Path) -> Path:
        if scanner_sha not in self.trees:
            raise Refused(f"no commit {scanner_sha}")
        return into

    def image(self, image_digest: str) -> str:
        if image_digest not in self.images:
            raise Refused(f"no image {image_digest}")
        return image_digest

    def scan(self, tree: Path, image: str, manifest: Path) -> bytes:
        self.scans += 1
        return self.result


class Stored:
    """A content-addressed manifest store with one manifest, and the provenance record of a result over it."""

    @pytest.fixture
    def store(self, tmp_path: Path) -> Path:
        folder = tmp_path / "manifests"
        folder.mkdir()
        manifest = tmp_path / "m.jsonl"
        manifest.write_text('{"unit":"u1"}\n{"unit":"u2"}\n', encoding="utf-8")
        shutil.copy(manifest, folder / f"{Manifests.digest(manifest)}.jsonl")
        return folder

    @staticmethod
    def recorded(store: Path, sha: str = "c" * 40, result: bytes = RESULT) -> dict[str, object]:
        manifest = next(store.iterdir())
        return dict(vars(Reproduce.record(sha, IMAGE, manifest, result)))


class TestARecordedResultReruns(Stored):
    def test_a_result_reruns_from_its_three_hashes_and_matches(self, store: Path) -> None:
        inputs = Fake(trees=("c" * 40,))
        verdict = Reproduce.rerun(self.recorded(store), inputs, store)
        assert verdict.matched and verdict.rerun == verdict.recorded and not verdict.refused
        assert inputs.scans == 1

    def test_key_order_and_line_order_do_not_change_the_digest(self) -> None:
        shuffled = b'{"rules":[],"blocked":false,"unit":"u2"}\n\n{"rules":["R1"],"unit":"u1","blocked":true}\n'
        assert Canonical.digest(shuffled) == Canonical.digest(RESULT)

    def test_a_changed_result_is_a_mismatch_with_both_digests(self, store: Path) -> None:
        changed = RESULT.replace(b'"blocked":false', b'"blocked":true')
        verdict = Reproduce.rerun(
            self.recorded(store), Fake(result=changed, trees=("c" * 40,)), store
        )
        assert not verdict.matched and not verdict.refused
        assert verdict.recorded == Canonical.digest(RESULT) and verdict.rerun == Canonical.digest(
            changed
        )


class TestAnInputNotAtItsHashRefuses(Stored):
    def test_a_manifest_missing_from_the_store_refuses_before_any_scan(
        self, store: Path, tmp_path: Path
    ) -> None:
        record = self.recorded(store)
        empty = tmp_path / "empty"
        empty.mkdir()
        inputs = Fake(trees=("c" * 40,))
        verdict = Reproduce.rerun(record, inputs, empty)
        assert not verdict.matched and "no manifest" in verdict.refused and inputs.scans == 0

    def test_a_manifest_whose_bytes_changed_under_its_name_refuses(self, store: Path) -> None:
        record = self.recorded(store)
        kept = next(store.iterdir())
        kept.write_text('{"unit":"u1"}\n', encoding="utf-8")
        inputs = Fake(trees=("c" * 40,))
        verdict = Reproduce.rerun(record, inputs, store)
        assert "no manifest" in verdict.refused and inputs.scans == 0

    def test_an_image_not_held_at_its_digest_refuses(self, store: Path) -> None:
        inputs = Fake(images=(), trees=("c" * 40,))
        verdict = Reproduce.rerun(self.recorded(store), inputs, store)
        assert "no image" in verdict.refused and inputs.scans == 0

    def test_a_commit_not_in_the_repository_refuses(self, store: Path) -> None:
        inputs = Fake(trees=())
        verdict = Reproduce.rerun(self.recorded(store), inputs, store)
        assert "no commit" in verdict.refused and inputs.scans == 0

    @pytest.mark.parametrize(
        "field, value",
        [
            ("scanner_sha", "main"),
            ("scanner_sha", "c" * 12),
            ("image_digest", "cordon:latest"),
            ("manifest_sha256", ""),
        ],
    )
    def test_a_record_naming_a_branch_a_tag_or_a_short_hash_is_refused(
        self, store: Path, field: str, value: str
    ) -> None:
        record = self.recorded(store) | {field: value}
        with pytest.raises(Refused):
            Provenance.of(record)
        assert Reproduce.rerun(record, Fake(trees=("c" * 40,)), store).refused


class TestTheRealInputs(Stored):
    @staticmethod
    def git(repo: Path, *args: str) -> str:
        env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t.invalid", "GIT_COMMITTER_NAME": "t",
               "GIT_COMMITTER_EMAIL": "t@t.invalid", "HOME": str(repo), "PATH": "/usr/bin:/bin"}  # fmt: skip
        return subprocess.run(
            ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, env=env
        ).stdout

    @pytest.fixture
    def repo(self, tmp_path: Path) -> tuple[Path, str, str]:
        if not shutil.which("git"):
            pytest.skip("git is not installed")
        repo = tmp_path / "repo"
        repo.mkdir()
        self.git(repo, "init", "-q")
        (repo / "rule.txt").write_text("first\n", encoding="utf-8")
        self.git(repo, "add", "rule.txt")
        self.git(repo, "commit", "-q", "-m", "first")
        first = self.git(repo, "rev-parse", "HEAD").strip()
        (repo / "rule.txt").write_text("second\n", encoding="utf-8")
        self.git(repo, "commit", "-q", "-am", "second")
        second = self.git(repo, "rev-parse", "HEAD").strip()
        return repo, first, second

    def test_the_tree_is_the_recorded_commit_never_the_working_copy(
        self, repo, tmp_path: Path
    ) -> None:
        path, first, _ = repo
        (path / "rule.txt").write_text("uncommitted\n", encoding="utf-8")
        tree = Local(path, "true").tree(first, tmp_path)
        assert (tree / "rule.txt").read_text(encoding="utf-8") == "first\n"

    def test_the_command_reruns_end_to_end_and_exits_by_the_verdict(
        self, repo, store: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
    ) -> None:
        path, first, second = repo
        scan = tmp_path / "scan.py"
        scan.write_text(
            "import json, sys, pathlib\n"
            "rule = pathlib.Path(sys.argv[1], 'rule.txt').read_text().strip()\n"
            "for line in pathlib.Path(sys.argv[2]).read_text().splitlines():\n"
            "    print(json.dumps({'unit': json.loads(line)['unit'], 'rule': rule}))\n",
            encoding="utf-8",
        )
        monkeypatch.setattr(Local, "image", lambda self, digest: digest)
        # The command is a POSIX command line (it is split with shlex): a Windows path is quoted, or its
        # backslashes are read as escapes and the program is not found.
        command = shlex.join([sys.executable, "-I", str(scan)]) + " {tree} {manifest}"
        manifest = next(store.iterdir())
        expected = b'{"unit":"u1","rule":"first"}\n{"unit":"u2","rule":"first"}\n'
        record = tmp_path / "record.json"
        record.write_text(
            json.dumps(vars(Reproduce.record(first, IMAGE, manifest, expected))), encoding="utf-8"
        )
        argv = [
            "rerun",
            str(record),
            "--repo",
            str(path),
            "--manifests",
            str(store),
            "--scan-command",
            command,
        ]
        assert Reproduce.main(argv) == 0
        assert json.loads(capsys.readouterr().out)["matched"] is True
        record.write_text(
            json.dumps(vars(Reproduce.record(second, IMAGE, manifest, expected))), encoding="utf-8"
        )
        assert Reproduce.main(argv) == 1
        assert json.loads(capsys.readouterr().out)["matched"] is False
