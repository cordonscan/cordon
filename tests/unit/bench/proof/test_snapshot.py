"""A proof snapshot is one commit frozen offline, and each step fails on its own: the archive (never outside the folder),
the egg-info, a smoke scan by the snapshot's own scanner, its counts, and its wheel built by its own backend and checked.

The repository here is a throwaway git repository holding a stand-in scanner, so the steps run in seconds and the test
proves it is the snapshot's code that runs (the stand-in, never the scanner running the test)."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from bench.proof.snapshot import Snapshot, SnapshotError

PYPROJECT = """[project]
name = "cordon-scanner"
dynamic = ["version"]
[project.entry-points."cordon.detectors"]
a = "cordon_scanner.a:A"
[tool.cordon-build]
version-file = "src/cordon_scanner/version.py"
"""

SCANNER = """
class _Result:
    def __init__(self, n):
        self.findings = [object()] * n

class _Engine:
    detectors = [type("HookDetector", (), {"id": "HOOK.001"})()]

class Scanner:
    FINDINGS = FINDINGS_HERE

    def __init__(self, config):
        self._engine = _Engine()

    def scan(self, path):
        hooked = (path / "install.sh").read_text().startswith("curl")
        return _Result(self.FINDINGS if hooked else 0)
"""

SETTINGS = """
class Config:
    @classmethod
    def default(cls):
        return cls()

    def with_overrides(self, **kw):
        return self
"""

LOADER = """
class _Rule:
    def __init__(self, i):
        self.id = i

class _Pack:
    rules = [_Rule("R.2"), _Rule("R.1")]

class RuleLoader:
    @staticmethod
    def load_builtin():
        return [_Pack()]
"""

BACKEND = """
import zipfile
from pathlib import Path

def build_wheel(directory):
    name = "cordon_scanner-0.9.0-py3-none-any.whl"
    with zipfile.ZipFile(Path(directory) / name, "w") as wheel:
        for path in Path("src").rglob("*"):
            item = path.relative_to("src").as_posix()
            if path.is_file() and "egg-info" not in item and item not in SKIP_HERE:
                wheel.write(path, item)
    return name
"""


class Repo:
    @staticmethod
    def git(root: Path, *args: str) -> str:
        return subprocess.run(
            ["git", "-C", str(root), *args], capture_output=True, text=True, check=True
        ).stdout.strip()

    @classmethod
    def make(cls, root: Path, *, findings: int = 1, backend: bool = True, skip: str = "") -> str:
        package = root / "src" / "cordon_scanner"
        (package / "foundation" / "config").mkdir(parents=True)
        (package / "rules").mkdir()
        (root / "pyproject.toml").write_text(PYPROJECT, encoding="utf-8")
        (package / "version.py").write_text('__version__ = "0.9.0"\n', encoding="utf-8")
        (package / "__init__.py").write_text(
            SCANNER.replace("FINDINGS_HERE", str(findings)), encoding="utf-8"
        )
        for folder in (
            package / "foundation",
            package / "foundation" / "config",
            package / "rules",
        ):
            (folder / "__init__.py").touch(exist_ok=True)
        (package / "foundation" / "config" / "settings.py").write_text(SETTINGS, encoding="utf-8")
        (package / "rules" / "loader.py").write_text(LOADER, encoding="utf-8")
        (package / "rules" / "pack.yaml").write_text("rules: []\n", encoding="utf-8")
        if backend:
            (root / "scripts" / "backend").mkdir(parents=True)
            (root / "scripts" / "backend" / "cordon_build.py").write_text(
                BACKEND.replace("SKIP_HERE", repr({skip} if skip else set())), encoding="utf-8"
            )
        cls.git(root, "init", "-q")
        cls.git(root, "add", "-A")
        cls.git(
            root, "-c", "user.name=t", "-c", "user.email=t@t.invalid", "commit", "-qm", "snapshot"
        )
        return cls.git(root, "rev-parse", "HEAD")


class TestTheSnapshot:
    def test_a_commit_is_frozen_registered_smoked_and_counted_by_its_own_code(self, tmp_path):
        sha = Repo.make(tmp_path / "repo")
        out = tmp_path / "snap"
        report = Snapshot.freeze(tmp_path / "repo", sha, out)
        assert report[1] == "egg-info cordon-scanner 0.9.0 entry groups 1"
        assert "smoke findings 1" in report
        assert any(line.startswith("detectors 1 sha ") for line in report)
        assert any(line.startswith("rules 2 sha ") for line in report)
        assert (out / "src" / "cordon_scanner.egg-info" / "entry_points.txt").is_file()

    def test_a_snapshot_that_finds_nothing_on_the_planted_hook_fails(self, tmp_path):
        sha = Repo.make(tmp_path / "repo", findings=0)
        with pytest.raises(SnapshotError, match="smoke"):
            Snapshot.freeze(tmp_path / "repo", sha, tmp_path / "snap")

    def test_it_never_writes_into_a_folder_that_exists(self, tmp_path):
        sha = Repo.make(tmp_path / "repo")
        (tmp_path / "snap").mkdir()
        with pytest.raises(SnapshotError, match="exists"):
            Snapshot.freeze(tmp_path / "repo", sha, tmp_path / "snap")

    def test_an_unknown_commit_is_refused(self, tmp_path):
        Repo.make(tmp_path / "repo")
        with pytest.raises(SnapshotError, match="git archive"):
            Snapshot.archive(tmp_path / "repo", "0" * 40, tmp_path / "snap")

    def test_a_link_out_of_the_snapshot_is_refused(self, tmp_path):
        repo = tmp_path / "repo"
        Repo.make(repo)
        (repo / "escape").symlink_to("/etc/passwd")
        Repo.git(repo, "add", "-A")
        Repo.git(repo, "-c", "user.name=t", "-c", "user.email=t@t.invalid", "commit", "-qm", "link")
        with pytest.raises(SnapshotError, match="outside the snapshot"):
            Snapshot.archive(repo, Repo.git(repo, "rev-parse", "HEAD"), tmp_path / "snap")


class TestTheWheel:
    def test_the_wheel_its_own_backend_builds_holds_every_file(self, tmp_path):
        sha = Repo.make(tmp_path / "repo")
        report = Snapshot.freeze(tmp_path / "repo", sha, tmp_path / "snap", wheel=True)
        assert report[-1].startswith("wheel cordon_scanner-0.9.0-py3-none-any.whl: data files 1,")
        assert report[-1].endswith("none missing")

    def test_a_wheel_missing_a_data_file_fails(self, tmp_path):
        sha = Repo.make(tmp_path / "repo", skip="cordon_scanner/rules/pack.yaml")
        with pytest.raises(SnapshotError, match=r"missing cordon_scanner/rules/pack\.yaml"):
            Snapshot.freeze(tmp_path / "repo", sha, tmp_path / "snap", wheel=True)

    def test_a_snapshot_without_its_own_backend_says_how_to_build_it(self, tmp_path):
        sha = Repo.make(tmp_path / "repo", backend=False)
        with pytest.raises(SnapshotError, match="setuptools"):
            Snapshot.freeze(tmp_path / "repo", sha, tmp_path / "snap", wheel=True)


class TestTheCommandLine:
    def test_it_prints_its_use_on_wrong_arguments(self, capsys):
        assert Snapshot.main(["only-one"]) == 2
        assert Snapshot.main(["a", "b", "c", "--fast"]) == 2
        assert "git archive" in capsys.readouterr().out

    def test_a_failed_step_is_exit_1_and_says_which(self, tmp_path, capsys):
        sha = Repo.make(tmp_path / "repo", findings=0)
        assert Snapshot.main([str(tmp_path / "repo"), sha, str(tmp_path / "snap")]) == 1
        assert "FAILED: smoke" in capsys.readouterr().out
