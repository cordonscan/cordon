"""Every test file kept outside `tests/` runs in some workflow: a test file no job collects proves nothing, and a broken one
stays hidden. The default collection (`testpaths`) is `tests/` only, so each other folder of test files must be named on a
workflow's pytest line, run with `python -m` so the repository root is importable."""

from __future__ import annotations

import re

from support import ROOT

WORKFLOWS = ROOT / ".github" / "workflows"
#: Folders outside `tests/` that hold modules named `test_*.py` which are not tests (a source module of that name).
NOT_TESTS = {"src/cordon_scanner/analysis/shared"}
SKIP_PARTS = {".git", "node_modules", "tests", ".venv", "build", "dist"}


class Collected:
    @staticmethod
    def folders_of_test_files() -> set[str]:
        """Each folder outside `tests/` that holds a `test_*.py`, relative to the root."""
        found = set()
        for path in ROOT.rglob("test_*.py"):
            relative = path.relative_to(ROOT)
            if SKIP_PARTS & set(relative.parts[:-1]) or relative.parts[0] in {
                "tests",
                "model-server",
            }:
                continue
            found.add(relative.parent.as_posix())
        return found - NOT_TESTS

    @staticmethod
    def pytest_lines() -> list[str]:
        """Every workflow line that runs pytest through `python -m`, comments left out."""
        lines = []
        for workflow in sorted(WORKFLOWS.glob("*.yml")):
            for line in workflow.read_text(encoding="utf-8").splitlines():
                if not line.lstrip().startswith("#") and re.search(
                    r"python[0-9.]* -m pytest\b", line
                ):
                    lines.append(line)
        return lines


class TestEveryTestFileRuns:
    def test_each_folder_of_test_files_outside_tests_is_named_on_a_workflow_pytest_line(
        self,
    ) -> None:
        lines = Collected.pytest_lines()
        unrun = sorted(
            folder
            for folder in Collected.folders_of_test_files()
            if not any(re.search(rf"(?<![\w/]){re.escape(folder)}(?![\w])", line) for line in lines)
        )
        assert unrun == [], f"no workflow runs the test files in: {unrun}"

    def test_the_benchmark_code_folders_are_found_so_the_check_is_not_vacuous(self) -> None:
        assert {"bench/cdi", "bench/model"} <= Collected.folders_of_test_files()
