"""The plan's own branches: an ecosystem with no files, the GitLab stage read from the existing pipeline, a whole file that
exists already, an unreadable file, and a write that fails half way."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from cordon_scanner.foundation.errors import ConfigError
from cordon_scanner.integrate.explained import Line
from cordon_scanner.integrate.managed import Change
from cordon_scanner.integrate.places import Write
from cordon_scanner.integrate.plan import Files, Plan
from cordon_scanner.integrate.project import ProjectFacts

if TYPE_CHECKING:
    from pathlib import Path

    from cordon_scanner.integrate.pin import ScannerPin


class Kit:
    @staticmethod
    def plan_in(root: Path) -> Plan:
        return Plan(root, "0.8.0")


class TestAnEcosystemTheProjectDoesNotUse:
    def test_it_is_recorded_as_skipped_with_the_reason(
        self, tmp_path: Path, current_release: ScannerPin
    ) -> None:
        plan = Plan.build(
            ProjectFacts.read(tmp_path),
            current_release,
            ci=[],
            ecosystems=["npm"],
            mode="watch",
            upload=False,
            organization="",
            force=False,
        )
        assert [(s.directory, s.reason) for s in plan.skipped] == [
            (".", "no npm files found in this project")
        ]
        assert not plan.steps


class TestTheGitlabStage:
    @pytest.mark.parametrize(
        ("pipeline", "stage"),
        [
            (None, "test"),
            ("build:\n  script: make\n", "test"),
            ("stages: [build, deploy]\n", ".pre"),
            ("stages: [build, test]\n", "test"),
            ("variables:\n  A: b\nstages:\n  - build\n  - deploy\n", ".pre"),
            ("stages:\n  - build\n  - test\n", "test"),
            ("stages: [build, deploy\n", "test"),
            ("stages:\nbuild:\n  script: make\n", "test"),
        ],
    )
    def test_the_job_runs_in_test_unless_the_pipeline_declares_stages_without_it(
        self, tmp_path: Path, pipeline: str | None, stage: str
    ) -> None:
        if pipeline is not None:
            (tmp_path / ".gitlab-ci.yml").write_text(pipeline, encoding="utf-8")
        assert Kit.plan_in(tmp_path)._gitlab_stage(".gitlab-ci.yml") == stage


class TestAWholeFileThatExists:
    @staticmethod
    def write() -> Write:
        return Write(
            "tool.json",
            "",
            (Line("{"), Line("}")),
            "a file with no comment syntax",
            whole_file_only=True,
        )

    def test_a_file_identical_to_what_would_be_written_is_unchanged(self, tmp_path: Path) -> None:
        (tmp_path / "tool.json").write_text("{\n}\n", encoding="utf-8")
        plan = Kit.plan_in(tmp_path)
        plan._add_whole(self.write())
        assert plan.changes[0].outcome.change is Change.UNCHANGED

    def test_a_file_that_differs_is_left_alone_and_reported_as_edited(self, tmp_path: Path) -> None:
        (tmp_path / "tool.json").write_text('{"mine": 1}\n', encoding="utf-8")
        plan = Kit.plan_in(tmp_path)
        plan._add_whole(self.write())
        assert plan.changes[0].outcome.change is Change.EDITED_BY_HAND
        assert plan.changes[0].outcome.text == '{"mine": 1}\n'

    def test_a_missing_file_is_created(self, tmp_path: Path) -> None:
        plan = Kit.plan_in(tmp_path)
        plan._add_whole(self.write())
        assert plan.changes[0].outcome.change is Change.CREATE


class TestFilesThatCannotBeReadOrWritten:
    def test_a_path_that_is_a_directory_is_a_named_refusal(self, tmp_path: Path) -> None:
        (tmp_path / "pipeline.yml").mkdir()
        with pytest.raises(ConfigError, match=r"cannot read pipeline\.yml"):
            Kit.plan_in(tmp_path)._read("pipeline.yml")

    def test_a_write_that_fails_leaves_no_temporary_file_and_the_error_reaches_the_caller(
        self, tmp_path: Path
    ) -> None:
        target = tmp_path / "out"
        target.mkdir()
        with pytest.raises(OSError):
            Files.write(target, "text\n")
        assert [p.name for p in tmp_path.iterdir()] == ["out"]
