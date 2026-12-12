"""BP-2-2: the JetBrains plugin's Kotlin tests and the Plugin Verifier run in the test workflow, not only on release day.

The job builds `editors/jetbrains` with the plugin's own pinned Dockerfile (`gradle test buildPlugin verifyPlugin`), on every change to the
plugin and on a manual dispatch, and it holds no secret and publishes nothing."""

from __future__ import annotations

import re

from support import ROOT

TESTS_LINUX = ROOT / ".github" / "workflows" / "tests-linux.yml"
DOCKERFILE = ROOT / "editors" / "jetbrains" / "Dockerfile"


class Workflow:
    @staticmethod
    def text() -> str:
        return TESTS_LINUX.read_text(encoding="utf-8")

    @classmethod
    def job(cls) -> str:
        """The `jetbrains-plugin` job's own text, up to the next job."""
        body = cls.text().split("\n  jetbrains-plugin:\n", 1)[1].split("\n  coverage:\n", 1)[0]
        return "\n".join(line for line in body.splitlines() if not line.lstrip().startswith("#"))

    @classmethod
    def triggers(cls) -> str:
        return cls.text().split("\njobs:\n", 1)[0]


class TestTheJob:
    def test_it_builds_the_plugin_with_its_own_dockerfile_and_needs_a_built_zip(self) -> None:
        job = Workflow.job()
        assert "docker build -f editors/jetbrains/Dockerfile -o out editors/jetbrains" in job
        assert 'test -n "$(ls out/*.zip)"' in job

    def test_the_dockerfile_runs_the_plugins_tests_and_the_verifier_on_a_pinned_image(self) -> None:
        dockerfile = DOCKERFILE.read_text(encoding="utf-8")
        assert re.search(
            r"^FROM gradle:\S+@sha256:[0-9a-f]{64} AS build$", dockerfile, re.MULTILINE
        )
        assert "gradle --no-daemon -q test buildPlugin verifyPlugin" in dockerfile

    def test_it_holds_no_secret_and_no_write_permission_and_publishes_nothing(self) -> None:
        job = Workflow.job()
        assert "secrets." not in job and "token" not in job.lower()
        assert "contents: read" in job
        assert not re.search(r"(?m)^\s*(contents|id-token|attestations|packages): write", job)
        assert "publish" not in job.lower()
        assert "gh release" not in job and "upload-artifact" not in job

    def test_its_checkout_keeps_no_credentials(self) -> None:
        assert "persist-credentials: false" in Workflow.job()

    def test_its_actions_are_pinned_by_commit(self) -> None:
        uses = re.findall(r"uses:\s*(\S+)", Workflow.job())
        assert uses and all(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", name) for name in uses)


class TestWhenItRuns:
    def test_it_runs_on_a_manual_dispatch(self) -> None:
        assert re.search(r"(?m)^  workflow_dispatch:", Workflow.triggers())

    def test_a_change_to_the_plugin_runs_the_workflow(self) -> None:
        assert '- "editors/jetbrains/**"' in Workflow.triggers()

    def test_the_job_is_not_held_back_by_a_release_condition(self) -> None:
        assert "refs/tags" not in Workflow.job() and "needs:" not in Workflow.job()
