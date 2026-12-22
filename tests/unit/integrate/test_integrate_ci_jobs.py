"""The generated CI jobs: valid YAML, pinned, least privilege, fail closed, and in the right mode."""

from __future__ import annotations

import re

import pytest

from cordon_scanner.foundation.formats.datayaml import DataYaml
from cordon_scanner.integrate.ci import CiJobs, JobSettings
from cordon_scanner.integrate.explained import Explained
from cordon_scanner.integrate.installers import InstallStep

STEP = InstallStep("web", "npm", ("ci",), "installs exactly the lockfile")
YAML_SYSTEMS = [s for s, f in CiJobs.FILES.items() if f.comment == "#"]


class HelperRender:
    @staticmethod
    def render(system: str, **settings: object) -> str:
        base: dict[str, object] = {"steps": (STEP,), "organization": "org-1"}
        base.update(settings)
        return Explained.render(
            CiJobs.lines(system, JobSettings(**base)),  # type: ignore[arg-type]
            CiJobs.FILES[system].comment,
        )


render = HelperRender.render


class TestEverySystem:
    @pytest.mark.parametrize("system", YAML_SYSTEMS)
    @pytest.mark.parametrize("mode", CiJobs.MODES)
    @pytest.mark.parametrize("upload", [False, True])
    def test_the_job_is_yaml_the_ci_can_read(self, system: str, mode: str, upload: bool) -> None:
        document = DataYaml.load(render(system, mode=mode, upload=upload), source=system)
        assert isinstance(document, dict) and document

    @pytest.mark.parametrize("system", CiJobs.systems())
    def test_the_scanner_is_installed_by_hash_from_wheels_only(self, system: str) -> None:
        text = render(system)
        assert "--require-hashes" in text
        assert "--only-binary :all:" in text
        assert ".cordon/scanner-pin.txt" in text

    @pytest.mark.parametrize("system", CiJobs.systems())
    def test_the_scan_fails_closed(self, system: str) -> None:
        assert "--fail-on-incomplete" in render(system)

    @pytest.mark.parametrize("system", CiJobs.systems())
    def test_installs_go_through_cordon(self, system: str) -> None:
        assert "cd web && cordon-scanner npm ci" in render(system)

    @pytest.mark.parametrize("system", CiJobs.systems())
    def test_every_line_that_does_something_is_explained(self, system: str) -> None:
        lines = CiJobs.lines(system, JobSettings(steps=(STEP,), organization="org-1"))
        doing = [
            index
            for index, line in enumerate(lines)
            if "cordon-scanner" in line.text or "pip install" in line.text
        ]
        # The reason sits on the line itself or on the step's name line just above it.
        assert doing and all(lines[i].why or lines[i - 1].why for i in doing)

    @pytest.mark.parametrize("system", CiJobs.systems())
    def test_no_secret_is_written(self, system: str) -> None:
        text = render(system, upload=True)
        assert not re.search(r"(api[_-]?key|password|secret)\s*[:=]\s*\S", text, re.IGNORECASE)

    def test_an_unknown_mode_is_refused(self) -> None:
        with pytest.raises(ValueError, match="mode"):
            CiJobs.lines("github", JobSettings(mode="loud"))


class TestGitHub:
    def test_every_action_is_pinned_to_a_commit(self) -> None:
        uses = re.findall(r"uses:\s*(\S+)", render("github"))
        assert uses
        assert all(re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", ref) for ref in uses), uses

    def test_never_pull_request_target(self) -> None:
        document = DataYaml.load(render("github"))
        assert "pull_request_target" not in document[True if True in document else "on"]

    def test_least_privilege(self) -> None:
        document = DataYaml.load(render("github"))
        assert document["permissions"] == {}
        job = document["jobs"]["cordon"]
        assert job["permissions"] == {"contents": "read", "security-events": "write"}
        uploading = DataYaml.load(render("github", upload=True))["jobs"]["cordon"]
        assert uploading["permissions"]["id-token"] == "write"

    def test_the_checkout_keeps_no_token_and_has_the_whole_history(self) -> None:
        steps = DataYaml.load(render("github"))["jobs"]["cordon"]["steps"]
        assert steps[0]["with"]["persist-credentials"] is False
        assert str(steps[0]["with"]["fetch-depth"]) == "0"

    def test_no_mode_lets_a_critical_finding_through(self) -> None:
        for mode in CiJobs.MODES:
            job = DataYaml.load(render("github", mode=mode))["jobs"]["cordon"]
            assert "continue-on-error" not in job
        assert "--fail-on critical" in render("github", mode="watch")
        assert "--fail-on high" in render("github", mode="block")

    def test_it_runs_nightly_and_in_the_merge_queue(self) -> None:
        document = DataYaml.load(render("github"))
        triggers = document[True if True in document else "on"]
        assert triggers["schedule"][0]["cron"] == CiJobs.NIGHTLY
        assert "merge_group" in triggers

    def test_pull_requests_get_a_dependency_review_and_the_run_keeps_its_audit_log(self) -> None:
        steps = DataYaml.load(render("github"))["jobs"]["cordon"]["steps"]
        names = [step.get("name", "") for step in steps]
        assert "Review the dependency changes" in names
        assert "Keep the audit log" in names
        review = steps[names.index("Review the dependency changes")]
        assert "pull_request" in review["if"] and review["env"]["BASE"].startswith("${{")


class TestGitLab:
    def test_no_mode_allows_a_failure_and_the_threshold_follows_the_mode(self) -> None:
        for mode in CiJobs.MODES:
            assert "allow_failure" not in DataYaml.load(render("gitlab", mode=mode))["cordon:scan"]
        assert "--fail-on critical" in render("gitlab", mode="watch")
        assert "--fail-on high" in render("gitlab", mode="warn")

    def test_full_history_review_and_schedule(self) -> None:
        job = DataYaml.load(render("gitlab"))["cordon:scan"]
        assert str(job["variables"]["GIT_DEPTH"]) == "0"
        assert any("CI_MERGE_REQUEST_DIFF_BASE_SHA" in line for line in job["script"])
        assert any("schedule" in rule["if"] for rule in job["rules"])

    def test_the_upload_uses_the_jobs_identity_token(self) -> None:
        job = DataYaml.load(render("gitlab", upload=True))["cordon:scan"]
        assert job["id_tokens"]["CORDON_ID_TOKEN"]["aud"] == "cordon"


class TestOrganisationNamedWhereTheCiCannotProveIt:
    @pytest.mark.parametrize("system", ["azure", "circleci", "buildkite"])
    def test_the_upload_names_the_organisation(self, system: str) -> None:
        assert "CORDON_ORGANIZATION" in render(system, upload=True)


class TestInstallsRunEvenWhenTheScanFails:
    @pytest.mark.parametrize("system", ["gitlab", "bitbucket", "circleci", "buildkite", "jenkins"])
    def test_a_failing_scan_is_recorded_and_fails_the_job_after_the_installs(
        self, system: str
    ) -> None:
        text = render(system, mode="block")
        scan_at = text.index("cordon-scanner scan")
        install_at = text.index("cordon-scanner npm ci")
        final_at = text.index("test ! -f .cordon-scan-failed")
        assert "|| touch .cordon-scan-failed" in text
        assert scan_at < install_at < final_at

    def test_github_runs_the_installs_unless_cancelled(self) -> None:
        steps = DataYaml.load(render("github", mode="block"))["jobs"]["cordon"]["steps"]
        [install] = [step for step in steps if "npm ci" in str(step.get("run", ""))]
        assert install["if"] == "${{ !cancelled() }}"

    def test_azure_runs_the_installs_after_a_failure(self) -> None:
        jobs = DataYaml.load(render("azure", mode="block"))["jobs"]
        [install] = [s for s in jobs[0]["steps"] if "npm ci" in str(s.get("bash", ""))]
        assert install["condition"] == "succeededOrFailed()"

    def test_watch_mode_defers_too_so_installs_are_always_checked(self) -> None:
        assert "test ! -f .cordon-scan-failed" in render("gitlab", mode="watch")
        assert ".cordon-scan-failed" not in render("gitlab", steps=())


class TestEveryJobIsHardened:
    @pytest.mark.parametrize("system", CiJobs.systems())
    def test_the_install_is_proved_and_history_is_scanned(self, system: str) -> None:
        text = render(system)
        assert "cordon-scanner verify --online" in text
        assert "--tracked --history" in text
        assert f"--audit-log {CiJobs.AUDIT_LOG}" in text

    @pytest.mark.parametrize("system", CiJobs.systems())
    def test_offline_jobs_rely_on_the_pin_and_scan_offline(self, system: str) -> None:
        text = render(system, intel_bundle="/media/intel")
        assert "verify --online" not in text and "--offline" in text

    @pytest.mark.parametrize("system", ["github", "gitlab", "azure", "circleci", "jenkins"])
    def test_it_runs_every_night(self, system: str) -> None:
        text = render(system)
        assert CiJobs.NIGHTLY in text or "cron('H 3 * * *')" in text or "schedule" in text

    @pytest.mark.parametrize(
        "system", ["github", "gitlab", "azure", "bitbucket", "buildkite", "jenkins"]
    )
    def test_pull_requests_get_a_dependency_review(self, system: str) -> None:
        assert "cordon-scanner review" in render(system)

    def test_the_organisation_policy_applies_when_asked(self) -> None:
        assert "--cloud-policy" in render("github", cloud_policy=True, upload=True)
        assert "--cloud-policy" not in render("github")
