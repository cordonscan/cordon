"""The scan job for each CI system, written line by line with the reason for each line.

Every job does the same things, in each CI's own words, the way Cordon's own repositories run it:

1. installs the scanner from `.cordon/scanner-pin.txt`, refusing any file whose hash is not listed
   (a compromised package index cannot swap the scanner), then proves the installed files are the
   ones Cordon's release workflow signed (`verify --online`);
2. refreshes the advisory database, so the scan never runs on intel past its age limit;
3. scans the tracked tree and the whole git history (secrets removed from the tree but still in
   history), failing closed when it could not read everything, keeping an audit log;
4. on a pull request, reviews what each dependency change adds, old and new releases scanned and
   compared;
5. runs every install the project makes through Cordon's install guard, so nothing malicious lands;
6. keeps the results where that CI shows them, and runs again every night, because unchanged code
   still becomes dangerous when a new advisory or revocation lands.

Strictness is the mode. `watch` fails only on critical findings (known malware, a live secret) and
reports the rest, so nothing known to be malicious merges even on the first day; `warn` fails at the
chosen threshold without being a required check; `block` fails at it and asks for it to be required.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, ClassVar

from cordon_scanner.integrate.explained import Line

if TYPE_CHECKING:
    from cordon_scanner.integrate.installers import InstallStep


@dataclass(frozen=True, slots=True)
class JobSettings:
    mode: str = "watch"
    upload: bool = False
    default_branch: str = "main"
    steps: tuple[InstallStep, ...] = ()
    pin_path: str = ".cordon/scanner-pin.txt"
    #: The Cordon organisation id; CircleCI, Buildkite and Azure jobs must name it to upload.
    organization: str = ""
    #: Install steps load `.cordon/firewall/env.sh`, which points the package managers at the firewall.
    firewall: bool = False
    #: The severity that fails the job in warn and block mode.
    fail_on: str = "high"
    #: An organisation's mirror of PyPI to install the scanner from (air-gapped and proxied networks).
    pip_index: str = ""
    #: A carried, signed advisory bundle to sync from instead of the network; the scan runs offline.
    intel_bundle: str = ""
    #: The runner's operating system: linux, windows or macos.
    runner: str = "linux"
    #: Apply the organisation's signed policy from Cordon Cloud (`--cloud-policy`).
    cloud_policy: bool = False
    #: The GitLab stage the job runs in: `test`, or `.pre` when the pipeline declares no `test`.
    gitlab_stage: str = "test"


@dataclass(frozen=True, slots=True)
class CiFile:
    """Where a CI system's job goes and how Cordon may write it there.

    `owned`: the whole file is Cordon's (a separate workflow or pipeline file).
    `shared`: the job is appended as Cordon's block to a file the project also writes.
    `single`: the CI reads one file whose structure the job must join; Cordon writes the whole file
    when there is none, and otherwise writes the job beside it for a person to add.
    """

    path: str
    comment: str
    placement: str
    snippet_path: str = ""
    extra: tuple[str, ...] = field(default=())


class CiSteps:
    """The pieces every CI system's job is made of: the install, the scan, the review and the explanations; CiJobs puts them into each system's file."""

    MODES: ClassVar[tuple[str, ...]] = ("watch", "warn", "block")
    RUNNERS: ClassVar[tuple[str, ...]] = ("linux", "windows", "macos")
    SEVERITIES: ClassVar[tuple[str, ...]] = ("critical", "high", "medium", "low")
    GITHUB_RUNNERS: ClassVar[dict[str, str]] = {
        "linux": "ubuntu-latest",
        "windows": "windows-latest",
        "macos": "macos-latest",
    }
    AZURE_IMAGES: ClassVar[dict[str, str]] = {
        "linux": "ubuntu-latest",
        "windows": "windows-latest",
        "macos": "macOS-latest",
    }
    #: Every night at 03:17 UTC: off the hour, so it does not queue behind everyone else's jobs.
    NIGHTLY: ClassVar[str] = "17 3 * * *"
    AUDIT_LOG: ClassVar[str] = "cordon-audit.jsonl"

    INSTALL: ClassVar[str] = (
        "python -m pip install --disable-pip-version-check --quiet --require-hashes --no-deps "
        "--only-binary :all: -r {pin}"
    )
    WHY_INSTALL: ClassVar[str] = (
        "Installs the scanner from the hash pin: pip refuses any file whose sha256 is not listed, "
        "so a compromised index cannot swap it. Wheels only, so nothing is built from source."
    )
    VERIFY: ClassVar[str] = "cordon-scanner verify --online"
    WHY_VERIFY: ClassVar[str] = (
        "Proves the installed scanner is the release Cordon's own workflow built and signed: the "
        "wheel's provenance is checked against Sigstore, and every installed file against it."
    )
    GUARD: ClassVar[str] = (
        "if [ -f .cordon-guard.sha256 ]; then cordon-scanner guard verify --manifest-only; "
        "else echo 'cordon: no guard manifest; run cordon-scanner guard update and commit it'; fi"
    )
    WHY_GUARD: ClassVar[str] = (
        "Fails when a guarded file (this job, the hooks, cordon.yaml, a baseline) changed without "
        "the guard manifest changing in the same reviewed commit: weakening the setup cannot be "
        "silent."
    )
    RECORDS: ClassVar[str] = "bash .cordon/bin/reports.sh cordon-records"
    WHY_RECORDS: ClassVar[str] = (
        "On the default branch and on tags: the release's records (CycloneDX and SPDX SBOMs with "
        "vulnerabilities, AI bill of materials, inventory, dependency graph), kept for a year."
    )
    SYNC: ClassVar[str] = "cordon-scanner advisories sync"
    WHY_SYNC: ClassVar[str] = (
        "Refreshes the advisory database first: the scanner's own copy is as old as its release, "
        "and a scan on intel past its age limit is incomplete and fails. The requests name nothing "
        "in this repository."
    )
    WHY_SCAN: ClassVar[str] = (
        "Scans every tracked file and the whole git history (a secret deleted from the tree is "
        "still in history), fails closed when it could not read everything, and keeps an audit log "
        "of what it read and decided."
    )
    WHY_UPLOAD: ClassVar[str] = (
        "Sends the result to Cordon Cloud with a short-lived token made from this job's own "
        "identity; no secret is stored."
    )
    WHY_CLOUD_POLICY: ClassVar[str] = (
        "Applies the organisation's signed policy from Cordon Cloud, checked against the key in "
        "CORDON_POLICY_KEYS; without a current, verified policy the scan does not run."
    )
    WHY_REVIEW: ClassVar[str] = (
        "On a pull request: what each dependency change adds. The old and new releases are "
        "fetched, verified, scanned and compared, and a known-malicious or high-risk release fails "
        "the job."
    )
    WHY_FIREWALL_ACCESS: ClassVar[str] = (
        "The firewall client token, from this CI's secret store; it is never written to a file."
    )
    FIREWALL_ENV: ClassVar[str] = ".cordon/firewall/env.sh"
    FAILED_MARK: ClassVar[str] = ".cordon-scan-failed"
    WHY_DEFERRED: ClassVar[str] = (
        "Fails the job here if the scan or the review failed above. The installs ran first, so "
        "every install is still checked and its result is in the log."
    )

    FILES: ClassVar[dict[str, CiFile]] = {
        "github": CiFile(".github/workflows/cordon.yml", "#", "owned"),
        "gitlab": CiFile(".gitlab-ci.yml", "#", "shared"),
        "azure": CiFile(".azure-pipelines/cordon.yml", "#", "owned"),
        "bitbucket": CiFile(
            "bitbucket-pipelines.yml", "#", "single", ".cordon/ci/bitbucket-step.yml"
        ),
        "circleci": CiFile(".circleci/config.yml", "#", "single", ".cordon/ci/circleci-job.yml"),
        "buildkite": CiFile(".buildkite/cordon.yml", "#", "owned"),
        "jenkins": CiFile("Jenkinsfile.cordon", "//", "owned"),
    }

    # -- shared pieces --------------------------------------------------------------------------

    @staticmethod
    def threshold(s: JobSettings) -> str:
        """What fails the job: critical in watch mode, the chosen severity otherwise."""
        return "critical" if s.mode == "watch" else s.fail_on

    @classmethod
    def _install(cls, s: JobSettings) -> str:
        command = cls.INSTALL.format(pin=s.pin_path)
        if s.pip_index:
            command += f" --index-url {s.pip_index}"
        return command

    @classmethod
    def _sync(cls, s: JobSettings) -> str:
        if s.intel_bundle:
            return f"cordon-scanner advisories sync --bundle {s.intel_bundle}"
        return cls.SYNC

    @classmethod
    def _preparation(cls, s: JobSettings) -> list[tuple[str, str, str]]:
        """(step name, command, why): install, prove the install, refresh the intel. The proof
        needs PyPI, so an offline job relies on the hash pin alone."""
        steps = [("Install Cordon", cls._install(s), cls.WHY_INSTALL)]
        if not s.intel_bundle:
            steps.append(
                ("Prove the scanner is Cordon's signed release", cls.VERIFY, cls.WHY_VERIFY)
            )
        steps.append(("Refresh the advisory database", cls._sync(s), cls.WHY_SYNC))
        steps.append(("Check the guard manifest", cls.GUARD, cls.WHY_GUARD))
        return steps

    @classmethod
    def _scan(cls, s: JobSettings, formats: tuple[str, ...]) -> str:
        parts = [
            f"cordon-scanner scan . --tracked --history --fail-on {cls.threshold(s)} "
            f"--fail-on-incomplete --no-color --audit-log {cls.AUDIT_LOG}",
            *(f"--format {f}" for f in formats),
        ]
        if s.intel_bundle:
            parts.append("--offline")
        if s.cloud_policy:
            parts.append("--cloud-policy")
        if s.upload:
            parts.append("--upload")
        return " ".join(parts)

    @classmethod
    def _scan_why(cls, s: JobSettings) -> str:
        why = cls.WHY_SCAN + " " + cls._mode_why(s)
        if s.cloud_policy:
            why += " " + cls.WHY_CLOUD_POLICY
        if s.upload:
            why += " " + cls.WHY_UPLOAD
        return why

    @classmethod
    def _review(cls, s: JobSettings, base_variable: str, *, fetch: bool) -> str:
        """One shell line: when the variable names a base, review the dependency changes against
        it. `fetch` fetches the base branch first, for CIs that hand over a branch name."""
        branch = f"${{{base_variable}#refs/heads/}}"
        base = f"origin/{branch}" if fetch else f"${base_variable}"
        online = "" if s.intel_bundle else " --online"
        fetched = f'git fetch --no-tags origin "{branch}" && ' if fetch else ""
        return (
            f'if [ -n "${{{base_variable}:-}}" ]; then {fetched}cordon-scanner review . '
            f'--base "{base}" --format markdown --quiet{online} > cordon-review.md; fi'
        )

    @classmethod
    def _cd(cls, step: InstallStep, settings: JobSettings | None = None) -> str:
        command = step.command
        if settings is not None and settings.firewall:
            depth = 0 if step.directory == "." else step.directory.count("/") + 1
            command = f". {'../' * depth}{cls.FIREWALL_ENV} && {command}"
        if step.directory == ".":
            return command
        directory = f'"{step.directory}"' if " " in step.directory else step.directory
        return f"cd {directory} && {command}"

    @classmethod
    def _deferred(cls, s: JobSettings) -> tuple[str, str]:
        """(what follows the scan and review commands, the closing command): with install steps
        after them, a failure is recorded and the job fails at the end, after the installs ran."""
        if not s.steps:
            return "", ""
        return f" || touch {cls.FAILED_MARK}", f"test ! -f {cls.FAILED_MARK}"

    @classmethod
    def _install_why(cls, step: InstallStep) -> str:
        return f"`{step.command}` {step.why}; nothing is installed if a package is malicious."

    @staticmethod
    def _mode_why(settings: JobSettings) -> str:
        return {
            "watch": (
                "Watch mode: only a critical finding (known malware, a live secret) fails the job; "
                "everything else is reported. Raise it with `cordon-scanner integrate --mode warn "
                "--write` when the team is ready."
            ),
            "warn": (
                f"Warn mode: the job fails at {settings.fail_on} or above, but it is not a required "
                "check yet. `cordon-scanner integrate --mode block --write` requires it."
            ),
            "block": (
                f"Block mode: the job fails at {settings.fail_on} or above. Make it a required "
                "status check so a failing change cannot merge."
            ),
        }[settings.mode]

    # -- GitHub Actions -------------------------------------------------------------------------

    UPLOAD_ARTIFACT: ClassVar[str] = (
        "actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f # v6.0.0"
    )


class CiJobs(CiSteps):
    @classmethod
    def systems(cls) -> tuple[str, ...]:
        return tuple(cls.FILES)

    @classmethod
    def lines(cls, system: str, settings: JobSettings) -> list[Line]:
        if settings.mode not in cls.MODES:
            raise ValueError(f"mode is one of {', '.join(cls.MODES)}, not {settings.mode!r}")
        if settings.runner not in cls.RUNNERS:
            raise ValueError(f"runner is one of {', '.join(cls.RUNNERS)}, not {settings.runner!r}")
        if settings.fail_on not in cls.SEVERITIES:
            raise ValueError(
                f"fail_on is one of {', '.join(cls.SEVERITIES)}, not {settings.fail_on!r}"
            )
        lines: list[Line] = getattr(cls, f"_{system}")(settings)
        return lines

    @classmethod
    def _github(cls, s: JobSettings) -> list[Line]:
        return cls._github_triggers(s) + cls._github_job(s) + cls._github_steps(s)

    @classmethod
    def _github_triggers(cls, s: JobSettings) -> list[Line]:
        return [
            Line("name: cordon", "Cordon's supply-chain scan for this repository."),
            Line("on:"),
            Line(
                "  pull_request:",
                "pull_request, never pull_request_target: a fork's code must not run with this "
                "repository's token or secrets.",
            ),
            Line("  merge_group:", "And in the merge queue, so a queued change is checked too."),
            Line("  push:"),
            Line(f"    branches: [{s.default_branch}]"),
            Line(
                "  schedule:",
                "Every night: code that has not changed still becomes dangerous when a new "
                "advisory or revocation lands.",
            ),
            Line(f'    - cron: "{cls.NIGHTLY}"'),
            Line("  workflow_dispatch:"),
            Line(
                "permissions: {}",
                "No permission at all by default; the job below asks for exactly what it needs.",
            ),
            Line(
                "concurrency:",
                "A newer push to the same pull request cancels the older run.",
            ),
            Line("  group: cordon-${{ github.workflow }}-${{ github.ref }}"),
            Line("  cancel-in-progress: ${{ github.event_name == 'pull_request' }}"),
        ]

    @classmethod
    def _github_job(cls, s: JobSettings) -> list[Line]:
        lines = [
            Line("jobs:"),
            Line("  cordon:"),
            Line(
                f"    runs-on: {cls.GITHUB_RUNNERS[s.runner]}",
                ""
                if s.runner == "linux"
                else "Every step below runs in bash, which this runner has.",
            ),
            *(
                [Line("    defaults:"), Line("      run:"), Line("        shell: bash")]
                if s.runner != "linux"
                else []
            ),
            Line("    timeout-minutes: 30", "A hung scan fails instead of holding a runner."),
            Line("    permissions:", "Only what this job needs."),
            Line("      contents: read", "To check out the code."),
            Line("      security-events: write", "To publish findings to code scanning."),
        ]
        if s.upload:
            lines.append(
                Line(
                    "      id-token: write",
                    "To mint this job's identity token, exchanged for a short-lived Cordon token.",
                )
            )
        return lines

    @classmethod
    def _github_steps(cls, s: JobSettings) -> list[Line]:
        lines = [
            Line("    steps:"),
            Line(
                "      - uses: actions/checkout@08c6903cd8c0fde910a37f88322edcfb5dd907a8 # v5.0.0",
                "Every action is pinned to a commit, so a moved tag cannot change what runs.",
            ),
            Line("        with:"),
            Line("          fetch-depth: 0", "The whole history, for the history scan."),
            Line(
                "          persist-credentials: false",
                "The checkout leaves no token behind for later steps to find.",
            ),
            Line(
                "      - uses: actions/setup-python@e797f83bcb11b83ae66e0230d6156d7c80228e7c # v6.0.0"
            ),
            Line("        with:"),
            Line('          python-version: "3.12"'),
        ]
        for name, command, why in cls._preparation(s):
            lines += [Line(f"      - name: {name}", why), Line(f"        run: {command}")]
        scan = cls._scan(
            s,
            (
                "text",
                "github",
                "sarif:cordon.sarif",
                "json:cordon-result.json",
                "markdown:cordon-summary.md",
            ),
        )
        lines += [
            Line("      - name: Scan", cls._scan_why(s)),
            Line(f"        run: {scan}"),
            Line("      - name: Review the dependency changes", cls.WHY_REVIEW),
            Line("        if: ${{ !cancelled() && github.event_name == 'pull_request' }}"),
            Line(
                "        env:",
                "The base reaches the script through the environment, never pasted into it.",
            ),
            Line("          BASE: ${{ github.event.pull_request.base.sha }}"),
            Line("        run: |"),
            Line("          set -o pipefail"),
            Line(
                '          cordon-scanner review . --base "$BASE" --format markdown --quiet'
                + ("" if s.intel_bundle else " --online")
                + ' | tee cordon-review.md >> "$GITHUB_STEP_SUMMARY"',
                "The review goes to the run's summary page and is kept with the audit log; "
                "pipefail keeps its verdict as the step's result.",
            ),
        ]
        for step in s.steps:
            lines += [
                Line(
                    f"      - name: Install through Cordon ({step.tool} in {step.directory})",
                    cls._install_why(step),
                ),
                Line(
                    "        if: ${{ !cancelled() }}",
                    "Runs even when the scan found something, so every install is still checked.",
                ),
                Line(f"        run: {cls._cd(step, s)}"),
            ]
            if s.firewall:
                lines += [
                    Line("        env:"),
                    Line(
                        "          CORDON_FIREWALL_TOKEN: ${{ secrets.CORDON_FIREWALL_TOKEN }}",
                        cls.WHY_FIREWALL_ACCESS,
                    ),
                ]
        return lines + cls._github_results()

    @classmethod
    def _github_results(cls) -> list[Line]:
        """Code scanning, the summary page and the audit log, kept even when the scan fails."""
        return [
            Line(
                "      - name: Publish to code scanning",
                "Runs even when the scan fails, so findings are visible exactly when there are some.",
            ),
            Line("        if: always() && hashFiles('cordon.sarif') != ''"),
            Line(
                "        uses: github/codeql-action/upload-sarif@"
                "b1bff81932f5cdfc8695c7752dcee935dcd061c8 # v4.33.0"
            ),
            Line("        with:"),
            Line("          sarif_file: cordon.sarif"),
            Line("          category: cordon"),
            Line("      - name: Summary", "The readable report, on the run's summary page."),
            Line("        if: always() && hashFiles('cordon-summary.md') != ''"),
            Line('        run: cat cordon-summary.md >> "$GITHUB_STEP_SUMMARY"'),
            Line(
                "      - name: Keep the audit log",
                "What the scan read and decided, kept for 90 days for audit.",
            ),
            Line(f"        if: always() && hashFiles('{cls.AUDIT_LOG}') != ''"),
            Line(f"        uses: {cls.UPLOAD_ARTIFACT}"),
            Line("        with:"),
            Line("          name: cordon-audit"),
            Line("          path: |"),
            Line(f"            {cls.AUDIT_LOG}"),
            Line("            cordon-result.json"),
            Line("            cordon-review.md"),
            Line("          if-no-files-found: ignore"),
            Line("          retention-days: 90"),
            Line("      - name: Release records", cls.WHY_RECORDS),
            Line(
                "        if: ${{ !cancelled() && github.event_name != 'pull_request' && "
                "hashFiles('.cordon/bin/reports.sh') != '' }}"
            ),
            Line(f"        run: {cls.RECORDS}"),
            Line(f"      - uses: {cls.UPLOAD_ARTIFACT}"),
            Line(
                "        if: ${{ !cancelled() && hashFiles('cordon-records/sbom.cdx.json') != '' }}"
            ),
            Line("        with:"),
            Line("          name: cordon-records"),
            Line("          path: cordon-records/"),
            Line("          retention-days: 365"),
        ]

    # -- GitLab CI ------------------------------------------------------------------------------

    @classmethod
    def _gitlab(cls, s: JobSettings) -> list[Line]:
        mark, close = cls._deferred(s)
        lines = [
            Line("cordon:scan:", "Cordon's supply-chain scan, as a job in this pipeline."),
            Line(
                f"  stage: {s.gitlab_stage}",
                ""
                if s.gitlab_stage == "test"
                else "This pipeline declares no `test` stage; `.pre` runs first in every pipeline.",
            ),
            Line("  image: python:3.12-slim"),
            Line("  timeout: 30m", "A hung scan fails instead of holding a runner."),
            Line("  interruptible: true", "A newer pipeline for the same branch cancels this one."),
            Line("  variables:"),
            Line('    GIT_DEPTH: "0"', "The whole history, for the history scan."),
        ]
        if s.upload:
            lines += [
                Line(
                    "  id_tokens:",
                    "This job's own identity token, exchanged for a short-lived Cordon token.",
                ),
                Line("    CORDON_ID_TOKEN:"),
                Line("      aud: cordon"),
            ]
        lines.append(Line("  script:"))
        lines += [Line(f"    - {command}", why) for _, command, why in cls._preparation(s)]
        lines += [
            Line(
                "    - "
                + cls._scan(
                    s,
                    (
                        "text",
                        "sarif:cordon.sarif",
                        "json:cordon-result.json",
                        "junit:cordon-junit.xml",
                        "codeclimate:gl-code-quality-report.json",
                        "gitlab:gl-sast-report.json",
                    ),
                )
                + mark,
                cls._scan_why(s),
            ),
            Line(
                "    - " + cls._review(s, "CI_MERGE_REQUEST_DIFF_BASE_SHA", fetch=False) + mark,
                cls.WHY_REVIEW,
            ),
        ]
        lines += [Line(f"    - {cls._cd(step, s)}", cls._install_why(step)) for step in s.steps]
        lines.append(
            Line(
                '    - if [ "$CI_PIPELINE_SOURCE" != "merge_request_event" ] && '
                f"[ -f .cordon/bin/reports.sh ]; then {cls.RECORDS}; fi",
                cls.WHY_RECORDS,
            )
        )
        if close:
            lines.append(Line(f"    - {close}", cls.WHY_DEFERRED))
        lines += [
            Line(
                "  artifacts:",
                "Kept even when the job fails; findings show in merge requests as test results "
                "and code quality, and the audit log is kept for 90 days.",
            ),
            Line("    when: always"),
            Line("    expire_in: 90 days"),
            Line(
                "    paths: [cordon.sarif, cordon-result.json, cordon-review.md, "
                f"{cls.AUDIT_LOG}, cordon-records/]"
            ),
            Line("    reports:"),
            Line("      junit: cordon-junit.xml"),
            Line("      codequality: gl-code-quality-report.json"),
            Line("      sast: gl-sast-report.json"),
            Line("  rules:", "Merge requests, the default branch, and the nightly schedule."),
            Line('    - if: $CI_PIPELINE_SOURCE == "merge_request_event"'),
            Line("    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH"),
            Line(
                '    - if: $CI_PIPELINE_SOURCE == "schedule"',
                "Add a nightly pipeline schedule (Build, Pipeline schedules) so this runs every "
                "night: new advisories and revocations land against unchanged code.",
            ),
        ]
        return lines

    # -- Azure Pipelines ------------------------------------------------------------------------

    @classmethod
    def _azure(cls, s: JobSettings) -> list[Line]:
        return cls._azure_triggers(s) + cls._azure_steps(s)

    @classmethod
    def _azure_triggers(cls, s: JobSettings) -> list[Line]:
        return [
            Line(
                "trigger:",
                "A pipeline of its own: in Azure DevOps, add it with New pipeline, Existing YAML "
                "file, and this path.",
            ),
            Line(f"  - {s.default_branch}"),
            Line("pr:", "Runs on pull requests to any branch."),
            Line("  - '*'"),
            Line(
                "schedules:",
                "Every night: new advisories and revocations land against unchanged code.",
            ),
            Line(f'  - cron: "{cls.NIGHTLY}"'),
            Line("    displayName: nightly"),
            Line("    branches:"),
            Line(f"      include: [{s.default_branch}]"),
            Line("    always: true", "Even when nothing changed: that is the point of it."),
        ]

    @classmethod
    def _azure_steps(cls, s: JobSettings) -> list[Line]:
        mark, close = cls._deferred(s)
        lines = [
            Line("pool:"),
            Line(f"  vmImage: {cls.AZURE_IMAGES[s.runner]}"),
            Line("jobs:"),
            Line("  - job: cordon"),
            Line("    timeoutInMinutes: 30", "A hung scan fails instead of holding an agent."),
            Line("    steps:"),
            Line("      - checkout: self"),
            Line("        fetchDepth: 0", "The whole history, for the history scan."),
            Line(
                "        persistCredentials: false",
                "The checkout leaves no token behind for later steps to find.",
            ),
            Line("      - task: UsePythonVersion@0"),
            Line("        inputs:"),
            Line("          versionSpec: '3.12'"),
        ]
        for name, command, why in cls._preparation(s):
            lines += [Line(f"      - bash: {command}", why), Line(f"        displayName: {name}")]
        lines += [
            Line(
                "      - bash: "
                + cls._scan(s, ("text", "sarif:cordon.sarif", "junit:cordon-junit.xml"))
                + mark,
                cls._scan_why(s),
            ),
            Line("        displayName: Scan"),
        ]
        if s.upload:
            lines += [
                Line(
                    "        env:",
                    "The upload exchanges this run's identity token for a short-lived Cordon "
                    "token. CORDON_ID_TOKEN is the service connection's OIDC token (INTEGRATION.md "
                    "shows how to expose it); no Cordon key is stored.",
                ),
                Line("          CORDON_ID_TOKEN: $(CORDON_ID_TOKEN)"),
                Line(
                    f"          CORDON_ORGANIZATION: {s.organization}",
                    "Names the Cordon organisation this pipeline uploads to.",
                ),
            ]
        lines += [
            Line(
                "      - bash: " + cls._review(s, "CORDON_REVIEW_BRANCH", fetch=True) + mark,
                cls.WHY_REVIEW,
            ),
            Line("        displayName: Review the dependency changes"),
            Line(
                "        condition: and(succeededOrFailed(), eq(variables['Build.Reason'], 'PullRequest'))"
            ),
            Line("        env:"),
            Line("          CORDON_REVIEW_BRANCH: $(System.PullRequest.TargetBranch)"),
        ]
        for step in s.steps:
            lines += [
                Line(f"      - bash: {cls._cd(step, s)}", cls._install_why(step)),
                Line(f"        displayName: Install through Cordon ({step.tool})"),
                Line(
                    "        condition: succeededOrFailed()",
                    "Runs even when the scan found something, so every install is still checked.",
                ),
            ]
            if s.firewall:
                lines += [
                    Line("        env:"),
                    Line(
                        "          CORDON_FIREWALL_TOKEN: $(CORDON_FIREWALL_TOKEN)",
                        cls.WHY_FIREWALL_ACCESS,
                    ),
                ]
        if close:
            lines += [
                Line(f"      - bash: {close}", cls.WHY_DEFERRED),
                Line("        displayName: Fail if the scan or review failed"),
                Line("        condition: succeededOrFailed()"),
            ]
        return lines + cls._azure_results()

    @classmethod
    def _azure_results(cls) -> list[Line]:
        return [
            Line(
                "      - task: PublishTestResults@2",
                "Findings show as test results on the run, even when the scan fails.",
            ),
            Line("        condition: always()"),
            Line("        inputs:"),
            Line("          testResultsFiles: cordon-junit.xml"),
            Line(
                "      - publish: " + cls.AUDIT_LOG,
                "The audit log of what the scan read and decided, kept with the run.",
            ),
            Line("        artifact: cordon-audit"),
            Line("        condition: always()"),
        ]

    # -- the CIs whose job is a list of shell commands -------------------------------------------

    @classmethod
    def _script_lines(
        cls,
        s: JobSettings,
        indent: str,
        identity: str = "",
        review: tuple[str, bool] | None = None,
    ) -> list[Line]:
        """Preparation, scan, review and guarded installs as plain shell lines. `identity` is the
        environment the upload needs, set on the scan line itself because some CIs run every line
        in a fresh shell. `review` is (the variable naming the pull request's base, whether it is a
        branch to fetch)."""
        mark, close = cls._deferred(s)
        scan = cls._scan(s, ("text", "junit:cordon-junit.xml"))
        if s.upload and identity:
            scan = f"{identity} {scan}"
        lines = [Line(f"{indent}- {command}", why) for _, command, why in cls._preparation(s)]
        lines.append(Line(f"{indent}- {scan}{mark}", cls._scan_why(s)))
        if review is not None:
            lines.append(
                Line(
                    f"{indent}- {cls._review(s, review[0], fetch=review[1])}{mark}",
                    cls.WHY_REVIEW,
                )
            )
        lines += [Line(f"{indent}- {cls._cd(step, s)}", cls._install_why(step)) for step in s.steps]
        if close:
            lines.append(Line(f"{indent}- {close}", cls.WHY_DEFERRED))
        return lines

    @classmethod
    def _bitbucket(cls, s: JobSettings) -> list[Line]:
        def step(note: str, review: tuple[str, bool] | None) -> list[Line]:
            return [
                Line("      - step:", note),
                Line("          name: cordon"),
                Line("          max-time: 30", "A hung scan fails instead of holding a runner."),
                *(
                    [
                        Line(
                            "          oidc: true",
                            "Gives the step its identity token for the upload.",
                        )
                    ]
                    if s.upload
                    else []
                ),
                Line("          script:"),
                *cls._script_lines(s, "            ", review=review),
                Line(
                    "          artifacts:",
                    "The test results and the audit log, kept with the run.",
                ),
                Line(f"            - {cls.AUDIT_LOG}"),
                Line("            - cordon-junit.xml"),
                Line("            - cordon-review.md"),
            ]

        return [
            Line("image: python:3.12-slim"),
            Line("clone:"),
            Line("  depth: full", "The whole history, for the history scan."),
            Line("pipelines:"),
            Line("  pull-requests:"),
            Line("    '**':"),
            *step("Runs on every pull request.", ("BITBUCKET_PR_DESTINATION_BRANCH", True)),
            Line("  branches:"),
            Line(f"    {s.default_branch}:"),
            *step(
                "On the default branch, and nightly: add a schedule for this branch (Pipelines, "
                "Schedules) so new advisories are caught against unchanged code.",
                None,
            ),
        ]

    @classmethod
    def _circleci(cls, s: JobSettings) -> list[Line]:
        script = cls._script_lines(
            s,
            "            ",
            'CORDON_ID_TOKEN="$(circleci run oidc get --claims \'{\\"aud\\":\\"cordon\\"}\')" '
            f"CORDON_ORGANIZATION={s.organization}",
        )
        runs = [
            Line(line.text.replace("            - ", "      - run: ", 1), line.why)
            for line in script
        ]
        return [
            Line("version: 2.1"),
            Line("jobs:"),
            Line("  cordon:"),
            Line("    docker:"),
            Line("      - image: cimg/python:3.12"),
            Line("    steps:"),
            Line(
                "      - checkout", "CircleCI checks out the whole history, for the history scan."
            ),
            *runs,
            Line("      - store_test_results:", "Findings show as test results on the run."),
            Line("          path: cordon-junit.xml"),
            Line("      - store_artifacts:", "The audit log of what the scan read and decided."),
            Line(f"          path: {cls.AUDIT_LOG}"),
            Line("workflows:"),
            Line("  cordon:"),
            Line("    jobs: [cordon]"),
            Line(
                "  nightly:",
                "Every night on the default branch: new advisories land against unchanged code.",
            ),
            Line("    triggers:"),
            Line("      - schedule:"),
            Line(f'          cron: "{cls.NIGHTLY}"'),
            Line("          filters:"),
            Line("            branches:"),
            Line(f"              only: [{s.default_branch}]"),
            Line("    jobs: [cordon]"),
        ]

    @classmethod
    def _buildkite(cls, s: JobSettings) -> list[Line]:
        return [
            Line(
                "steps:",
                "A pipeline file of its own: add `buildkite-agent pipeline upload "
                ".buildkite/cordon.yml` as a step of the main pipeline, and a nightly schedule "
                "for it (Pipeline settings, Schedules).",
            ),
            Line("  - label: cordon"),
            Line("    timeout_in_minutes: 30", "A hung scan fails instead of holding an agent."),
            Line("    command:"),
            *cls._script_lines(
                s,
                "      ",
                'CORDON_ID_TOKEN="$(buildkite-agent oidc request-token --audience cordon)" '
                f"CORDON_ORGANIZATION={s.organization}",
                review=("BUILDKITE_PULL_REQUEST_BASE_BRANCH", True),
            ),
            Line(
                f"    artifact_paths: [cordon-junit.xml, cordon-review.md, {cls.AUDIT_LOG}]",
                "The test results, the review and the audit log, kept with the build.",
            ),
        ]

    # -- Jenkins --------------------------------------------------------------------------------

    @classmethod
    def _jenkins(cls, s: JobSettings) -> list[Line]:
        mark, close = cls._deferred(s)
        inner = "        "
        lines = [
            Line(
                "pipeline {",
                "A pipeline of its own: create a multibranch Pipeline job that reads this file "
                "(Script Path: Jenkinsfile.cordon).",
            ),
            Line("  agent { docker { image 'python:3.12-slim' } }"),
            Line(
                "  options { timeout(time: 30, unit: 'MINUTES') }",
                "A hung scan fails instead of holding an executor.",
            ),
            Line(
                "  triggers { cron('H 3 * * *') }",
                "Every night: new advisories and revocations land against unchanged code.",
            ),
            Line("  stages {"),
            Line("    stage('cordon') {"),
            Line("      steps {"),
        ]
        lines += [Line(f"{inner}sh '{command}'", why) for _, command, why in cls._preparation(s)]
        lines += [
            Line(
                f"{inner}sh '" + cls._scan(s, ("text", "junit:cordon-junit.xml")) + mark + "'",
                cls._scan_why(s),
            ),
            Line(
                f"{inner}sh '" + cls._review(s, "CHANGE_TARGET", fetch=True) + mark + "'",
                cls.WHY_REVIEW,
            ),
        ]
        wrap = s.firewall and bool(s.steps)
        if wrap:
            lines.append(
                Line(
                    f"{inner}withCredentials([string(credentialsId: 'cordon-firewall-token', "
                    "variable: 'CORDON_FIREWALL_TOKEN')]) {",
                    cls.WHY_FIREWALL_ACCESS,
                )
            )
        step_indent = inner + ("  " if wrap else "")
        lines += [
            Line(f"{step_indent}sh '{cls._cd(step, s)}'", cls._install_why(step))
            for step in s.steps
        ]
        if wrap:
            lines.append(Line(f"{inner}}}"))
        if close:
            lines.append(Line(f"{inner}sh '{close}'", cls.WHY_DEFERRED))
        lines += [
            Line("      }"),
            Line(
                "      post { always {",
                "The test results and the audit log, kept even when the scan fails.",
            ),
            Line("        junit allowEmptyResults: true, testResults: 'cordon-junit.xml'"),
            Line(
                f"        archiveArtifacts allowEmptyArchive: true, artifacts: '{cls.AUDIT_LOG}, cordon-review.md'"
            ),
            Line("      } }"),
            Line("    }"),
            Line("  }"),
            Line("}"),
        ]
        return lines


__all__ = ["CiFile", "CiJobs", "JobSettings"]
