"""INTEGRATION.md: what was set up, why, how to tighten it, how to read results and how to undo it."""

from __future__ import annotations

from typing import TYPE_CHECKING, ClassVar

if TYPE_CHECKING:
    from collections.abc import Sequence

    from cordon_scanner.integrate.ci import JobSettings
    from cordon_scanner.integrate.plan import Plan
    from cordon_scanner.integrate.project import ProjectFacts


class Guide:
    REQUIRED_CHECK: ClassVar[dict[str, str]] = {
        "github": (
            "Settings, Rules, Rulesets (or Branches, Branch protection): require the status check "
            "`cordon` on the default branch."
        ),
        "gitlab": "Settings, Merge requests: Pipelines must succeed.",
        "azure": "Repos, Branches, the default branch, Branch policies: add a Build validation for the cordon pipeline.",
        "bitbucket": "Repository settings, Merge checks: minimum successful builds.",
        "circleci": "In the code host, require the `cordon` check on the default branch.",
        "buildkite": "In the code host, require the Buildkite `cordon` step's status on the default branch.",
        "jenkins": "In the code host, require the Jenkins `cordon` job's status on the default branch.",
    }

    @classmethod
    def text(cls, plan: Plan, facts: ProjectFacts, settings: JobSettings, ci: Sequence[str]) -> str:
        sections = (
            cls._what_runs(plan, ci),
            cls._installs(plan),
            cls._strictness(settings, ci),
            cls._results_and_cloud(settings, ci),
            cls._closing(plan),
        )
        return "\n".join(line for section in sections for line in section) + "\n"

    @staticmethod
    def _what_runs(plan: Plan, ci: Sequence[str]) -> list[str]:
        out = [
            "# Cordon in this repository",
            "",
            "Cordon checks every package this project depends on, and every package it installs, for",
            "malware, leaked credentials and known vulnerabilities. This file says what was set up and",
            f"why. It was written by `cordon-scanner integrate` with scanner {plan.version}.",
            "",
            "## What runs",
            "",
        ]
        for system in ci:
            out.append(
                f"- **{system}**: a `cordon` job that installs the scanner by file hash, scans the"
            )
            out.append("  repository and fails closed when the scan could not read everything.")
        if not ci:
            out.append(
                "- No CI job was written. Run `cordon-scanner integrate ci <system>` to add one."
            )
        return out

    @staticmethod
    def _installs(plan: Plan) -> list[str]:
        out = ["", "## Installs go through Cordon", ""]
        if plan.steps:
            out.append(
                "The job also runs each install through Cordon's install guard, which resolves without"
            )
            out.append(
                "running anything, scans every package, and installs nothing if one is malicious:"
            )
            out.append("")
            out += [f"- `{s.directory}`: `{s.command}` ({s.why})" for s in plan.steps]
        else:
            out.append(
                "No lockfile was found that Cordon can install from; the scan still reads every manifest."
            )
        if plan.skipped:
            out += ["", "Not installed through Cordon, and why:", ""]
            out += [f"- `{s.directory}`: {s.reason}" for s in plan.skipped]
        return [
            *out,
            "",
            "On a developer machine the same guard runs every install: `cordon-scanner npm ci`,",
            "`cordon-scanner pip install` and the rest check every package first, and from scanner",
            "0.8.0 `cordon-scanner guard shims` puts wrappers first on PATH so a plain `npm install`",
            "goes through Cordon too. `cordon-scanner guard install` adds git hooks that scan what is",
            "committed and pushed.",
        ]

    @classmethod
    def _strictness(cls, settings: JobSettings, ci: Sequence[str]) -> list[str]:
        out = [
            "",
            "## How strict it is",
            "",
            f"The jobs start in **{settings.mode}** mode.",
            "",
            "| Mode | What happens on a finding | Change to it with |",
            "|---|---|---|",
            "| watch | Only a critical finding (known malware, a live secret) fails the job; the rest is reported | `cordon-scanner integrate --mode watch --write` |",
            "| warn | The job fails at the threshold (`--fail-on`, high by default); it is not a required check | `cordon-scanner integrate --mode warn --write` |",
            "| block | The job fails at the threshold and is a required check | `cordon-scanner integrate --mode block --write` |",
            "",
            "No mode lets known malware through: watch is a safe start, not an off switch.",
            "",
            "Block mode needs the check to be required in the code host:",
            "",
        ]
        out += [f"- {system}: {cls.REQUIRED_CHECK[system]}" for system in ci]
        return out

    @staticmethod
    def _results_and_cloud(settings: JobSettings, ci: Sequence[str]) -> list[str]:
        out = [
            "",
            "## Reading the results",
            "",
            "- The job log lists each finding with its severity, rule and location.",
            "- On a pull request, the dependency review says what each dependency change adds:",
            "  the old and new releases are fetched, verified, scanned and compared.",
            "- Every run keeps an audit log (`cordon-audit.jsonl`) of what the scan read and decided.",
            "- The job runs every night as well, because new advisories and revocations land against",
            "  unchanged code. On GitLab, Bitbucket and Buildkite, add the schedule in the CI's settings.",
            "- Before it scans, the job proves the installed scanner is Cordon's signed release",
            "  (`cordon-scanner verify --online`), and it reads the whole git history for secrets.",
            "- GitHub shows them in code scanning and on the pull request; GitLab in the merge request's",
            "  test and code-quality reports; the other systems as test results on the run.",
            "- `cordon-scanner rules show <RULE_ID>` says what a rule looks for and how to fix it.",
            "",
            "## Cordon Cloud",
            "",
        ]
        if settings.upload:
            out += [
                "Results go to Cordon Cloud. No Cordon secret is stored: each job exchanges its own",
                "short-lived identity token for a short-lived Cordon token that can only upload.",
            ]
            if "azure" in ci:
                out += [
                    "",
                    "Azure: expose the service connection's OIDC token to the pipeline as `CORDON_ID_TOKEN`",
                    "(an AzureCLI@2 task with `addSpnToEnvironment: true` sets `idToken`; map it to",
                    "`CORDON_ID_TOKEN`), and trust that service connection in Cordon under Settings, CI.",
                ]
        else:
            out.append(
                "Results stay in the pipeline. Rerun with `--upload` to send them to Cordon Cloud."
            )
        if settings.firewall:
            out += [
                "",
                "## The package firewall",
                "",
                "Installs fetch only through the organisation's Cordon firewall, which refuses",
                "malicious packages, internal-name shadows and organisation blocks before they download.",
                "`.cordon/firewall/env.sh` points each package manager at it; the jobs load it before",
                "every install. The client token is never in a file: create a secret named",
                "`CORDON_FIREWALL_TOKEN` in the CI (Jenkins: a secret-text credential with the id",
                "`cordon-firewall-token`), and on a developer machine export it before",
                "`. .cordon/firewall/env.sh`.",
            ]
        return out

    @classmethod
    def _closing(cls, plan: Plan) -> list[str]:
        out: list[str] = []
        if plan.notes:
            out += ["", "## Notes", ""]
            out += [f"- {line}" for line in plan.notes]
        if plan.manual:
            out += ["", "## Steps to do by hand", ""]
            out += [f"- {line}" for line in plan.manual]
        out += [
            "",
            "## Keeping it current and undoing it",
            "",
            "- Everything Cordon wrote sits between `cordon:begin` and `cordon:end` markers. A rerun",
            "  changes only those blocks; an edit inside one is reported, not overwritten.",
            "- `cordon-scanner integrate --pin-file <requirements.txt>` moves every job to a newer",
            "  scanner release.",
            "- `cordon-scanner integrate remove` takes every block out and restores each file exactly",
            "  as it was; files Cordon created are deleted.",
            "- Suggested CODEOWNERS line, so changes to this setup need the security team's review:",
            "",
            "  ```",
            "  /.cordon/ /INTEGRATION.md "
            + " ".join(f"/{path}" for path in cls._owned_paths(plan))
            + " @your-org/security",
            "  ```",
        ]
        return out

    @staticmethod
    def _owned_paths(plan: Plan) -> list[str]:
        return [
            c.path
            for c in plan.changes
            if not c.path.startswith(".cordon/") and c.path != "INTEGRATION.md"
        ]


__all__ = ["Guide"]
