"""The command line's commands as a static table: which class adds each one to the parser, what it is called and what its help line says,
and which function runs it. `cordon-scanner` imports only the class of the command it was asked to run; the rest are listed in the
help from here. A test holds this table to the parser the commands build, so it cannot drift."""

from __future__ import annotations

import importlib
from collections.abc import Callable
from typing import ClassVar


class CommandTable:
    #: In the order the help lists them: (module, class, ((name, help line), ...)); the class's `add_parser` adds every name in its group.
    GROUPS: ClassVar[tuple[tuple[str, str, tuple[tuple[str, str], ...]], ...]] = (
        (
            "cordon_scanner.cli.commands.scan.command",
            "ScanCommand",
            (("scan", "scan a directory, file or archive"),),
        ),
        (
            "cordon_scanner.cli.commands.inventory",
            "InventoryCommand",
            (("inventory", "print what the repository is, and the evidence for it"),),
        ),
        (
            "cordon_scanner.cli.commands.rules",
            "RulesCommand",
            (("rules", "inspect and validate rule packs"),),
        ),
        (
            "cordon_scanner.cli.commands.guard",
            "GuardCommand",
            (("guard", "scanner self-integrity and git hook installation"),),
        ),
        (
            "cordon_scanner.cli.commands.config",
            "ConfigCommand",
            (("config", "check configuration"),),
        ),
        (
            "cordon_scanner.cli.commands.report",
            "ReportCommand",
            (("report", "re-render a saved JSON result in another format"),),
        ),
        (
            "cordon_scanner.cli.commands.baseline",
            "BaselineCommand",
            (("baseline", "record known findings so a tool can be adopted incrementally"),),
        ),
        (
            "cordon_scanner.cli.commands.bundle",
            "BundleCommand",
            (("bundle", "build and verify an offline bundle for an air-gapped install"),),
        ),
        (
            "cordon_scanner.cli.commands.policy",
            "PolicyCommand",
            (("policy", "the tenant's signed policy bundle"),),
        ),
        (
            "cordon_scanner.cli.commands.decision.decide",
            "DecideCommand",
            (("decide", "ask the decision function: JSON in, a decision out"),),
        ),
        (
            "cordon_scanner.cli.commands.decision.pr_comment",
            "PrCommentCommand",
            (
                (
                    "pr-comment",
                    "the pull-request comment for `decide --lock` output (stdin), with its REVIEW notification",
                ),
            ),
        ),
        (
            "cordon_scanner.cli.commands.advisories",
            "AdvisoriesCommand",
            (("advisories", "manage the vulnerability/malicious-package advisory database"),),
        ),
        (
            "cordon_scanner.cli.commands.account.login",
            "LoginCommand",
            (("login", "sign in to Cordon Cloud through your organisation's SSO (device flow)"),),
        ),
        (
            "cordon_scanner.cli.commands.runner",
            "RunnerCommand",
            (
                (
                    "runner",
                    "run scan jobs from Cordon Cloud inside your own network (outbound only)",
                ),
            ),
        ),
        (
            "cordon_scanner.cli.commands.agent",
            "AgentCommand",
            (
                (
                    "agent",
                    "this machine's AI agents and MCP servers, for an organisation's MDM (read-only, disclosed)",
                ),
            ),
        ),
        (
            "cordon_scanner.cli.commands.account.logout",
            "LogoutCommand",
            (("logout", "forget the stored Cordon Cloud sign-in"),),
        ),
        (
            "cordon_scanner.cli.commands.account.whoami",
            "WhoamiCommand",
            (("whoami", "show the Cordon Cloud sign-in in use"),),
        ),
        (
            "cordon_scanner.cli.commands.account.ci_run",
            "CiRunCommand",
            (("ci-run", "record what a pipeline run built and used, by hash"),),
        ),
        (
            "cordon_scanner.cli.commands.decision.gate",
            "GateCommand",
            (("gate", "decide what a change adds, and say what evidence decided each artifact"),),
        ),
        (
            "cordon_scanner.cli.commands.intel",
            "IntelCommand",
            (("intel", "the signed threat-intel feed: how current it is, and refreshing it"),),
        ),
        (
            "cordon_scanner.cli.commands.notify",
            "NotifyCommand",
            (("notify", "notification channels: send a test message to each"),),
        ),
        (
            "cordon_scanner.cli.commands.facts.command",
            "FactsCommand",
            (("facts", "scan counts queued by `scan --facts-export`: see them, release them"),),
        ),
        (
            "cordon_scanner.cli.commands.sbom",
            "SbomCommand",
            (("sbom", "generate or inspect a bill of materials for a scan target"),),
        ),
        (
            "cordon_scanner.cli.commands.integrate.command",
            "IntegrateCommand",
            (
                (
                    "integrate",
                    "set Cordon up in this project: CI job, guarded installs, explained line by line",
                ),
            ),
        ),
        (
            "cordon_scanner.cli.commands.verify_install",
            "VerifyInstallCommand",
            (("verify", "check this Cordon installation against the release that built it"),),
        ),
        (
            "cordon_scanner.cli.commands.deps",
            "DepsCommand",
            (("deps", "dependency graph and per-package findings"),),
        ),
        (
            "cordon_scanner.cli.commands.incoming",
            "IncomingCommand",
            (
                ("clone", "clone a repository, scanning it before any file is checked out"),
                ("pull", "fetch, scan what would be merged, and merge only if it passes"),
            ),
        ),
        (
            "cordon_scanner.cli.commands.install.command",
            "InstallGuardCommand",
            (
                ("npm", "run npm, scanning every package before anything is installed"),
                ("pnpm", "run pnpm, scanning every package before anything is installed"),
                ("yarn", "run yarn, scanning every package before anything is installed"),
                ("pip", "run pip, scanning every package before anything is installed"),
                ("pip3", "run pip3, scanning every package before anything is installed"),
                ("uv", "run uv, scanning every package before anything is installed"),
                ("poetry", "run poetry, scanning every package before anything is installed"),
                ("cargo", "run cargo, scanning every package before anything is installed"),
                ("go", "run go, scanning every package before anything is installed"),
                ("gem", "run gem, scanning every package before anything is installed"),
                ("bundler", "run bundler, scanning every package before anything is installed"),
                ("dotnet", "run dotnet, scanning every package before anything is installed"),
                ("dart", "run dart, scanning every package before anything is installed"),
                ("flutter", "run flutter, scanning every package before anything is installed"),
                ("conda", "run conda, scanning every package before anything is installed"),
                ("mamba", "run mamba, scanning every package before anything is installed"),
                ("composer", "run composer, scanning every package before anything is installed"),
                ("mvn", "run mvn, scanning every package before anything is installed"),
                ("terraform", "run terraform, scanning every package before anything is installed"),
                ("tofu", "run tofu, scanning every package before anything is installed"),
                ("helm", "run helm, scanning every package before anything is installed"),
                (
                    "ansible-galaxy",
                    "run ansible-galaxy, scanning every package before anything is installed",
                ),
                ("mix", "run mix, scanning every package before anything is installed"),
                ("docker", "run docker, scanning every package before anything is installed"),
                ("podman", "run podman, scanning every package before anything is installed"),
                ("code", "run code, scanning every package before anything is installed"),
                ("codium", "run codium, scanning every package before anything is installed"),
                ("cursor", "run cursor, scanning every package before anything is installed"),
                ("brew", "run brew, scanning every package before anything is installed"),
                ("bazel", "run bazel, scanning every package before anything is installed"),
                ("bazelisk", "run bazelisk, scanning every package before anything is installed"),
                ("julia", "run julia, scanning every package before anything is installed"),
                ("nix", "run nix, scanning every package before anything is installed"),
                ("swift", "run swift, scanning every package before anything is installed"),
                ("Rscript", "run Rscript, scanning every package before anything is installed"),
                ("R", "run R, scanning every package before anything is installed"),
                ("pod", "run pod, scanning every package before anything is installed"),
                ("cabal", "run cabal, scanning every package before anything is installed"),
                ("vcpkg", "run vcpkg, scanning every package before anything is installed"),
                ("gradle", "run gradle, scanning every package before anything is installed"),
                ("conan", "run conan, scanning every package before anything is installed"),
                ("opam", "run opam, scanning every package before anything is installed"),
            ),
        ),
        (
            "cordon_scanner.cli.commands.review",
            "ReviewCommand",
            (("review", "what a dependency update adds, compared with a git revision"),),
        ),
        (
            "cordon_scanner.cli.commands.suppressions",
            "SuppressCommand",
            (("suppress", "list, add and prune suppressions in the repository config"),),
        ),
        (
            "cordon_scanner.cli.commands.completion",
            "CompletionCommand",
            (("completion", "print a shell completion script"),),
        ),
    )

    #: Front ends found by entry point (`cordon_scanner.commands`), listed in the help without importing them: (name, help line).
    FRONT_ENDS: ClassVar[tuple[tuple[str, str], ...]] = (
        ("mcp", "serve Cordon to AI agents over the Model Context Protocol (stdio)"),
    )
    #: The group whose names are package managers the command line wraps; `CommandLine` hands them the rest of the line itself.
    WRAPPED: ClassVar[str] = "InstallGuardCommand"
    #: The function that runs a command, when it is not `run`.
    RUN: ClassVar[dict[str, str]] = {"clone": "run_clone", "pull": "run_pull"}
    #: Commands that need the whole parser (they print it).
    WHOLE: ClassVar[frozenset[str]] = frozenset({"help", "completion"})

    @classmethod
    def group(cls, name: str) -> tuple[str, str, tuple[tuple[str, str], ...]] | None:
        for group in cls.GROUPS:
            if any(name == listed for listed, _ in group[2]):
                return group
        return None

    @classmethod
    def names(cls) -> list[str]:
        return [name for _, _, entries in cls.GROUPS for name, _ in entries]

    @classmethod
    def handler(cls, name: str) -> Callable[..., int] | None:
        """The function that runs `name`, importing only its own module; None for a wrapped package manager or an unknown name."""
        group = cls.group(name)
        if group is None or group[1] == cls.WRAPPED:
            return None
        module, class_name, _ = group
        command = getattr(importlib.import_module(module), class_name)
        handler: Callable[..., int] = getattr(command, cls.RUN.get(name, "run"))
        return handler


__all__ = ["CommandTable"]
