"""`integrate check` on each piece it reads, and the command's own paths: what the targets name and refuse, the profile (a file, or the
organisation's from Cordon Cloud), the pin (the file, the packaged one, pypi.org), `remove`, a rollout of many repositories and the
pull request from one checkout."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import cordon_scanner.version
from cordon_scanner.cli.commands.integrate.command import IntegrateCommand
from cordon_scanner.cli.main import CommandLine
from cordon_scanner.cloud import CloudError
from cordon_scanner.foundation.errors import ConfigError, ExitCode
from cordon_scanner.integrate.check import Checks
from cordon_scanner.integrate.codehost import CodeHost
from cordon_scanner.integrate.managed import ManagedBlock
from cordon_scanner.integrate.pin import ScannerPin
from cordon_scanner.integrate.plan import Plan
from cordon_scanner.integrate.profile import Profile, Profiles
from cordon_scanner.integrate.project import ProjectFacts
from cordon_scanner.integrate.rollout import Rollout


class Kit:
    @staticmethod
    def project(root: Path) -> Path:
        (root / "package.json").write_text('{"name": "web"}\n', encoding="utf-8")
        (root / "package-lock.json").write_text('{"lockfileVersion": 3}\n', encoding="utf-8")
        (root / ".github" / "workflows").mkdir(parents=True)
        return root

    @staticmethod
    def run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str]:
        code = CommandLine.run(["integrate", *argv])
        return code, capsys.readouterr().out

    @staticmethod
    def facts(root: Path) -> ProjectFacts:
        return ProjectFacts.read(root, frozenset())

    @staticmethod
    def block(path: Path, comment: str, body: str, *, digest: str | None = None) -> None:
        wrapped = ManagedBlock(comment).wrap(body, "0.8.0")
        if digest is not None:
            found = ManagedBlock(comment).find(wrapped)
            assert found is not None
            wrapped = wrapped.replace(found.digest, digest)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(wrapped, encoding="utf-8")


class TestTheChecks:
    def test_a_missing_or_unreadable_pin_fails_with_the_command_that_fixes_it(
        self, tmp_path: Path
    ) -> None:
        assert Checks._pin(tmp_path).ok is False
        (tmp_path / ".cordon").mkdir()
        (tmp_path / ".cordon" / "scanner-pin.txt").write_text("not a pin\n", encoding="utf-8")
        result = Checks._pin(tmp_path)
        assert not result.ok
        assert result.fix == "rerun `cordon-scanner integrate --write`"

    def test_a_pin_for_another_release_says_which_one_this_machine_runs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (tmp_path / ".cordon").mkdir()
        (tmp_path / ".cordon" / "scanner-pin.txt").write_text(
            ScannerPin("0.8.0", ("a" * 64,)).requirements(), encoding="utf-8"
        )
        monkeypatch.setattr("cordon_scanner.integrate.check.__version__", "0.9.0")
        result = Checks._pin(tmp_path)
        assert result.ok
        assert "this machine runs 0.9.0" in result.detail

    def test_blocks_are_intact_edited_or_not_valid_yaml_and_files_without_one_are_left_alone(
        self, tmp_path: Path
    ) -> None:
        Kit.block(tmp_path / "good.yml", "#", "a: 1\n")
        Kit.block(tmp_path / "edited.yml", "#", "a: 1\n", digest="0" * 16)
        Kit.block(tmp_path / "bad.yml", "#", "a: [1\n")
        Kit.block(tmp_path / "plain.txt", "#", "text\n")
        (tmp_path / "none.yml").write_text("a: 1\n", encoding="utf-8")
        managed = [
            (n, "#")
            for n in ("good.yml", "edited.yml", "bad.yml", "plain.txt", "none.yml", "absent.yml")
        ]
        by_path = {r.name: r for r in Checks._blocks(tmp_path, managed)}
        assert sorted(by_path) == ["bad.yml", "edited.yml", "good.yml", "plain.txt"]
        assert by_path["good.yml"].ok and by_path["plain.txt"].ok
        assert not by_path["edited.yml"].ok
        assert "edited by hand" in by_path["edited.yml"].detail
        assert by_path["bad.yml"].detail.startswith("not valid YAML")

    def test_the_commit_hooks_are_checked_only_where_the_project_asks_for_them(
        self, tmp_path: Path
    ) -> None:
        assert Checks._hooks(tmp_path) == []
        (tmp_path / ".pre-commit-config.yaml").write_text(
            "entry: cordon-scanner scan --staged\n", encoding="utf-8"
        )
        missing = Checks._hooks(tmp_path)
        assert [r.ok for r in missing] == [False]
        assert "pre-commit, pre-push" in missing[0].detail
        hooks = tmp_path / ".git" / "hooks"
        hooks.mkdir(parents=True)
        (hooks / "pre-commit").write_text("# pre-commit\n", encoding="utf-8")
        (hooks / "pre-push").write_text("# nothing\n", encoding="utf-8")
        assert "pre-push" in Checks._hooks(tmp_path)[0].detail
        (hooks / "pre-push").write_text("# pre-commit\n", encoding="utf-8")
        assert [r.ok for r in Checks._hooks(tmp_path)] == [True]

    def test_an_agent_that_asks_cordon_first_is_reported(self, tmp_path: Path) -> None:
        (tmp_path / ".claude").mkdir()
        (tmp_path / ".claude" / "settings.json").write_text(
            '{"hook": "cordon-scanner agent hook"}', encoding="utf-8"
        )
        (tmp_path / ".cursor").mkdir()
        (tmp_path / ".cursor" / "hooks.json").write_text("{}", encoding="utf-8")
        assert [r.name for r in Checks._agents(tmp_path)] == [".claude/settings.json"]

    def test_the_firewall_needs_its_token_and_with_online_each_address_answering(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert Checks._firewall(tmp_path, online=True) == []
        env = tmp_path / ".cordon" / "firewall" / "env.sh"
        env.parent.mkdir(parents=True)
        env.write_text("export X=https://u:$T@fw.example.com:8443/simple/\n", encoding="utf-8")
        monkeypatch.delenv("CORDON_FIREWALL_TOKEN", raising=False)
        offline = Checks._firewall(tmp_path, online=False)
        assert [(r.name, r.ok) for r in offline] == [("firewall token", False)]
        assert "export CORDON_FIREWALL_TOKEN" in offline[0].fix
        monkeypatch.setenv("CORDON_FIREWALL_TOKEN", "x")
        asked: list[str] = []

        def status(host: str) -> tuple[bool, str]:
            asked.append(host)
            return host.startswith("fw"), "answered" if host.startswith("fw") else "no answer"

        monkeypatch.setattr("cordon_scanner.integrate.reachability.Reachability.status", status)
        online = Checks._firewall(tmp_path, online=True)
        assert asked == ["fw.example.com:8443"]
        assert [(r.name, r.ok) for r in online] == [
            ("firewall token", True),
            ("firewall fw.example.com:8443", True),
        ]
        monkeypatch.setattr(
            "cordon_scanner.integrate.reachability.Reachability.status",
            lambda host: (False, "down"),
        )
        assert "check the address" in Checks._firewall(tmp_path, online=True)[1].fix


class TestTheCheckCommand:
    def test_nothing_set_up_is_a_finding_with_the_way_to_set_it_up(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(Checks, "run", classmethod(lambda cls, root, managed, online=False: []))
        code, out = Kit.run(capsys, "check", "--path", str(tmp_path))
        assert code == ExitCode.FINDINGS
        assert "run `cordon-scanner integrate`" in out

    def test_each_result_is_printed_and_a_failure_with_its_fix_fails_the_run(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.integrate.check import Result

        results = [
            Result("a", True, "fine"),
            Result("b", False, "broken", "do this"),
            Result("c", False, "worse"),
        ]
        monkeypatch.setattr(
            Checks, "run", classmethod(lambda cls, root, managed, online=False: results)
        )
        code, out = Kit.run(capsys, "check", "--path", str(tmp_path))
        assert code == ExitCode.FINDINGS
        assert "  ok    a: fine" in out
        assert "  FAIL  b: broken\n        fix: do this" in out
        assert "worse\n" in out
        monkeypatch.setattr(
            Checks, "run", classmethod(lambda cls, root, managed, online=False: results[:1])
        )
        assert Kit.run(capsys, "check", "--path", str(tmp_path))[0] == ExitCode.CLEAN


class TestRemove:
    def test_without_write_it_lists_what_it_would_take_out_and_with_write_it_does(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        root = Kit.project(tmp_path)
        assert Kit.run(capsys, "remove", "--path", str(root))[1].startswith(
            "  nothing of Cordon's to remove"
        )
        assert (
            Kit.run(capsys, "ci", "github", "--path", str(root), "--write", "--no-network")[0]
            == ExitCode.CLEAN
        )
        code, out = Kit.run(capsys, "remove", "--path", str(root))
        assert code == ExitCode.CLEAN
        assert "would remove Cordon's block from .github/workflows/" in out
        assert "Nothing written. --write removes it." in out
        code, out = Kit.run(capsys, "remove", "--path", str(root), "--write")
        assert code == ExitCode.CLEAN
        assert "deleted .github/workflows/" in out
        assert "nothing of Cordon's to remove" in Kit.run(capsys, "remove", "--path", str(root))[1]


class TestTheTargets:
    def test_a_directory_that_is_not_one_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(ConfigError, match="is not a directory"):
            IntegrateCommand.run(SimpleNamespace(path=str(tmp_path / "nope"), targets=[]))

    @pytest.mark.parametrize(
        "words",
        [["ci"], ["ci", "nowhere"], ["agent"], ["deploy", "nowhere"], ["frobnicate"]],
    )
    def test_a_word_that_takes_an_argument_or_names_nothing_is_refused(
        self, tmp_path: Path, words: list[str]
    ) -> None:
        with pytest.raises(ConfigError):
            IntegrateCommand.targets(words, Kit.facts(Kit.project(tmp_path)))

    def test_each_word_selects_its_piece_and_those_that_join_the_projects_own_ci_take_it(
        self, tmp_path: Path
    ) -> None:
        from cordon_scanner.integrate.places import Agents, Deploy

        (tmp_path / ".gitlab-ci.yml").write_text("stages: [test]\n", encoding="utf-8")
        facts = Kit.facts(Kit.project(tmp_path))
        agent, kind = Agents.names()[0], Deploy.KINDS[0]
        words = [
            "hooks",
            "agent",
            agent,
            "firewall",
            "deploy",
            kind,
            "org",
            "docker",
            "cloud",
            "config",
            "ci",
            "github",
            "gitlab",
        ]
        chosen = IntegrateCommand.targets(words, facts)
        assert (
            chosen.hooks
            and chosen.firewall
            and chosen.organisation
            and chosen.build_files
            and chosen.cloud
            and chosen.config
        )
        assert chosen.agents == [agent] and chosen.deploy == [kind]
        assert chosen.ci == ["github", "gitlab"]
        assert chosen.ecosystems == list(facts.ecosystems)
        assert IntegrateCommand.targets(["firewall"], facts).ci == list(facts.ci_systems)

    def test_naming_everything_adds_the_agent_the_project_already_has(self, tmp_path: Path) -> None:
        root = Kit.project(tmp_path)
        (root / "CLAUDE.md").write_text("notes\n", encoding="utf-8")
        assert IntegrateCommand.targets([], Kit.facts(root)).agents == ["claude-code"]

    def test_a_language_the_project_has_no_files_for_and_a_project_with_no_ci_are_refused(
        self, tmp_path: Path
    ) -> None:
        root = Kit.project(tmp_path)
        with pytest.raises(ConfigError, match="none of the named languages"):
            IntegrateCommand.targets(["php"], Kit.facts(root))
        (root / ".github" / "workflows").rmdir()
        (root / ".github").rmdir()
        with pytest.raises(ConfigError, match="no CI system found"):
            IntegrateCommand.targets(["javascript"], Kit.facts(root))

    def test_the_places_each_target_adds_are_built_from_the_project(self, tmp_path: Path) -> None:
        from cordon_scanner.integrate.places import Agents, Deploy

        root = Kit.project(tmp_path)
        facts = Kit.facts(root)
        chosen = IntegrateCommand.targets(
            [
                "hooks",
                "agent",
                Agents.names()[0],
                "firewall",
                "deploy",
                Deploy.KINDS[0],
                "org",
                "docker",
                "config",
                "ci",
                "github",
            ],
            facts,
        )
        placement = IntegrateCommand.places(root, facts, chosen, "https://fw.example.com", "0.8.0")
        assert placement.writes


class TestTheProfile:
    ARGS = SimpleNamespace(profile=None)

    def test_no_profile_is_none_and_one_that_cannot_be_read_is_named(self, tmp_path: Path) -> None:
        assert IntegrateCommand._profile(SimpleNamespace(profile=None)) is None
        with pytest.raises(ConfigError, match="cannot read the profile"):
            IntegrateCommand._profile(SimpleNamespace(profile=str(tmp_path / "missing.json")))

    def test_a_profile_file_is_verified_against_the_policy_keys(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (tmp_path / "p.json").write_text("{}", encoding="utf-8")
        seen: list[Any] = []
        monkeypatch.setenv("CORDON_POLICY_KEYS", "k")
        monkeypatch.setattr(Profiles, "keys", staticmethod(lambda text: {"id": text}))
        monkeypatch.setattr(
            Profiles,
            "verify",
            staticmethod(lambda document, keys, **kw: seen.append((document, keys, kw)) or "ok"),
        )
        assert IntegrateCommand._profile(SimpleNamespace(profile=str(tmp_path / "p.json"))) == "ok"
        assert seen == [(b"{}", {"id": "k"}, {})]

    def test_the_organisations_profile_is_fetched_with_the_logged_in_identity(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        credentials = SimpleNamespace(
            url="https://cloud.example.com",
            access_token="tok",
            keys_from_customer=True,
            policy_keys={"c": "key"},
            org="acme",
        )
        asked: list[Any] = []
        verified: list[Any] = []
        monkeypatch.delenv("CORDON_POLICY_KEYS", raising=False)
        monkeypatch.setattr(
            "cordon_scanner.cloud.auth.CloudAuth.current", classmethod(lambda cls: credentials)
        )

        def request(method: str, url: str, token: str) -> Any:
            asked.append((method, url, token))
            return SimpleNamespace(body={"organisation": "acme"})

        monkeypatch.setattr(
            "cordon_scanner.cloud.transport.CloudTransport.request", staticmethod(request)
        )
        monkeypatch.setattr(
            Profiles,
            "verify",
            staticmethod(
                lambda document, keys, **kw: (
                    verified.append((json.loads(document), keys, kw)) or "ok"
                )
            ),
        )
        assert IntegrateCommand._profile(SimpleNamespace(profile="org")) == "ok"
        assert asked == [("GET", "https://cloud.example.com/v1/integrate/profile", "tok")]
        assert verified == [({"organisation": "acme"}, {"c": "key"}, {"organisation": "acme"})]

    def test_a_cloud_that_cannot_be_asked_is_a_named_refusal(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def refuse(cls: Any) -> Any:
            raise CloudError("not logged in")

        monkeypatch.setattr("cordon_scanner.cloud.auth.CloudAuth.current", classmethod(refuse))
        with pytest.raises(
            ConfigError, match=r"cannot fetch the organisation profile: .*not logged in"
        ):
            IntegrateCommand._profile(SimpleNamespace(profile="org"))

    def test_a_profile_that_names_ci_and_places_is_what_an_empty_request_means(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        root = Kit.project(tmp_path)
        profile = Profile("acme", mode="warn", ci=("github",), places=("hooks",), runner="linux")
        monkeypatch.setattr(Profiles, "verify", staticmethod(lambda document, keys, **kw: profile))
        (root / "p.json").write_text("{}", encoding="utf-8")
        code, out = Kit.run(
            capsys,
            "--path",
            str(root),
            "--profile",
            str(root / "p.json"),
            "--no-network",
            "--format",
            "json",
        )
        assert code == ExitCode.CLEAN
        assert json.loads(out)


class TestThePin:
    def test_a_pin_file_wins_and_the_packaged_pin_is_used_when_it_is_this_release_or_the_network_is_off(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pin = ScannerPin("0.7.0", ("a" * 64,))
        (tmp_path / "pin.txt").write_text(pin.requirements(), encoding="utf-8")
        assert IntegrateCommand._pin(
            SimpleNamespace(pin_file=str(tmp_path / "pin.txt"), no_network=False)
        ) == (pin, "")
        monkeypatch.setattr(ScannerPin, "packaged", classmethod(lambda cls: pin))
        monkeypatch.setattr(cordon_scanner.version, "__version__", "0.9.0")
        assert IntegrateCommand._pin(SimpleNamespace(pin_file=None, no_network=True)) == (pin, "")
        monkeypatch.setattr(cordon_scanner.version, "__version__", "0.7.0")
        assert IntegrateCommand._pin(SimpleNamespace(pin_file=None, no_network=False)) == (pin, "")

    def test_an_older_packaged_pin_is_replaced_by_the_one_pypi_lists_and_when_pypi_cannot_be_read_it_says_so(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        old, new = ScannerPin("0.7.0", ("a" * 64,)), ScannerPin("0.9.0", ("b" * 64,))
        monkeypatch.setattr(ScannerPin, "packaged", classmethod(lambda cls: old))
        monkeypatch.setattr(cordon_scanner.version, "__version__", "0.9.0")
        monkeypatch.setattr(ScannerPin, "from_pypi", classmethod(lambda cls, version: new))
        got, note = IntegrateCommand._pin(SimpleNamespace(pin_file=None, no_network=False))
        assert got == new
        assert "read from pypi.org" in note

        def down(cls: Any, version: str) -> Any:
            raise ConfigError("no route")

        monkeypatch.setattr(ScannerPin, "from_pypi", classmethod(down))
        got, note = IntegrateCommand._pin(SimpleNamespace(pin_file=None, no_network=False))
        assert got == old
        assert "the jobs pin 0.7.0" in note


class TestTheRollouts:
    def test_one_checkout_is_opened_as_a_pull_request_and_the_outcome_printed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        root = Kit.project(tmp_path)
        monkeypatch.setattr(
            Rollout,
            "open_here",
            lambda self, path: SimpleNamespace(result="opened", detail="https://x/pull/1"),
        )
        code, out = Kit.run(
            capsys, "ci", "github", "--path", str(root), "--open-pr", "--no-network"
        )
        assert code == ExitCode.CLEAN
        assert "opened: https://x/pull/1" in out

    @pytest.mark.parametrize(
        ("spec", "repositories", "kind"),
        [
            ("org:acme", ["acme/a"], "github"),
            ("group:team", ["team/a"], "gitlab"),
            ("x/a, x/b,", ["x/a", "x/b"], "github"),
        ],
    )
    def test_many_repositories_are_named_by_an_organisation_a_group_or_a_list(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        spec: str,
        repositories: list[str],
        kind: str,
    ) -> None:
        root = Kit.project(tmp_path)
        remotes: list[Any] = []

        class Host:
            def repositories(self, owner: str) -> list[str]:
                return repositories

        monkeypatch.setattr(
            CodeHost,
            "for_remote",
            classmethod(lambda cls, remote: remotes.append(remote) or Host()),
        )
        ran: list[Any] = []
        outcomes = [
            SimpleNamespace(result="opened", repository=r, detail="d") for r in repositories
        ]
        monkeypatch.setattr(
            Rollout, "run_many", lambda self, host, names: ran.append(names) or outcomes
        )
        code, out = Kit.run(
            capsys,
            "ci",
            "github",
            "--path",
            str(root),
            "--repos",
            spec,
            "--state-file",
            str(tmp_path / "s.json"),
            "--no-network",
        )
        assert code == ExitCode.CLEAN
        assert remotes[0].kind == kind
        assert ran == [repositories]
        assert f"{len(repositories)} opened, 0 skipped, 0 failed" in out

    def test_a_list_in_a_file_skips_comments_and_a_failed_repository_fails_the_run(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        root = Kit.project(tmp_path)
        (tmp_path / "list.txt").write_text(
            "# the repositories\nacme/a\n\n  acme/b  \n", encoding="utf-8"
        )
        monkeypatch.setattr(CodeHost, "for_remote", classmethod(lambda cls, remote: object()))
        ran: list[Any] = []
        outcomes = [
            SimpleNamespace(result="failed", repository="acme/a", detail="refused"),
            SimpleNamespace(result="skipped", repository="acme/b", detail=""),
        ]
        monkeypatch.setattr(
            Rollout, "run_many", lambda self, host, names: ran.append(names) or outcomes
        )
        code, out = Kit.run(
            capsys,
            "ci",
            "github",
            "--path",
            str(root),
            "--repos",
            f"@{tmp_path / 'list.txt'}",
            "--no-network",
        )
        assert code == ExitCode.FINDINGS
        assert ran == [["acme/a", "acme/b"]]
        assert "0 opened, 1 skipped, 1 failed" in out

    def test_a_list_file_that_cannot_be_read_is_named(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(CodeHost, "for_remote", classmethod(lambda cls, remote: object()))
        args = SimpleNamespace(
            repos=f"@{tmp_path / 'missing.txt'}", state_file=str(tmp_path / "s.json")
        )
        with pytest.raises(ConfigError, match="cannot read"):
            IntegrateCommand._many(args, None)


class TestThePlanOutput:
    def test_explain_prints_each_file_and_write_reports_the_files_it_wrote(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        root = Kit.project(tmp_path)
        code, out = Kit.run(
            capsys, "ci", "github", "--path", str(root), "--explain", "--no-network"
        )
        assert code == ExitCode.CLEAN
        assert ".github/workflows/" in out
        code, out = Kit.run(capsys, "ci", "github", "--path", str(root), "--no-network")
        assert "Nothing written. --explain shows every line's purpose" in out
        code, out = Kit.run(capsys, "ci", "github", "--path", str(root), "--write", "--no-network")
        assert "file(s). Read INTEGRATION.md" in out

    def test_a_block_edited_by_hand_blocks_the_plan_until_force(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        root = Kit.project(tmp_path)
        Kit.run(capsys, "ci", "github", "--path", str(root), "--write", "--no-network")
        workflow = next((root / ".github" / "workflows").iterdir())
        workflow.write_text(
            workflow.read_text(encoding="utf-8").replace(
                "timeout-minutes: 30", "timeout-minutes: 300"
            ),
            encoding="utf-8",
        )
        code, out = Kit.run(capsys, "ci", "github", "--path", str(root), "--no-network")
        assert code == ExitCode.CONFIG_ERROR
        assert "edited by hand" in out
        assert "--force" in out
        assert Plan.managed_paths()

    def test_the_firewall_needs_an_address(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        root = Kit.project(tmp_path)
        code = CommandLine.run(["integrate", "firewall", "--path", str(root), "--no-network"])
        assert code == ExitCode.CONFIG_ERROR
        assert "needs --firewall-url" in capsys.readouterr().err

    def test_a_plan_built_without_its_project_is_refused(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = Kit.project(tmp_path)
        plan = SimpleNamespace(facts=None, apply=lambda: None)
        monkeypatch.setattr(
            IntegrateCommand, "_plan", classmethod(lambda cls, path, args, profile: plan)
        )
        code = CommandLine.run(["integrate", "ci", "github", "--path", str(root)])
        assert code == ExitCode.CONFIG_ERROR
        assert "without the project it describes" in capsys.readouterr().err

    @pytest.mark.usefixtures("current_release")
    def test_an_azure_job_with_the_firewall_passes_the_firewall_token_to_each_install(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        root = Kit.project(tmp_path)
        code, _ = Kit.run(
            capsys, "ci", "azure", "firewall", "--path", str(root), "--no-network", "--write",
            "--firewall-url", "https://fw.example.com",
        )  # fmt: skip
        assert code == ExitCode.CLEAN
        job = (root / ".azure-pipelines" / "cordon.yml").read_text(encoding="utf-8")
        assert "CORDON_FIREWALL_TOKEN: $(CORDON_FIREWALL_TOKEN)" in job

    def test_the_lines_a_reason_covers_follow_it_and_those_before_any_reason_are_left_out(
        self,
    ) -> None:
        from cordon_scanner.integrate.explained import Explained, Line

        shown = Explained.explain(
            "f.yml",
            [
                Line("# header"),
                Line("  run: a", "why a"),
                Line("    more"),
                Line("  "),
                Line("  b: 1", "why b"),
            ],
        )
        assert shown == "f.yml\n  run: a\n      why a\n    more\n  b: 1\n      why b\n"
