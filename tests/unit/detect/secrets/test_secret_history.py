"""G11: secrets in git history, and the opt-in issuer check.

A real repository is built in a temporary directory for every history test: a credential is
committed, then deleted, and the pass must find it in history at the commit that introduced it.
The token is assembled at run time so no credential-shaped literal lives in this file. No test
reaches an issuer: the opener is replaced, and the tests assert what would have been sent where.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest

from cordon_scanner.cli.main import CommandLine
from cordon_scanner.decide.policy import Baseline
from cordon_scanner.detect.secrets.history import (
    HISTORY_INCOMPLETE_RULE,
    LIVE_RULE,
    REVOKED_RULE,
    UNCHECKED_RULE,
    HistorySecretScan,
    SecretLiveness,
    SecretValues,
)
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.foundation.models import Evidence, Finding
from cordon_scanner.rules.loader import RuleLoader, RuleSet
from cordon_scanner.sources.git import GitRepository
from cordon_scanner.sources.history import GitHistory

ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


class HistoryKit:
    @staticmethod
    def token(seed: str) -> str:
        digest = hashlib.sha256(seed.encode()).digest() * 2
        return "ghp_" + "".join(ALPHABET[b % 62] for b in digest[:36])

    @staticmethod
    def git(root: Path, *args: str) -> str:
        return subprocess.run(
            [
                "git",
                "-c",
                "user.email=t@example.test",
                "-c",
                "user.name=t",
                "-c",
                "commit.gpgsign=false",
                *args,
            ],
            cwd=root,
            check=True,
            capture_output=True,
            text=True,
        ).stdout

    @classmethod
    def repository(cls, root: Path, token: str) -> str:
        root.mkdir(parents=True, exist_ok=True)
        cls.git(root, "init", "-q", "-b", "main")
        (root / "deploy.py").write_text(
            f'GITHUB = "{token}"\nprint("deploying")\n', encoding="utf-8"
        )
        (root / "README.md").write_text("demo\n", encoding="utf-8")
        cls.git(root, "add", "-A")
        cls.git(root, "commit", "-q", "-m", "add deploy")
        introduced = cls.git(root, "rev-parse", "HEAD").strip()
        (root / "deploy.py").write_text(
            'GITHUB = os.environ["GITHUB_TOKEN"]\nprint("deploying")\n', encoding="utf-8"
        )
        cls.git(root, "commit", "-q", "-am", "read the token from the environment")
        return introduced

    @staticmethod
    def scan(root: Path) -> HistorySecretScan:
        return HistorySecretScan(root, Config.default(), RuleSet(RuleLoader.load_builtin()))


class TestGitHistory:
    def test_only_blobs_missing_from_the_tree_are_read(self, tmp_path) -> None:
        HistoryKit.repository(tmp_path, HistoryKit.token("a"))
        history = GitHistory(GitRepository(tmp_path))
        blobs = list(history.blobs())
        assert [b.path for b in blobs] == ["deploy.py"]
        assert b"ghp_" in blobs[0].data
        assert history.coverage.complete and history.coverage.read == 1

    def test_the_introducing_commit_is_found(self, tmp_path) -> None:
        introduced = HistoryKit.repository(tmp_path, HistoryKit.token("b"))
        history = GitHistory(GitRepository(tmp_path))
        (blob,) = list(history.blobs())
        commit, when = history.introduced_by(blob.object_id) or ("", "")
        assert commit == introduced and when[:4].isdigit()

    def test_a_blob_over_the_limit_is_streamed_not_skipped(self, tmp_path) -> None:
        HistoryKit.repository(tmp_path, HistoryKit.token("c"))
        small = GitHistory(GitRepository(tmp_path), max_blob_bytes=10)
        assert len(list(small.blobs())) == 1 and small.coverage.complete

    def test_bounds_are_counted_not_silent(self, tmp_path, monkeypatch) -> None:
        from cordon_scanner.sources import history

        HistoryKit.repository(tmp_path, HistoryKit.token("c"))
        monkeypatch.setattr(history, "MAX_STREAMED_BYTES", 10)
        small = GitHistory(GitRepository(tmp_path), max_blob_bytes=10)
        assert (
            list(small.blobs()) == []
            and small.coverage.skipped_large == 1
            and not small.coverage.complete
        )
        capped = GitHistory(GitRepository(tmp_path), max_blobs=0)
        assert list(capped.blobs()) == [] and capped.coverage.skipped_over_ceiling == 1

    def test_the_time_budget_stops_the_pass_and_says_so(self, tmp_path) -> None:
        HistoryKit.repository(tmp_path, HistoryKit.token("d"))
        ticks = iter([0.0, 1000.0, 1000.0])
        history = GitHistory(GitRepository(tmp_path), time_budget=1.0, clock=lambda: next(ticks))
        assert list(history.blobs()) == [] and history.coverage.stopped_for_time

    def test_a_repository_with_no_history_beyond_the_tree_reads_nothing(self, tmp_path) -> None:
        tmp_path.mkdir(exist_ok=True)
        HistoryKit.git(tmp_path, "init", "-q")
        (tmp_path / "a.txt").write_text("x\n", encoding="utf-8")
        HistoryKit.git(tmp_path, "add", "-A")
        HistoryKit.git(tmp_path, "commit", "-q", "-m", "one")
        assert list(GitHistory(GitRepository(tmp_path)).blobs()) == []


class TestAFindingKeepsItsIdentityWhateverBranchesTheCloneHolds:
    """A history finding is keyed by the blob that holds the credential, never by the commit that introduced it: the
    oldest introducing commit depends on which branches a clone holds, and deleting one must not turn a baselined
    credential into a new finding."""

    @staticmethod
    def commit(root: Path, day: str, *args: str) -> None:
        """A commit at a fixed author and committer date: git orders history by the committer's."""
        when = f"{day}T00:00:00Z"
        env = {**os.environ, "GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when}
        subprocess.run(
            [
                "git",
                "-c",
                "user.email=t@example.test",
                "-c",
                "user.name=t",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                *args,
            ],
            cwd=root,
            check=True,
            capture_output=True,
            env=env,
        )

    @classmethod
    def two_branches(cls, root: Path, token: str) -> str:
        """The token's file is committed first on a side branch, then the same file on main, then removed from main.
        Returns the side branch's commit, the oldest that introduced the blob."""
        root.mkdir(parents=True, exist_ok=True)
        HistoryKit.git(root, "init", "-q", "-b", "main")
        (root / "README.md").write_text("demo\n", encoding="utf-8")
        HistoryKit.git(root, "add", "-A")
        cls.commit(root, "2026-01-01", "-m", "start")
        HistoryKit.git(root, "checkout", "-q", "-b", "old")
        (root / "deploy.py").write_text(f'GITHUB = "{token}"\n', encoding="utf-8")
        HistoryKit.git(root, "add", "-A")
        cls.commit(root, "2026-01-02", "-m", "on the side branch")
        oldest = HistoryKit.git(root, "rev-parse", "HEAD").strip()
        HistoryKit.git(root, "checkout", "-q", "main")
        (root / "deploy.py").write_text(f'GITHUB = "{token}"\n', encoding="utf-8")
        HistoryKit.git(root, "add", "-A")
        cls.commit(root, "2026-01-03", "-m", "on main")
        (root / "deploy.py").unlink()
        cls.commit(root, "2026-01-04", "-am", "removed")
        return oldest

    @staticmethod
    def found(root: Path) -> Finding:
        (finding,) = [
            f for f in HistoryKit.scan(root).run() if f.rule_id == "SECRET.GITHUB.TOKEN.001"
        ]
        return finding

    def test_deleting_the_branch_with_the_oldest_introducing_commit_leaves_the_fingerprint(
        self, tmp_path
    ) -> None:
        oldest = self.two_branches(tmp_path, HistoryKit.token("k"))
        before = self.found(tmp_path)
        assert oldest[:12] in before.message
        HistoryKit.git(tmp_path, "branch", "-q", "-D", "old")
        after = self.found(tmp_path)
        assert oldest[:12] not in after.message
        assert after.fingerprint == before.fingerprint

    def test_of_two_files_holding_one_credential_the_least_path_reports_it(self, tmp_path) -> None:
        token = HistoryKit.token("m")
        tmp_path.mkdir(exist_ok=True)
        HistoryKit.git(tmp_path, "init", "-q", "-b", "main")
        for name in ("b.py", "a.py"):
            (tmp_path / name).write_text(f'GITHUB = "{token}"\n', encoding="utf-8")
            HistoryKit.git(tmp_path, "add", "-A")
            HistoryKit.git(tmp_path, "commit", "-q", "-m", f"add {name}")
        for name in ("a.py", "b.py"):
            (tmp_path / name).unlink()
        HistoryKit.git(tmp_path, "commit", "-q", "-am", "removed")
        assert self.found(tmp_path).location.path == "a.py"


class TestABaselineWrittenUnderTheCommitKeyIsRekeyed:
    """The migration: a baseline entry that named a history finding by its old commit-keyed fingerprint, written under
    whatever branches the clone then held, is rewritten to the blob-keyed one and still suppresses the finding."""

    @staticmethod
    def old_key(finding: Finding, commit: str) -> str:
        """The fingerprint the finding had when its symbol was the introducing commit, computed as the scanner did."""
        return replace(
            finding,
            location=replace(finding.location, symbol=f"history:{commit[:12]}"),
            fingerprint="",
        ).fingerprint

    def test_every_old_entry_is_rewritten_and_suppresses_its_finding(self, tmp_path) -> None:
        kit = TestAFindingKeepsItsIdentityWhateverBranchesTheCloneHolds
        oldest = kit.two_branches(tmp_path, HistoryKit.token("n"))
        on_main = HistoryKit.git(tmp_path, "log", "-1", "--format=%H", "HEAD~1").strip()
        finding = kit.found(tmp_path)
        # The two old keys this history gave, under both branches and under main alone, and an unrelated entry. The
        # migration runs where the commits the old keys name are still held; after it, no branch matters.
        written = [
            {
                "fingerprint": self.old_key(finding, oldest),
                "rule": finding.rule_id,
                "path": "deploy.py",
            },
            {
                "fingerprint": self.old_key(finding, on_main),
                "rule": finding.rule_id,
                "path": "deploy.py",
            },
            {"fingerprint": "0123456789abcdef", "rule": "SECRET.OTHER", "path": "other.py"},
        ]
        assert finding not in Baseline([e["fingerprint"] for e in written])
        scan = HistorySecretScan(
            tmp_path, Config.default(), RuleSet(RuleLoader.load_builtin()), keep_candidates=True
        )
        (placed,) = [f for f in scan.run() if f.rule_id == "SECRET.GITHUB.TOKEN.001"]
        entries, changed = scan.rekeyed(written)
        # Both old entries name the one blob: rewritten both, written once, the first entry's fields kept.
        assert changed == 2
        assert entries == [{**written[0], "fingerprint": placed.fingerprint}, written[2]]
        assert placed in Baseline([e["fingerprint"] for e in entries])
        HistoryKit.git(tmp_path, "branch", "-q", "-D", "old")
        assert kit.found(tmp_path) in Baseline([e["fingerprint"] for e in entries])

    def test_an_entry_rekeyed_where_a_lesser_blob_was_held_still_covers_the_clone_without_it(
        self, tmp_path
    ) -> None:
        """The credential is in two revisions of one file: the lesser blob only on a side branch, the other on main. The
        migration, run where both are held, reports at the lesser; once the branch is gone the other one reports, and
        the rekeyed baseline must still cover it."""
        kit = TestAFindingKeepsItsIdentityWhateverBranchesTheCloneHolds
        token = HistoryKit.token("q")
        side, main = self.ordered_texts(tmp_path, token)
        tmp_path.mkdir(exist_ok=True)
        HistoryKit.git(tmp_path, "init", "-q", "-b", "main")
        (tmp_path / "README.md").write_text("demo\n", encoding="utf-8")
        HistoryKit.git(tmp_path, "add", "-A")
        kit.commit(tmp_path, "2026-01-01", "-m", "start")
        HistoryKit.git(tmp_path, "checkout", "-q", "-b", "old")
        (tmp_path / "deploy.py").write_text(side, encoding="utf-8")
        HistoryKit.git(tmp_path, "add", "-A")
        kit.commit(tmp_path, "2026-01-02", "-m", "on the side branch")
        oldest = HistoryKit.git(tmp_path, "rev-parse", "HEAD").strip()
        HistoryKit.git(tmp_path, "checkout", "-q", "main")
        (tmp_path / "deploy.py").write_text(main, encoding="utf-8")
        HistoryKit.git(tmp_path, "add", "-A")
        kit.commit(tmp_path, "2026-01-03", "-m", "on main")
        (tmp_path / "deploy.py").unlink()
        kit.commit(tmp_path, "2026-01-04", "-am", "removed")
        scan = HistorySecretScan(
            tmp_path, Config.default(), RuleSet(RuleLoader.load_builtin()), keep_candidates=True
        )
        (held,) = [f for f in scan.run() if f.rule_id == "SECRET.GITHUB.TOKEN.001"]
        written = [{"fingerprint": self.old_key(held, oldest), "path": "deploy.py"}]
        entries, changed = scan.rekeyed(written)
        assert (changed, len(entries)) == (1, 2)
        HistoryKit.git(tmp_path, "branch", "-q", "-D", "old")
        after = kit.found(tmp_path)
        assert after.fingerprint != held.fingerprint
        assert after in Baseline([e["fingerprint"] for e in entries])

    @staticmethod
    def ordered_texts(root: Path, token: str) -> tuple[str, str]:
        """Two revisions of a file holding `token`, the first with the lesser blob id."""
        root.mkdir(parents=True, exist_ok=True)

        def blob(text: str) -> str:
            return subprocess.run(
                ["git", "hash-object", "--stdin"],
                input=text,
                cwd=root,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()

        for n in range(64):
            side, main = f'GITHUB = "{token}"\n# {n}\n', f'GITHUB = "{token}"\n# main {n}\n'
            if blob(side) < blob(main):
                return side, main
        raise AssertionError("no ordered pair of revisions")

    def test_the_history_walk_takes_the_budget_it_is_given(self, tmp_path) -> None:
        """A migration reads the whole history: its scan is given its own budget, and a spent one shows as incomplete."""
        HistoryKit.repository(tmp_path, HistoryKit.token("r"))
        rules = RuleSet(RuleLoader.load_builtin())
        spent = HistorySecretScan(tmp_path, Config.default(), rules, time_budget=-1.0)
        spent.run()
        assert spent.history is not None and not spent.history.coverage.complete
        whole = HistorySecretScan(tmp_path, Config.default(), rules, time_budget=float("inf"))
        whole.run()
        assert whole.history is not None and whole.history.coverage.complete

    def test_a_scan_that_keeps_no_candidates_rekeys_nothing(self, tmp_path) -> None:
        kit = TestAFindingKeepsItsIdentityWhateverBranchesTheCloneHolds
        oldest = kit.two_branches(tmp_path, HistoryKit.token("p"))
        scan = HistoryKit.scan(tmp_path)
        (finding,) = [f for f in scan.run() if f.rule_id == "SECRET.GITHUB.TOKEN.001"]
        entry = {"fingerprint": self.old_key(finding, oldest)}
        assert scan.rekeyed([entry]) == ([entry], 0)


class TestHistorySecretScan:
    def test_a_deleted_token_is_reported_at_its_commit(self, tmp_path) -> None:
        token = HistoryKit.token("e")
        introduced = HistoryKit.repository(tmp_path, token)
        findings = HistoryKit.scan(tmp_path).run()
        (finding,) = [f for f in findings if f.rule_id == "SECRET.GITHUB.TOKEN.001"]
        blob = HistoryKit.git(tmp_path, "rev-parse", f"{introduced}:deploy.py").strip()
        assert finding.location.symbol == f"history:{blob}"
        assert "still in git history" in finding.message and introduced[:12] in finding.message
        # Keyed per install: a published hash cannot be checked against guesses.
        assert finding.evidence.match_hash == Evidence.secret_hash(token.encode())
        assert finding.evidence.match_hash != Evidence.hash_bytes(token.encode())
        assert token not in json.dumps([f.message for f in findings])

    def test_one_credential_in_many_revisions_is_one_finding(self, tmp_path) -> None:
        token = HistoryKit.token("f")
        HistoryKit.repository(tmp_path, token)
        for n in range(3):
            (tmp_path / "deploy.py").write_text(
                f'GITHUB = "{token}"\nprint({n})\n', encoding="utf-8"
            )
            HistoryKit.git(tmp_path, "commit", "-q", "-am", f"rev {n}")
        (tmp_path / "deploy.py").write_text("print('clean')\n", encoding="utf-8")
        HistoryKit.git(tmp_path, "commit", "-q", "-am", "clean")
        findings = [
            f for f in HistoryKit.scan(tmp_path).run() if f.rule_id == "SECRET.GITHUB.TOKEN.001"
        ]
        assert len(findings) == 1

    def test_no_time_budget_leaves_a_blob_unfinished(self, tmp_path) -> None:
        """However small per_file_timeout is, every historical blob is read to its end: a secret
        is never missed because the machine was busy (2026-10-31)."""
        HistoryKit.repository(tmp_path, HistoryKit.token("t"))
        config = Config.default()
        config = config.with_overrides(limits=config.limits.merged(per_file_timeout=1e-9))
        findings = HistorySecretScan(tmp_path, config, RuleSet(RuleLoader.load_builtin())).run()
        assert any(f.rule_id == "SECRET.GITHUB.TOKEN.001" for f in findings)
        assert not any(
            "per-file" in f.message for f in findings if f.rule_id == HISTORY_INCOMPLETE_RULE
        )

    def test_not_a_repository_reads_nothing(self, tmp_path) -> None:
        assert HistoryKit.scan(tmp_path).run() == []

    def test_an_incomplete_pass_reports_itself(self, tmp_path, monkeypatch) -> None:
        from cordon_scanner.sources import history

        HistoryKit.repository(tmp_path, HistoryKit.token("g"))
        monkeypatch.setattr(history, "MAX_BLOB_BYTES", 10)
        monkeypatch.setattr(history, "MAX_STREAMED_BYTES", 10)
        findings = HistoryKit.scan(tmp_path).run()
        note = [f for f in findings if f.rule_id == HISTORY_INCOMPLETE_RULE]
        assert note and note[0].degrades_coverage

    def test_the_cli_reports_history_and_marks_the_result(self, tmp_path, capsys) -> None:
        token = HistoryKit.token("h")
        HistoryKit.repository(tmp_path, token)
        code = CommandLine.run(
            ["scan", str(tmp_path), "--history", "--format", "json", "--no-color"]
        )
        out = capsys.readouterr().out
        assert code == 1 and token not in out
        report = json.loads(out)
        assert any(f["rule_id"] == "SECRET.GITHUB.TOKEN.001" for f in report["findings"])

    def test_without_the_flag_history_is_not_read(self, tmp_path, capsys) -> None:
        HistoryKit.repository(tmp_path, HistoryKit.token("i"))
        CommandLine.run(["scan", str(tmp_path), "--format", "json", "--no-color"])
        report = json.loads(capsys.readouterr().out)
        assert not any(f["rule_id"].startswith("SECRET.GITHUB") for f in report["findings"])


class TestLiveness:
    @staticmethod
    def finding(tmp_path: Path, token: str, rule: str = "SECRET.GITHUB.TOKEN.001"):
        HistoryKit.repository(tmp_path, token)
        (finding,) = [
            f for f in HistoryKit.scan(tmp_path).run() if f.rule_id == "SECRET.GITHUB.TOKEN.001"
        ]
        return finding

    def test_a_live_token_is_critical_and_was_sent_only_to_its_issuer(self, tmp_path) -> None:
        token = HistoryKit.token("j")
        scan = HistoryKit.scan(tmp_path)
        HistoryKit.repository(tmp_path, token)
        findings = scan.run()
        sent: list[tuple[str, dict]] = []

        def opener(request):
            sent.append((request.full_url, dict(request.header_items())))
            return 200, b"{}"

        added = SecretLiveness(opener=opener, clock=lambda: 0).verify(
            findings, SecretValues(tmp_path, scan.blob_contents)
        )
        live = [f for f in added if f.rule_id == LIVE_RULE]
        assert live and live[0].severity.name == "CRITICAL"
        assert [url for url, _ in sent] == ["https://api.github.com/user"]
        assert sent[0][1]["Authorization"] == f"Bearer {token}"
        assert token not in json.dumps([f.message for f in added])

    def test_a_rejected_token_is_info(self, tmp_path) -> None:
        scan = HistoryKit.scan(tmp_path)
        HistoryKit.repository(tmp_path, HistoryKit.token("k"))
        findings = scan.run()
        added = SecretLiveness(opener=lambda r: (401, b"")).verify(
            findings, SecretValues(tmp_path, scan.blob_contents)
        )
        assert [f.rule_id for f in added] == [REVOKED_RULE]

    def test_an_unclear_answer_is_unchecked_not_clean(self, tmp_path) -> None:
        scan = HistoryKit.scan(tmp_path)
        HistoryKit.repository(tmp_path, HistoryKit.token("l"))
        findings = scan.run()
        added = SecretLiveness(opener=lambda r: (503, b"")).verify(
            findings, SecretValues(tmp_path, scan.blob_contents)
        )
        assert [f.rule_id for f in added] == [UNCHECKED_RULE]

    def test_a_network_failure_is_unchecked(self, tmp_path) -> None:
        scan = HistoryKit.scan(tmp_path)
        HistoryKit.repository(tmp_path, HistoryKit.token("m"))
        findings = scan.run()

        def down(request):
            raise OSError("unreachable")

        added = SecretLiveness(opener=down).verify(
            findings, SecretValues(tmp_path, scan.blob_contents)
        )
        assert [f.rule_id for f in added] == [UNCHECKED_RULE]

    def test_a_value_that_no_longer_hashes_to_the_finding_is_never_sent(self, tmp_path) -> None:
        scan = HistoryKit.scan(tmp_path)
        HistoryKit.repository(tmp_path, HistoryKit.token("n"))
        findings = scan.run()
        tampered = {key: b"x" * len(blob) for key, blob in scan.blob_contents.items()}
        sent: list[str] = []
        SecretLiveness(opener=lambda r: (sent.append(r.full_url), (200, b""))[1]).verify(
            findings, SecretValues(tmp_path, tampered)
        )
        assert sent == []

    def test_a_tree_value_outside_the_root_is_refused(self, tmp_path) -> None:
        from dataclasses import replace

        scan = HistoryKit.scan(tmp_path)
        HistoryKit.repository(tmp_path, HistoryKit.token("o"))
        (finding,) = [f for f in scan.run() if f.rule_id == "SECRET.GITHUB.TOKEN.001"]
        escaped = replace(
            finding,
            location=replace(finding.location, path="../../etc/passwd", symbol=None),
            fingerprint="",
        )
        assert SecretValues(tmp_path)(escaped) is None

    def test_side_effecting_shapes_are_never_checked(self) -> None:
        assert "SECRET.SLACK.WEBHOOK.001" not in SecretLiveness.issuers()
        assert "posting" in SecretLiveness.NOT_CHECKABLE["SECRET.SLACK.WEBHOOK.001"]

    def test_every_issuer_sends_only_to_its_own_https_host(self) -> None:
        for rule_id, issuer in SecretLiveness.issuers().items():
            request = issuer.request("value")
            assert request.full_url.startswith(f"https://{issuer.host}/"), rule_id

    @pytest.mark.parametrize(
        "body, verdict",
        [
            (b'{"ok": true}', True),
            (b'{"ok": false, "error": "invalid_auth"}', False),
            (b'{"ok": false, "error": "ratelimited"}', None),
            (b"<html>", None),
        ],
    )
    def test_slack_answers_are_read_by_their_body(self, body, verdict) -> None:
        assert SecretLiveness._slack(200, body) is verdict

    def test_the_check_ceiling_is_respected(self, tmp_path, monkeypatch) -> None:
        from cordon_scanner.detect.secrets import history

        scan = HistoryKit.scan(tmp_path)
        HistoryKit.repository(tmp_path, HistoryKit.token("p"))
        findings = scan.run()
        monkeypatch.setattr(history, "MAX_VERIFICATIONS", 0)
        added = SecretLiveness(opener=lambda r: (200, b"")).verify(
            findings, SecretValues(tmp_path, scan.blob_contents)
        )
        assert [f.rule_id for f in added] == [UNCHECKED_RULE]

    def test_verify_secrets_needs_online(self, tmp_path, capsys) -> None:
        assert CommandLine.run(["scan", str(tmp_path), "--verify-secrets"]) == 3
        assert "--online" in capsys.readouterr().err
