"""PP-4 (lead ruling 2026-12-17): only the SIGNED organisation policy, handed over in memory from the verified
`--cloud-policy` bundle, may set the failure gate's severity, confidence floor and `fail_vulnerable_when` looser than
Cordon's default. A repository's own file can only tighten from the organisation's values; an unsigned organisation
config (`--policy`, `$CORDON_POLICY`) is clamped against the default as before; nothing lowers the failing categories;
and every loosened field is named in the scan's settings and report.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from cordon_scanner.foundation.config.policy import PolicyComparisons, VulnerableGate
from cordon_scanner.foundation.config.resolver import ConfigResolver
from cordon_scanner.foundation.models import Category, Confidence, Severity
from cordon_scanner.foundation.results import ScanResult

LOOSE_ORG = """version: 1
policy:
  fail_on: [critical]
  min_confidence_to_fail: high
  fail_vulnerable_when: exploited
"""
ORG_DROPS_MALICIOUS = """version: 1
policy:
  fail_on: [critical]
"""


class Resolve:
    @staticmethod
    def signed(root: Path, text: str = LOOSE_ORG):
        return ConfigResolver.resolve(
            root=root, signed_policy=(text, "organisation policy v7 (signed, key k1)")
        )

    @staticmethod
    def unsigned(root: Path, text: str = LOOSE_ORG):
        org = root.parent / "org.yaml"
        org.write_text(text, encoding="utf-8")
        return ConfigResolver.resolve(root=root, policy_path=org)

    @staticmethod
    def repo(tmp_path: Path, text: str = "") -> Path:
        root = tmp_path / "repo"
        root.mkdir()
        if text:
            (root / "cordon.yaml").write_text(text, encoding="utf-8")
        return root


class TestASignedOrganisationPolicyLoosens:
    def test_its_gate_values_replace_the_default(self, tmp_path: Path) -> None:
        policy = Resolve.signed(Resolve.repo(tmp_path)).policy
        assert policy.fail_on_severity is Severity.CRITICAL
        assert policy.min_confidence_to_fail is Confidence.HIGH
        assert policy.fail_vulnerable_when is VulnerableGate.EXPLOITED

    def test_each_loosened_field_is_named_with_the_words(self, tmp_path: Path) -> None:
        config = Resolve.signed(Resolve.repo(tmp_path))
        assert config.policy_loosened() == (
            ("fail_on_severity", "critical"),
            ("min_confidence_to_fail", "high"),
            ("fail_vulnerable_when", "exploited"),
        )
        assert {p.source for p in config.provenance if p.key.startswith("policy.")} == {
            "set by the organisation policy, looser than Cordon's default"
        }

    def test_the_report_says_so_and_a_default_gate_report_reads_as_before(self) -> None:
        loose = ScanResult(policy_loosened=(("fail_on_severity", "critical"),)).to_dict()
        assert loose["policy_loosened"] == [
            {
                "field": "fail_on_severity",
                "value": "critical",
                "why": "set by the organisation policy, looser than Cordon's default",
            }
        ]
        assert loose["policy_loosened"][0]["why"] == PolicyComparisons.LOOSER_WORDS
        assert "policy_loosened" not in ScanResult().to_dict()

    def test_the_scan_command_puts_the_loosened_fields_in_its_report(self, tmp_path: Path) -> None:
        from cordon_scanner.cli.commands.scan.command import ScanCommand

        loose = ScanCommand._mark_loosened(Resolve.signed(tmp_path), ScanResult())
        assert loose.policy_loosened == Resolve.signed(tmp_path).policy_loosened()
        assert [f["field"] for f in loose.to_dict()["policy_loosened"]] == [
            f for f, _ in Resolve.signed(tmp_path).policy_loosened()
        ]
        default = ScanCommand._mark_loosened(ConfigResolver.resolve(root=tmp_path), ScanResult())
        assert "policy_loosened" not in default.to_dict()


class TestARepositoryFileOnlyTightens:
    def test_a_written_field_tightens_the_organisations_value(self, tmp_path: Path) -> None:
        root = Resolve.repo(
            tmp_path, "version: 1\npolicy:\n  fail_on: [medium]\n  fail_vulnerable_when: any\n"
        )
        policy = Resolve.signed(root).policy
        assert policy.fail_on_severity is Severity.MEDIUM
        assert policy.fail_vulnerable_when is VulnerableGate.ANY
        # Not written by the repository: the organisation's value stands.
        assert policy.min_confidence_to_fail is Confidence.HIGH

    def test_a_repository_file_cannot_loosen_past_the_organisation(self, tmp_path: Path) -> None:
        org = "version: 1\npolicy:\n  fail_on: [high]\n  fail_vulnerable_when: reachable\n"
        root = Resolve.repo(
            tmp_path,
            "version: 1\npolicy:\n  fail_on: [critical]\n  fail_vulnerable_when: exploited\n",
        )
        policy = Resolve.signed(root, org).policy
        assert policy.fail_on_severity is Severity.HIGH
        assert policy.fail_vulnerable_when is VulnerableGate.REACHABLE

    def test_a_repository_at_the_default_cannot_loosen_an_organisation_stricter_than_it(
        self, tmp_path: Path
    ) -> None:
        # The default is not a loosening, so the clamp keeps it written; only the merge stops it undoing the floor.
        org = "version: 1\npolicy:\n  fail_on: [medium]\n  min_confidence_to_fail: low\n"
        root = Resolve.repo(
            tmp_path, "version: 1\npolicy:\n  fail_on: [high]\n  min_confidence_to_fail: medium\n"
        )
        policy = Resolve.signed(root, org).policy
        assert policy.fail_on_severity is Severity.MEDIUM
        assert policy.min_confidence_to_fail is Confidence.LOW

    def test_a_repository_file_alone_cannot_loosen_past_the_default(self, tmp_path: Path) -> None:
        root = Resolve.repo(
            tmp_path,
            "version: 1\npolicy:\n  fail_on: [critical]\n  fail_vulnerable_when: exploited\n",
        )
        policy = ConfigResolver.resolve(root=root).policy
        assert policy.fail_on_severity is Severity.HIGH
        assert policy.fail_vulnerable_when is VulnerableGate.ANY


class TestAnUnsignedOrganisationConfigCannotLoosen:
    def test_policy_file_is_clamped_against_the_default(self, tmp_path: Path) -> None:
        config = Resolve.unsigned(Resolve.repo(tmp_path))
        assert config.policy.fail_on_severity is Severity.HIGH
        assert config.policy.min_confidence_to_fail is Confidence.MEDIUM
        assert config.policy.fail_vulnerable_when is VulnerableGate.ANY
        assert config.policy_loosened() == ()

    def test_the_environment_variable_is_clamped_too(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        org = tmp_path / "org.yaml"
        org.write_text(LOOSE_ORG, encoding="utf-8")
        monkeypatch.setenv("CORDON_POLICY", str(org))
        policy = ConfigResolver.resolve(root=Resolve.repo(tmp_path)).policy
        assert policy.fail_on_severity is Severity.HIGH
        assert policy.fail_vulnerable_when is VulnerableGate.ANY


class TestNothingLowersMalicious:
    def test_a_signed_policy_without_malicious_still_fails_on_it(self, tmp_path: Path) -> None:
        policy = Resolve.signed(Resolve.repo(tmp_path), ORG_DROPS_MALICIOUS).policy
        assert Category.MALICIOUS in policy.fail_on_categories

    def test_a_signed_policy_cannot_be_combined_with_a_policy_file(self, tmp_path: Path) -> None:
        from cordon_scanner.foundation.errors import ConfigError

        org = tmp_path / "org.yaml"
        org.write_text(LOOSE_ORG, encoding="utf-8")
        with pytest.raises(ConfigError):
            ConfigResolver.resolve(
                root=Resolve.repo(tmp_path), policy_path=org, signed_policy=(LOOSE_ORG, "s")
            )


class TestTheFailOnFlagUnderASignedPolicy:
    def test_it_may_tighten(self) -> None:
        assert (
            PolicyComparisons.fail_on_flag(Severity.MEDIUM, Severity.CRITICAL, signed=True)
            is Severity.MEDIUM
        )

    def test_a_looser_level_is_refused_with_the_reason(self) -> None:
        from cordon_scanner.foundation.errors import ConfigError

        with pytest.raises(ConfigError, match="looser than the organisation policy's gate"):
            PolicyComparisons.fail_on_flag(Severity.CRITICAL, Severity.HIGH, signed=True)

    def test_without_a_signed_policy_it_sets_the_level_as_before(self) -> None:
        assert (
            PolicyComparisons.fail_on_flag(Severity.CRITICAL, Severity.HIGH, signed=False)
            is Severity.CRITICAL
        )
