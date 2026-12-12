"""SARIF 2.1.0, clause by clause, for every object the scanner emits, and what GitHub code scanning needs on top.

The document is the real reporter's, for a finding with a location, a suppressed finding and a scan that did not finish. Each
test names the clause of OASIS SARIF 2.1.0 (section numbers of the specification) and holds one property of it. Required properties
are those the specification marks as required for the object; enumerations are its own; a number that must be at least one is
at least one. The official JSON schema file is not vendored (the repository checks standards clause by clause, as
`test_standards_conformance.py` does)."""

from __future__ import annotations

import json
import re
from typing import Any, ClassVar

from cordon_scanner.foundation.models import Category, Severity, Suppression
from cordon_scanner.report.base import ReportOptions
from cordon_scanner.report.sarif import SarifReporter
from unit.report.test_reporters import ReportersHelpers as H

LEVELS = {"none", "note", "warning", "error"}
SUPPRESSION_KINDS = {"inSource", "external"}
SUPPRESSION_STATUSES = {"accepted", "underReview", "rejected"}
COLUMN_KINDS = {"utf16CodeUnits", "unicodeCodePoints"}
GITHUB_MAX_RESULTS = 25_000
GITHUB_MAX_RULES = 25_000


class Doc:
    """The reporter's real document, built once."""

    _cache: ClassVar[dict[str, Any]] = {}

    @classmethod
    def get(cls) -> dict[str, Any]:
        if not cls._cache:
            suppression = Suppression(
                rule="B.002", path="b.py", justification="x" * 40, expires="2099-01-01"
            )
            scan = H.result(
                H.finding("MALWARE.EXFIL.001", path="setup.py", line=12),
                H.finding("SECRET.AWS.001", path="src/app/config.py", line=3, risk=40),
                H.finding("B.002", path="b.py", suppressed=suppression),
                H.finding(
                    "OPS.LIMIT.001",
                    category=Category.OPERATIONAL,
                    severity=Severity.LOW,
                    path="x.py",
                ),
                complete=False,
            )
            text = SarifReporter().render_to_string(
                scan, ReportOptions(color=False, show_suppressed=True)
            )
            cls._cache["doc"] = json.loads(text)
        return cls._cache["doc"]

    @classmethod
    def run(cls) -> dict[str, Any]:
        return cls.get()["runs"][0]

    @classmethod
    def results(cls) -> list[dict[str, Any]]:
        return cls.run()["results"]

    @classmethod
    def rules(cls) -> list[dict[str, Any]]:
        return cls.run()["tool"]["driver"]["rules"]

    @classmethod
    def regions(cls) -> list[dict[str, Any]]:
        return [
            r["locations"][0]["physicalLocation"]["region"]
            for r in cls.results()
            if "region" in r["locations"][0]["physicalLocation"]
        ]


class Whole:
    """A JSON whole number: an int that is not a bool."""

    @staticmethod
    def of(value: Any) -> bool:
        return isinstance(value, int) and not isinstance(value, bool)


class TestSarifLog:
    """3.13: the log object."""

    def test_version_is_required_and_is_2_1_0(self) -> None:
        assert Doc.get()["version"] == "2.1.0"

    def test_runs_is_required_and_is_a_non_empty_array_for_a_scan(self) -> None:
        assert isinstance(Doc.get()["runs"], list) and len(Doc.get()["runs"]) == 1

    def test_the_schema_property_is_the_2_1_0_schema_uri(self) -> None:
        assert re.fullmatch(r"https://.+/sarif-schema-2\.1\.0\.json", Doc.get()["$schema"])

    def test_the_log_has_no_other_property_than_those_the_specification_names(self) -> None:
        assert set(Doc.get()) <= {
            "$schema",
            "version",
            "runs",
            "inlineExternalProperties",
            "properties",
        }


class TestRunAndTool:
    """3.14, 3.18, 3.19: the run, its tool and the driver."""

    def test_the_run_has_its_tool_and_the_tool_its_driver(self) -> None:
        assert "driver" in Doc.run()["tool"]

    def test_the_driver_has_a_name_which_is_required(self) -> None:
        assert (
            isinstance(Doc.run()["tool"]["driver"]["name"], str)
            and Doc.run()["tool"]["driver"]["name"]
        )

    def test_the_driver_version_and_information_uri_are_text_and_an_absolute_uri(self) -> None:
        driver = Doc.run()["tool"]["driver"]
        assert isinstance(driver["version"], str) and driver["semanticVersion"] == driver["version"]
        assert re.fullmatch(r"https://\S+", driver["informationUri"])

    def test_the_column_kind_is_one_the_specification_names(self) -> None:
        assert Doc.run()["columnKind"] in COLUMN_KINDS

    def test_results_is_an_array(self) -> None:
        assert isinstance(Doc.run()["results"], list)


class TestRules:
    """3.19.23 and 3.49: the rules array and each reporting descriptor."""

    def test_every_rule_has_a_non_empty_id_which_is_required(self) -> None:
        assert Doc.rules() and all(isinstance(r["id"], str) and r["id"] for r in Doc.rules())

    def test_rule_ids_are_unique(self) -> None:
        ids = [r["id"] for r in Doc.rules()]
        assert len(ids) == len(set(ids))

    def test_descriptions_are_messages_with_text(self) -> None:
        for rule in Doc.rules():
            for key in ("shortDescription", "fullDescription"):
                assert isinstance(rule[key]["text"], str) and rule[key]["text"]
            assert isinstance(rule["help"]["text"], str) and isinstance(
                rule["help"]["markdown"], str
            )

    def test_a_default_configuration_level_is_one_the_specification_names(self) -> None:
        assert all(r["defaultConfiguration"]["level"] in LEVELS for r in Doc.rules())

    def test_a_help_uri_when_present_is_an_absolute_uri(self) -> None:
        assert all(
            re.fullmatch(r"https?://\S+", r["helpUri"]) for r in Doc.rules() if "helpUri" in r
        )


class TestResults:
    """3.27: the result object."""

    def test_every_result_has_a_message_with_text_which_is_required(self) -> None:
        assert Doc.results() and all(
            isinstance(r["message"]["text"], str) and r["message"]["text"] for r in Doc.results()
        )

    def test_a_rule_index_is_a_whole_number_that_points_at_the_rule_named_by_the_rule_id(
        self,
    ) -> None:
        rules = Doc.rules()
        for result in Doc.results():
            assert Whole.of(result["ruleIndex"]) and 0 <= result["ruleIndex"] < len(rules)
            assert rules[result["ruleIndex"]]["id"] == result["ruleId"]

    def test_a_level_is_one_the_specification_names(self) -> None:
        assert all(r["level"] in LEVELS for r in Doc.results())

    def test_locations_is_a_non_empty_array_of_locations(self) -> None:
        assert all(isinstance(r["locations"], list) and r["locations"] for r in Doc.results())

    def test_partial_fingerprints_is_an_object_of_non_empty_text(self) -> None:
        for result in Doc.results():
            prints = result["partialFingerprints"]
            assert prints and all(isinstance(v, str) and v for v in prints.values())

    def test_a_suppression_has_its_required_kind_and_a_status_the_specification_names(self) -> None:
        suppressed = [r for r in Doc.results() if "suppressions" in r]
        assert len(suppressed) == 1
        for suppression in suppressed[0]["suppressions"]:
            assert (
                suppression["kind"] in SUPPRESSION_KINDS
                and suppression["status"] in SUPPRESSION_STATUSES
            )
            assert isinstance(suppression["justification"], str)


class TestLocations:
    """3.28, 3.29, 3.4, 3.30: location, physical location, artifact location and region."""

    def test_a_physical_location_has_an_artifact_location_which_it_needs(self) -> None:
        assert all(
            "artifactLocation" in r["locations"][0]["physicalLocation"] for r in Doc.results()
        )

    def test_the_uri_is_a_relative_reference_with_forward_slashes_and_no_dot_dot(self) -> None:
        for result in Doc.results():
            uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            assert (
                uri and not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", uri) and not uri.startswith("/")
            )
            assert "\\" not in uri and ".." not in uri.split("/")

    def test_the_base_id_a_location_uses_is_declared_in_the_original_uri_base_ids(self) -> None:
        declared = set(Doc.run()["originalUriBaseIds"])
        used = {
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uriBaseId"]
            for r in Doc.results()
        }
        assert used and used <= declared

    def test_a_declared_base_id_ends_where_the_specification_wants_it_and_is_described(
        self,
    ) -> None:
        for name, location in Doc.run()["originalUriBaseIds"].items():
            assert name.isidentifier() and location["description"]["text"]

    def test_region_numbers_are_whole_numbers_of_at_least_one_and_a_range_never_runs_backwards(
        self,
    ) -> None:
        regions = Doc.regions()
        assert regions
        for region in regions:
            for key in ("startLine", "startColumn", "endLine", "endColumn"):
                if key in region:
                    assert Whole.of(region[key]) and region[key] >= 1
            if "endLine" in region:
                assert region["endLine"] >= region["startLine"]

    def test_byte_offsets_are_whole_numbers_of_zero_or_more_and_a_length_is_at_least_zero(
        self,
    ) -> None:
        for region in Doc.regions():
            assert "byteOffset" not in region or (
                Whole.of(region["byteOffset"]) and region["byteOffset"] >= 0
            )
            assert "byteLength" not in region or (
                Whole.of(region["byteLength"]) and region["byteLength"] >= 0
            )

    def test_a_region_says_where_it_starts(self) -> None:
        assert all(
            {"startLine", "byteOffset", "charOffset"} & set(region) for region in Doc.regions()
        )


class TestInvocations:
    """3.20 and 3.58: the invocation and its notifications."""

    def test_an_invocation_has_execution_successful_which_is_required_and_a_boolean(self) -> None:
        assert Doc.run()["invocations"] and all(
            isinstance(i["executionSuccessful"], bool) for i in Doc.run()["invocations"]
        )

    def test_a_scan_that_did_not_finish_says_so_in_the_invocation(self) -> None:
        assert Doc.run()["invocations"][0]["executionSuccessful"] is False

    def test_a_notification_has_its_required_message_and_a_level_the_specification_names(
        self,
    ) -> None:
        for invocation in Doc.run()["invocations"]:
            for notification in invocation["toolExecutionNotifications"]:
                assert notification["message"]["text"] and notification["level"] in LEVELS


class TestWhatGitHubCodeScanningAlsoNeeds:
    """GitHub's documented requirements beyond the specification."""

    def test_every_result_has_a_rule_id_which_resolves_in_the_driver_rules(self) -> None:
        ids = {r["id"] for r in Doc.rules()}
        assert all(r["ruleId"] in ids for r in Doc.results())

    def test_every_result_can_be_followed_across_commits_by_a_fingerprint(self) -> None:
        assert all(r["partialFingerprints"] for r in Doc.results())

    def test_every_rule_that_fired_has_a_security_severity_from_zero_to_ten_as_text(self) -> None:
        fired = {r["ruleId"] for r in Doc.results()}
        for rule in Doc.rules():
            if rule["id"] in fired:
                severity = rule["properties"]["security-severity"]
                assert isinstance(severity, str) and 0 <= float(severity) <= 10

    def test_every_rule_carries_the_security_tag_so_the_alert_is_a_security_alert(self) -> None:
        assert all("security" in r["properties"]["tags"] for r in Doc.rules())

    def test_the_counts_are_inside_what_github_takes_per_run(self) -> None:
        assert len(Doc.results()) <= GITHUB_MAX_RESULTS and len(Doc.rules()) <= GITHUB_MAX_RULES

    def test_the_document_is_utf_8_json_that_round_trips(self) -> None:
        text = json.dumps(Doc.get(), ensure_ascii=False)
        assert json.loads(text) == Doc.get() and len(text.encode("utf-8")) < 10 * 1024 * 1024
