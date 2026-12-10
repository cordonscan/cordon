"""What the platform says a person can do about a block is printed as it says it: its label and its console link, or why not.

The responses are recorded from the platform's explanation of a block (`actions`: an exception, a false-positive report and an allowed
version, each available with a `console_url` or not available with a `why`). Nothing here ever makes a link of its own."""

from __future__ import annotations

import copy
from typing import Any

import pytest

from cordon_scanner.cloud.agent.explain.platform_actions import PlatformActions

CONSOLE = "https://app.northwind.example"


class Recorded:
    @staticmethod
    def block() -> dict[str, Any]:
        """A block the platform can be contested for: three actions, each with a console link on the tenant's host."""
        return {
            "decision_id": "d_01HZZZZZZZZZZZZZZZZZZZZZZZ",
            "reasons": [{"code": "R400", "title": "Finding", "meaning": "m", "overridable": True}],
            "actions": {
                "exception": {
                    "available": True,
                    "label": "Request an exception",
                    "url": "https://core-api.example/v1/exceptions",
                    "console_url": f"{CONSOLE}/exceptions?ask=1",
                },
                "false_positive_report": {
                    "available": True,
                    "label": "Report a false positive",
                    "url": "https://core-api.example/v1/false-positives",
                    "console_url": f"{CONSOLE}/findings/f_1",
                },
                "allowed_version": {
                    "available": True,
                    "label": "Use an allowed version",
                    "url": "https://core-api.example/v1/allowed",
                    "console_url": f"{CONSOLE}/findings/f_1",
                },
            },
        }

    @staticmethod
    def hard_stop() -> dict[str, Any]:
        found = Recorded.block()
        found["actions"]["exception"] = {
            "available": False,
            "label": "Request an exception",
            "why": "R102 is a hard stop that no exception lifts.",
        }
        return found


class TestEachActionIsPrintedAsGiven:
    def test_a_block_prints_the_three_actions_with_their_console_links(self) -> None:
        assert PlatformActions.lines(Recorded.block()) == [
            f"  Request an exception: {CONSOLE}/exceptions?ask=1",
            f"  Report a false positive: {CONSOLE}/findings/f_1",
            f"  Use an allowed version: {CONSOLE}/findings/f_1",
        ]

    def test_a_hard_stop_prints_why_for_the_exception_and_no_link_for_it(self) -> None:
        lines = PlatformActions.lines(Recorded.hard_stop())
        assert lines[0] == "  Request an exception: R102 is a hard stop that no exception lifts."
        assert "https://" not in lines[0] and len(lines) == 3

    def test_the_api_url_is_never_printed(self) -> None:
        assert "core-api.example" not in "\n".join(PlatformActions.lines(Recorded.block()))

    @pytest.mark.parametrize("explanation", [None, {}, {"actions": None}, {"actions": []}, "x", 3])
    def test_what_is_not_an_explanation_of_a_block_has_no_lines(self, explanation: object) -> None:
        assert PlatformActions.lines(explanation) == []


class TestWhatIsNotSafeToPrintIsNotPrinted:
    @pytest.mark.parametrize(
        "link",
        [
            "http://app.northwind.example/x",
            "javascript:alert(1)",
            "https://app.example/x y",
            "https://app.example/x\nInjected: line",
            "//app.example/x",
            "",
            None,
        ],
    )
    def test_a_console_link_that_is_not_a_plain_https_address_is_dropped(
        self, link: object
    ) -> None:
        found = Recorded.block()
        found["actions"]["exception"]["console_url"] = link
        lines = PlatformActions.lines(found)
        assert not any(line.startswith("  Request an exception") for line in lines)

    def test_control_characters_in_a_label_or_a_reason_cannot_start_a_new_line(self) -> None:
        found = Recorded.hard_stop()
        found["actions"]["exception"]["label"] = "Request\x1b[31m an\nexception"
        found["actions"]["exception"]["why"] = "no\r\nway"
        first = PlatformActions.lines(found)[0]
        assert "\n" not in first and "\x1b" not in first and "\r" not in first

    def test_an_action_without_a_label_or_with_an_unknown_availability_is_dropped(self) -> None:
        found = copy.deepcopy(Recorded.block())
        del found["actions"]["exception"]["label"]
        found["actions"]["false_positive_report"]["available"] = "yes"
        assert PlatformActions.lines(found) == [f"  Use an allowed version: {CONSOLE}/findings/f_1"]
