"""Stage 3 of the learning loop, hardening: each of its nine items has a named test, and the test still exists.

The items are the CDI mandate's (poisoning, parser failure, signature, permission, compatibility, rollback,
reproducibility, performance, recovery). Each names the one test that proves it. A renamed or removed test, or an item
left without one, fails here, so the record cannot drift from the suite. The named tests themselves run in their own
files.
"""

from __future__ import annotations

import ast
from typing import ClassVar

import pytest
from support import ROOT as REPO


class TestEachHardeningItemNamesATestThatExists:
    ITEMS: ClassVar[tuple[str, ...]] = (
        "poisoning",
        "parser failure",
        "signature",
        "permission",
        "compatibility",
        "rollback",
        "reproducibility",
        "performance",
        "recovery",
    )
    TESTS: ClassVar[dict[str, str]] = {
        "poisoning": "tests/unit/bench/cdi/test_distill.py::TestAReleaseThatMayNotInformAGeneratorIsRefusedWithItsReason::test_a_silver_labelled_malicious_unit_in_train_is_refused_for_its_tier",
        "parser failure": "bench/cdi/test_legit_incomplete.py::TestAChangeThatRaisesLegitIncompleteness::test_a_crash_and_a_timeout_count_as_not_read_to_the_end",
        "signature": "tests/unit/rules/test_pack_signatures.py::TestTwoSignaturesAreRequired::test_a_signature_by_a_key_that_is_not_pinned_is_refused",
        "permission": "tests/unit/rules/test_pack_signatures.py::TestTwoSignaturesAreRequired::test_one_key_cannot_stand_for_both_signers",
        "compatibility": "tests/unit/intel/malware/test_feed_rules.py::TestWhatMayBeActivated::test_a_pack_that_needs_a_newer_engine_is_refused_and_one_it_satisfies_loads",
        "rollback": "bench/cdi/test_loop.py::TestACandidateRunThroughTheLoopIsStoppedAtEachStage::test_a_pack_the_devices_would_roll_back_is_stopped_at_the_rollback",
        "reproducibility": "tests/unit/bench/cdi/test_census.py::TestTheReaderTracker::test_the_state_is_the_same_bytes_for_the_same_windows_and_round_trips",
        "performance": "bench/cdi/test_loop.py::TestThePreTestsOtherClausesAreInTheLoop::test_a_candidate_slower_than_the_budget_in_an_ecosystem_is_dropped_there",
        "recovery": "tests/unit/intel/malware/test_reuse_delta.py::TestTheOverlay::test_an_interrupted_rebuild_leaves_the_old_overlay_in_use",
    }

    @staticmethod
    def defined(node_id: str) -> bool:
        """Whether `path::Class::test` names a test function defined directly in that class of that file."""
        path, cls, name = node_id.split("::")
        source = REPO / path
        if not source.is_file():
            return False
        tree = ast.parse(source.read_text(encoding="utf-8"))
        return any(
            isinstance(node, ast.ClassDef)
            and node.name == cls
            and any(
                isinstance(item, ast.FunctionDef) and item.name == name for item in node.body
            )
            for node in tree.body
        )

    def test_every_item_has_exactly_one_named_test(self) -> None:
        assert sorted(self.TESTS) == sorted(self.ITEMS)

    @pytest.mark.parametrize("item", ITEMS)
    def test_the_named_test_exists(self, item: str) -> None:
        assert self.defined(self.TESTS[item]), f"{item}: {self.TESTS[item]} is not defined"

    def test_a_name_that_is_not_defined_is_caught(self) -> None:
        path, cls, name = self.TESTS["recovery"].split("::")
        assert not self.defined(f"{path}::{cls}::{name}_renamed")
        assert not self.defined(f"{path}::NoSuchClass::{name}")
        assert not self.defined(f"no/such/file.py::{cls}::{name}")
