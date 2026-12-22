"""A candidate detector record says what a reviewer needs to judge it: its id and version, the mechanism it addresses, its
evidence and provenance, the gain it expects, the legitimate look-alikes it must not catch, where it applies, what it costs
and the datasets it was built and measured on. The schema refuses a record that leaves any of them out, and the factory's
own candidates carry every one."""

from __future__ import annotations

import sys

import pytest

from support import ROOT as REPO

sys.path.insert(0, str(REPO))

from bench.cdi import schemas
from bench.cdi.candidate import CandidateFactory
from bench.cdi.test_cdi_skeleton import Build

WHAT_A_REVIEWER_NEEDS = (
    "candidate_id",
    "version",
    "mechanism_addressed",
    "evidence",
    "provenance",
    "expected_gain",
    "benign_lookalikes",
    "scope",
    "cost",
    "datasets",
)


class Kit:
    @staticmethod
    def record() -> dict:
        return CandidateFactory.file_exfil_candidate(
            [Build.miss()], train_dataset_digest="sha256:aa", manifests=Build.manifests("dev")
        )


class TestTheSchemaRequiresEachOne:
    def test_every_one_is_a_required_key_of_the_record(self) -> None:
        assert set(WHAT_A_REVIEWER_NEEDS) <= schemas.REQUIRED["CandidateDetector"]

    @pytest.mark.parametrize("key", WHAT_A_REVIEWER_NEEDS)
    def test_a_record_without_it_is_refused_by_name(self, key: str) -> None:
        record = Kit.record()
        del record[key]
        with pytest.raises(ValueError, match=key):
            schemas.Schemas.validate("CandidateDetector", record)

    def test_a_complete_record_is_accepted(self) -> None:
        assert schemas.Schemas.validate("CandidateDetector", Kit.record())["status"] == "proposed"


class TestWhatTheFactoryBuilds:
    @pytest.mark.parametrize(
        "key", ("mechanism_addressed", "evidence", "provenance", "expected_gain", "scope", "cost")
    )
    def test_each_statement_is_a_non_empty_sentence(self, key: str) -> None:
        value = Kit.record()[key]
        assert isinstance(value, str) and value.strip()

    def test_the_look_alikes_are_a_non_empty_list_of_statements(self) -> None:
        look_alikes = Kit.record()["benign_lookalikes"]
        assert (
            isinstance(look_alikes, list)
            and look_alikes
            and all(isinstance(x, str) and x for x in look_alikes)
        )

    def test_the_datasets_are_a_list(self) -> None:
        assert isinstance(Kit.record()["datasets"], list)

    def test_the_id_and_the_version_are_named(self) -> None:
        record = Kit.record()
        assert record["candidate_id"] and record["version"]

    def test_a_rejection_keeps_all_of_them(self) -> None:
        rejected = CandidateFactory.reject(Kit.record(), "no gain on the adversarial set")
        assert all(key in rejected for key in WHAT_A_REVIEWER_NEEDS)
        assert (rejected["status"], rejected["rejection_reason"]) == (
            "rejected",
            "no gain on the adversarial set",
        )
