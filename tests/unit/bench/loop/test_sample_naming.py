"""A candidate that only names a sample is refused when a behavioural route exists; exact indicators are kept apart from
general capabilities. On fact vectors and hand-made records only: no package and no sample is read."""

from __future__ import annotations

import sys
from typing import Any

import pytest
from test_census import Kit as CensusKit
from test_loop_run import Window

from support import ROOT as REPO

sys.path.insert(0, str(REPO))

from bench.cdi.candidate import (
    FILE_EXFIL_RULE_PACK,
    INDICATOR_PREFIXES,
    CandidateFactory,
    FactoryRejection,
)
from bench.cdi.loop_run import LoopRun
from bench.cdi.test_cdi_skeleton import Build

INDICATOR_PACK = {**FILE_EXFIL_RULE_PACK, "id": "cdi.indicator.one", "signal": "hash.sha256:abc123"}


class Make:
    @staticmethod
    def kwargs(rule_pack: dict[str, Any]) -> dict[str, Any]:
        return {
            "candidate_id": "cdi.test.candidate",
            "version": "1.0.0",
            "kind": "rule",
            "lane": "rule_pack",
            "manifests": Build.manifests("dev"),
            "mechanism_addressed": "a mechanism",
            "evidence": "evidence",
            "provenance": "provenance",
            "expected_gain": "a gain",
            "benign_lookalikes": ["a lookalike"],
            "scope": "scope",
            "cost": "cost",
            "train_dataset_digest": "sha256:aa",
            "limits": "limits",
            "rollback_conditions": "rollback",
            "compatibility": {"min_scanner_version": "0.7.0", "rule_schema_version": "1.0.0"},
            "rule_pack": rule_pack,
        }

    @staticmethod
    def records(facts: dict[str, Any]) -> list[dict[str, Any]]:
        return [Window.malicious("miss-1", content="own", digest="abc123", facts=facts)]

    @classmethod
    def by_the_loop(cls, rule_pack: dict[str, Any], facts: dict[str, Any]) -> dict[str, Any]:
        return LoopRun.make(
            cls.records(facts), CensusKit.legit(), [Build.miss()], **cls.kwargs(rule_pack)
        )


class TestWhatNamesASample:
    @pytest.mark.parametrize("prefix", INDICATOR_PREFIXES)
    def test_a_signal_that_is_an_exact_indicator_names_a_sample(self, prefix: str) -> None:
        assert (
            CandidateFactory.names_a_sample({**INDICATOR_PACK, "signal": f"{prefix}anything"})
            is True
        )

    @pytest.mark.parametrize(
        "signal", ["agent.intent.file-exfil", "capability.spawn-egress", "hook.postinstall", ""]
    )
    def test_a_capability_or_an_intent_does_not(self, signal: str) -> None:
        assert CandidateFactory.names_a_sample({**FILE_EXFIL_RULE_PACK, "signal": signal}) is False

    def test_a_pack_with_no_signal_or_no_pack_names_nothing(self) -> None:
        assert CandidateFactory.names_a_sample({}) is False
        assert CandidateFactory.names_a_sample(None) is False


class TestRefusedWhenABehaviouralRouteExists:
    def test_the_factory_refuses_an_indicator_pack_when_told_a_behavioural_route_exists(
        self,
    ) -> None:
        with pytest.raises(FactoryRejection, match="only names a sample is refused"):
            CandidateFactory.make_candidate(
                source_misses=[Build.miss()], behavioural_route=True, **Make.kwargs(INDICATOR_PACK)
            )

    def test_without_that_knowledge_the_factory_behaves_as_it_did(self) -> None:
        assert CandidateFactory.make_candidate(
            source_misses=[Build.miss()], **Make.kwargs(INDICATOR_PACK)
        )

    def test_a_behavioural_pack_is_accepted_whether_or_not_a_route_exists(self) -> None:
        for route in (True, False):
            assert CandidateFactory.make_candidate(
                source_misses=[Build.miss()],
                behavioural_route=route,
                **Make.kwargs(FILE_EXFIL_RULE_PACK),
            )


class TestThroughTheLoop:
    def test_a_sample_naming_candidate_is_refused_when_the_census_finds_facts_that_separate_the_miss(
        self,
    ) -> None:
        with pytest.raises(FactoryRejection, match="behavioural route"):
            Make.by_the_loop(INDICATOR_PACK, CensusKit.separable())

    def test_the_same_candidate_is_allowed_when_no_fact_separates_the_miss_from_legitimate_releases(
        self,
    ) -> None:
        assert Make.by_the_loop(INDICATOR_PACK, CensusKit.contained())

    def test_a_capability_candidate_is_allowed_where_facts_separate_the_miss(self) -> None:
        assert Make.by_the_loop(FILE_EXFIL_RULE_PACK, CensusKit.separable())

    def test_the_route_is_found_for_the_misses_facts_alone(self) -> None:
        found = LoopRun.behavioural_digests(Make.records(CensusKit.separable()), CensusKit.legit())
        none = LoopRun.behavioural_digests(Make.records(CensusKit.contained()), CensusKit.legit())
        assert found == {"abc123"} and none == frozenset()

    def test_the_loops_guards_still_apply_to_the_same_call(self) -> None:
        records = [
            Window.malicious(
                "renamed", content="shared", digest="abc123", facts=CensusKit.contained()
            ),
            Window.malicious(
                "sealed", split="sealed", content="shared", facts=CensusKit.contained()
            ),
        ]
        with pytest.raises(FactoryRejection, match="its family has a member outside train and dev"):
            LoopRun.make(records, CensusKit.legit(), [Build.miss()], **Make.kwargs(INDICATOR_PACK))
