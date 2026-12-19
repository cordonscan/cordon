"""SI-Q10: a miss's dataset membership is read from the dataset manifests, never stored on the miss. Moving an artifact
from one manifest to another moves the miss's membership with no edit to the miss; an artifact two splits list is a
leak and asking for its membership says so; an artifact no manifest lists has none."""

from __future__ import annotations

import copy

import pytest
from bench.cdi.manifests import ManifestConflict, Manifests


class Kit:
    DIGEST = "sha256:" + "ab" * 32

    @staticmethod
    def miss() -> dict:
        return {"miss_id": "miss:1", "artifact_digest": Kit.DIGEST, "mechanism": "reading gap"}

    @staticmethod
    def manifest(split: str, *digests: str) -> dict:
        return {"split": split, "artifacts": list(digests)}


class TestMembershipComesFromTheManifests:
    def test_changing_a_manifest_changes_the_membership_with_no_edit_to_the_miss(self) -> None:
        miss = Kit.miss()
        before = copy.deepcopy(miss)
        in_eval = Manifests([Kit.manifest("eval", Kit.DIGEST), Kit.manifest("train")])
        moved = Manifests([Kit.manifest("eval"), Kit.manifest("train", Kit.DIGEST)])
        assert in_eval.of_miss(miss) == "eval"
        assert moved.of_miss(miss) == "train"
        assert miss == before and "dataset_membership" not in miss

    def test_an_artifact_two_splits_list_is_a_leak_not_a_choice(self) -> None:
        both = Manifests([Kit.manifest("eval", Kit.DIGEST), Kit.manifest("train", Kit.DIGEST)])
        with pytest.raises(ManifestConflict):
            both.of_miss(Kit.miss())

    def test_an_artifact_no_manifest_lists_has_no_membership(self) -> None:
        assert Manifests([Kit.manifest("eval", "sha256:" + "cd" * 32)]).of_miss(Kit.miss()) is None
