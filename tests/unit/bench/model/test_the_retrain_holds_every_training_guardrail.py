"""The training guardrails, one test each, against the trainer that ships a model (`bench/model/retrain_job.py`):

1. only trusted labels train: a malicious row of an unconfirmed tier, or a legitimate row of a package not established,
   is left out of the fit and counted by reason;
2. per-family influence is capped: one large family weighs no more than `FAMILY_SHARE` of its label's fitted rows;
3. benign training only from established packages: a legitimate row that is not established never reaches the fit;
4. held-out frozen and hashed: held-out and sealed rows never reach the fit, and the run records the sha256 of the rows
   it read, so a changed rows file is a different run;
5. nothing attacker-controlled lowers a finding: a model that would let through what the last one blocked is refused
   and the last model stays."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from datetime import timedelta
from pathlib import Path
from typing import Any

from bench.model.retrain_job import RetrainJob

from unit.bench.model.test_the_scheduled_retrain_writes_a_gated_model_per_ecosystem import (
    NOW,
    Kit,
    StubTrainer,
)


class Fit:
    @staticmethod
    def run(tmp_path: Path, extra: Sequence[dict[str, Any]], trainer: StubTrainer | None = None):
        trainer = trainer or StubTrainer()
        path = Kit.write(tmp_path, Kit.rows("npm", extra=extra))
        results = Kit.job(tmp_path, trainer).run({"npm": path})
        return trainer, results[[r["ecosystem"] for r in results].index("npm")], path

    @staticmethod
    def row(i: int, label: int, **fields: Any) -> dict[str, Any]:
        return {
            "id": f"x{label}-{i}",
            "ecosystem": "npm",
            "family": f"xf{label}-{i}",
            "label": label,
            "split": "train",
            "features": {"x": 77.0},
            **fields,
        }


class TestOnlyTrustedLabelsTrain:
    def test_a_malicious_row_of_an_unconfirmed_tier_is_left_out_and_counted(
        self, tmp_path: Path
    ) -> None:
        extra = [
            Fit.row(0, 1, label_tier="silver"),
            Fit.row(1, 1),
            Fit.row(2, 1, label_tier="corroborated"),
        ]
        trainer, result, _ = Fit.run(tmp_path, extra)
        assert result["outcome"] == "accepted"
        assert result["train_left_out"] == {"label_tier_none": 1, "label_tier_silver": 1}
        assert trainer.xs.count(77.0) == 1


class TestOneFamilyCannotSetTheModel:
    def test_a_large_family_shares_its_capped_weight(self, tmp_path: Path) -> None:
        campaign = [
            {
                **Fit.row(i, 1, label_tier="confirmed"),
                "family": "one-campaign",
                "features": {"x": 50.0},
            }
            for i in range(40)
        ]
        trainer, result, _ = Fit.run(tmp_path, campaign)
        assert result["outcome"] == "accepted"
        weights = [
            w
            for w, x, y in zip(trainer.weights, trainer.xs, trainer.labels, strict=True)
            if y == 1 and x == 50.0
        ]
        malicious = trainer.labels.count(1)
        assert len(weights) == 40
        assert abs(sum(weights) - RetrainJob.FAMILY_SHARE * malicious) < 1e-9
        metrics = json.loads(
            (tmp_path / "models" / "npm" / "metrics.json").read_text(encoding="utf-8")
        )
        assert metrics["families_capped"] == 1
        assert metrics["largest_family_share"] == 40 / malicious
        others = [
            w
            for w, x, y in zip(trainer.weights, trainer.xs, trainer.labels, strict=True)
            if y == 1 and x != 50.0
        ]
        assert set(others) == {1.0}

    def test_small_families_keep_their_full_weight(self, tmp_path: Path) -> None:
        rows, _ = RetrainJob.load(Kit.write(tmp_path, Kit.rows("npm")))
        weights, capped = RetrainJob.weights([r for r in rows if r.split == "train"])
        assert capped == 0 and set(weights) == {1.0}

    def test_a_run_short_of_trusted_rows_says_the_labels_are_not_tiered(
        self, tmp_path: Path
    ) -> None:
        rows = [
            {k: v for k, v in r.items() if k not in ("label_tier", "established")}
            for r in Kit.rows("npm")
        ]
        results = Kit.job(tmp_path).run({"npm": Kit.write(tmp_path, rows)})
        npm = next(r for r in results if r["ecosystem"] == "npm")
        assert npm["outcome"] == "not_retrained"
        assert npm["reason"] == "kept last model: labels not tiered"
        assert npm["train_left_out"] == {"label_tier_none": 60, "legit_not_established": 120}

    def test_the_skip_is_kept_beside_the_model_and_the_clock_is_unchanged(
        self, tmp_path: Path
    ) -> None:
        Kit.job(tmp_path).run({"npm": Kit.write(tmp_path, Kit.rows("npm"))})
        folder = tmp_path / "models" / "npm"
        run_before = (folder / "run.json").read_bytes()
        later = NOW + timedelta(days=8)
        rows = [
            {k: v for k, v in r.items() if k not in ("label_tier", "established")}
            for r in Kit.rows("npm")
        ]
        Kit.job(tmp_path, now=later).run({"npm": Kit.write(tmp_path, rows)})
        skipped = json.loads((folder / "skipped.json").read_text(encoding="utf-8"))
        assert skipped == {
            "at": later.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "reason": "kept last model: labels not tiered",
            "train_left_out": {"label_tier_none": 60, "legit_not_established": 120},
        }
        assert (folder / "run.json").read_bytes() == run_before
        assert Kit.job(tmp_path, now=later).due("npm")


class TestBenignTrainingOnlyFromEstablishedPackages:
    def test_a_legitimate_row_not_established_never_reaches_the_fit(self, tmp_path: Path) -> None:
        extra = [Fit.row(0, 0), Fit.row(1, 0, established="yes"), Fit.row(2, 0, established=True)]
        trainer, result, _ = Fit.run(tmp_path, extra)
        assert result["train_left_out"] == {"legit_not_established": 2}
        assert trainer.xs.count(77.0) == 1


class TestTheHeldOutIsNeverFittedAndTheRowsAreHashed:
    def test_held_rows_never_reach_the_fit_and_the_run_records_the_rows_sha256(
        self, tmp_path: Path
    ) -> None:
        held = [
            {**Fit.row(i, 1, label_tier="confirmed"), "split": s}
            for i, s in enumerate(("heldout", "sealed"))
        ]
        trainer, result, path = Fit.run(tmp_path, held)
        assert result["outcome"] == "accepted"
        assert 77.0 not in trainer.xs
        run = json.loads((tmp_path / "models" / "npm" / "run.json").read_text(encoding="utf-8"))
        assert run["rows_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()


class TestNothingAttackerControlledLowersAFinding:
    def test_a_model_that_lets_through_what_the_last_one_blocked_is_refused(
        self, tmp_path: Path
    ) -> None:
        Fit.run(tmp_path, [])
        before = (tmp_path / "models" / "npm" / "model.json").read_bytes()
        later = Kit.job(tmp_path, StubTrainer(backwards=True), NOW + timedelta(days=8))
        result = later.run({"npm": Kit.write(tmp_path, Kit.rows("npm"))})
        npm = next(r for r in result if r["ecosystem"] == "npm")
        assert npm["outcome"] == "refused"
        assert (tmp_path / "models" / "npm" / "model.json").read_bytes() == before
