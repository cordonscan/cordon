"""The scheduled per-ecosystem retrain (bench/model/retrain_job.py): a run produces, for each ecosystem that is due, the
model, metrics.json and the training list's sha256; validation folds are grouped by family; the line is recalibrated on
fresh benign rows; a model that would lose a block or loosen the line is refused and the last one stays; held-out and
sealed rows are never trained on; and nothing it prints names a row."""

from __future__ import annotations

import json
import math
import sys
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar

import pytest
from bench.model.area import Contract
from bench.model.retrain_job import RetrainJob, Row

NOW = datetime(2026, 12, 14, 3, 0, tzinfo=UTC)


class StubTrainer:
    """A deterministic learner: the score is a logistic of `x` against the midpoint of the two labels' means. A
    `backwards` learner ranks them the wrong way round, so it lets through what a sound one blocked."""

    def __init__(self, backwards: bool = False) -> None:
        self.backwards = backwards
        self.fits = 0

    def fit(
        self,
        features: Sequence[Mapping[str, float]],
        labels: Sequence[int],
        seed: int,
        weights: Sequence[float] | None = None,
    ) -> dict[str, Any]:
        self.fits += 1
        self.weights = list(weights) if weights is not None else [1.0] * len(labels)
        self.labels = list(labels)
        self.xs = [f.get("x", 0.0) for f in features]

        def mean(label: int) -> float:
            pairs = [
                (x, w) for x, w, y in zip(self.xs, self.weights, labels, strict=True) if y == label
            ]
            return sum(x * w for x, w in pairs) / sum(w for _, w in pairs)

        mid = (mean(1) + mean(0)) / 2
        return {"kind": "stub", "mid": mid, "sign": -1.0 if self.backwards else 1.0}

    def score(
        self, model: Mapping[str, Any], features: Sequence[Mapping[str, float]]
    ) -> list[float]:
        return [
            1 / (1 + math.exp(-model["sign"] * (f.get("x", 0.0) - model["mid"]))) for f in features
        ]


class Kit:
    FRESH: ClassVar[int] = 400

    @staticmethod
    def rows(
        ecosystem: str = "npm", *, extra: Sequence[dict[str, Any]] = ()
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for i in range(60):
            out.append(
                {
                    "id": f"{ecosystem}-m{i}",
                    "ecosystem": ecosystem,
                    "family": f"mf{i // 3}",
                    "label": 1,
                    "split": "train",
                    "label_tier": "confirmed",
                    "features": {"x": 6.0 + (i % 5)},
                }
            )
        for i in range(120):
            out.append(
                {
                    "id": f"{ecosystem}-l{i}",
                    "ecosystem": ecosystem,
                    "family": f"lf{i}",
                    "label": 0,
                    "split": "train",
                    "established": True,
                    "features": {"x": float(i % 4)},
                }
            )
        for i in range(Kit.FRESH):
            out.append(
                {
                    "id": f"{ecosystem}-f{i}",
                    "ecosystem": ecosystem,
                    "family": f"ff{i}",
                    "label": 0,
                    "split": "fresh",
                    "features": {"x": (i % 40) / 10},
                }
            )
        return out + list(extra)

    @staticmethod
    def write(tmp_path: Path, rows: Sequence[dict[str, Any]]) -> Path:
        path = tmp_path / "rows.jsonl"
        path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        return path

    @staticmethod
    def job(tmp_path: Path, trainer: StubTrainer | None = None, now: datetime = NOW) -> RetrainJob:
        return RetrainJob(trainer or StubTrainer(), tmp_path / "models", now)


class TestARunProducesTheModelTheMetricsAndTheListDigest:
    def test_each_due_ecosystem_gets_all_three_and_its_run_record(self, tmp_path: Path) -> None:
        rows = Kit.rows("npm") + Kit.rows("pypi")
        path = Kit.write(tmp_path, rows)
        results = {r["ecosystem"]: r for r in Kit.job(tmp_path).run({"npm": path, "pypi": path})}
        for ecosystem in ("npm", "pypi"):
            assert results[ecosystem]["outcome"] == "accepted"
            out = tmp_path / "models" / ecosystem
            assert {p.name for p in out.iterdir()} == {
                "model.json",
                "metrics.json",
                "training_list.sha256",
                "run.json",
                "shadow.json",
            }
            train_ids = [
                r["id"] for r in rows if r["ecosystem"] == ecosystem and r["split"] == "train"
            ]
            assert (out / "training_list.sha256").read_text(
                encoding="utf-8"
            ).strip() == Contract.training_list_sha(train_ids)
            metrics = json.loads((out / "metrics.json").read_text(encoding="utf-8"))
            assert metrics["n_train"] == 180 and metrics["area"] == ecosystem
            assert metrics["recall_oof"][:2] == [60, 60] and metrics["folds"] == 5

    def test_an_ecosystem_with_no_rows_or_too_few_fresh_benign_is_not_retrained(
        self, tmp_path: Path
    ) -> None:
        rows = [
            r
            for r in Kit.rows("npm")
            if not (r["split"] == "fresh" and int(r["id"].split("-f")[1]) >= 50)
        ]
        results = {
            r["ecosystem"]: r for r in Kit.job(tmp_path).run({"npm": Kit.write(tmp_path, rows)})
        }
        assert results["npm"]["outcome"] == "not_retrained"
        assert {p.name for p in (tmp_path / "models" / "npm").iterdir()} == {"skipped.json"}


class TestTheSchedule:
    def test_an_ecosystem_retrains_only_when_its_interval_has_passed(self, tmp_path: Path) -> None:
        path = Kit.write(tmp_path, Kit.rows("npm"))
        Kit.job(tmp_path).run({"npm": path})
        soon = {
            r["ecosystem"]: r
            for r in Kit.job(tmp_path, now=NOW + timedelta(days=3)).run({"npm": path})
        }
        assert soon["npm"]["outcome"] == "not_due"
        later = {
            r["ecosystem"]: r
            for r in Kit.job(tmp_path, now=NOW + timedelta(days=7)).run({"npm": path})
        }
        assert later["npm"]["outcome"] == "accepted"
        ran = json.loads((tmp_path / "models" / "npm" / "run.json").read_text(encoding="utf-8"))[
            "ran_at"
        ]
        assert ran == (NOW + timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def test_rows_named_for_an_ecosystem_not_on_the_schedule_are_refused_whole(
        self, tmp_path: Path
    ) -> None:
        # Every ecosystem the scanner knows is on the schedule: a name that is none of them is refused.
        path = Kit.write(tmp_path, Kit.rows("cobol"))
        with pytest.raises(SystemExit, match="schedule"):
            Kit.job(tmp_path).run({"npm": path, "cobol": path})
        assert not (tmp_path / "models").exists()


class TestTheScheduleHoldsEveryEcosystem:
    def test_every_ecosystem_the_scanner_knows_and_the_loop_areas_are_on_it(self) -> None:
        from cordon_scanner.ecosystems.registry import EcosystemRegistry

        assert set(RetrainJob.SCHEDULE) == set(EcosystemRegistry.BY_ID) | {"mcp", "skills"}

    def test_a_known_ecosystem_with_no_rows_named_is_refused_not_skipped(
        self, tmp_path: Path
    ) -> None:
        results = {
            r["ecosystem"]: r
            for r in Kit.job(tmp_path).run({"npm": Kit.write(tmp_path, Kit.rows("npm"))})
        }
        assert results["cargo"] == {
            "ecosystem": "cargo",
            "outcome": "refused",
            "reason": "no rows volume named for this ecosystem",
        }


class TestEachEcosystemNeedsItsOwnRows:
    def test_a_scheduled_ecosystem_with_no_rows_named_is_refused_and_says_so(
        self, tmp_path: Path
    ) -> None:
        results = {
            r["ecosystem"]: r
            for r in Kit.job(tmp_path).run({"npm": Kit.write(tmp_path, Kit.rows("npm"))})
        }
        assert results["npm"]["outcome"] == "accepted"
        for ecosystem in ("pypi", "mcp", "skills"):
            assert results[ecosystem] == {
                "ecosystem": ecosystem,
                "outcome": "refused",
                "reason": "no rows volume named for this ecosystem",
            }
            assert not (tmp_path / "models" / ecosystem).exists()

    def test_an_ecosystem_named_twice_or_a_pair_without_a_path_is_refused(self) -> None:
        for pairs in (["npm=a", "npm=b"], ["npm"], ["=a"], ["npm="]):
            with pytest.raises(SystemExit, match="refused"):
                RetrainJob.named(pairs)
        assert RetrainJob.named(["npm=/r/n.jsonl"]) == {"npm": Path("/r/n.jsonl")}


class TestValidationIsGroupedByFamily:
    def test_no_family_is_on_both_sides_of_a_fold_and_every_row_is_validated_once(self) -> None:
        rows = [
            Row(id=r["id"], ecosystem="npm", family=r["family"], label=r["label"], split="train")
            for r in Kit.rows("npm")
            if r["split"] == "train"
        ]
        folds = RetrainJob.folds(rows, 5)
        assert sorted(i for f in folds for i in f) == list(range(len(rows)))
        for fold in folds:
            inside = {rows[i].family for i in fold}
            outside = {rows[i].family for f in folds if f is not fold for i in f}
            assert not inside & outside
        assert all(
            any(rows[i].label == 1 for i in f) and any(rows[i].label == 0 for i in f) for f in folds
        )


class TestTheLineIsRecalibratedOnFreshBenign:
    def test_the_line_flags_at_most_the_budget_of_fresh_benign(self) -> None:
        scores = [i / 1000 for i in range(1000)]
        line = RetrainJob.line(scores, 0.005)
        assert sum(1 for s in scores if s >= line) == 5
        assert sum(1 for s in scores if s >= RetrainJob.line(scores, 0.0)) == 0

    def test_the_recorded_fresh_flag_rate_is_within_the_budget(self, tmp_path: Path) -> None:
        Kit.job(tmp_path).run({"npm": Kit.write(tmp_path, Kit.rows("npm"))})
        flagged, n = json.loads(
            (tmp_path / "models" / "npm" / "metrics.json").read_text(encoding="utf-8")
        )["fresh_benign_flagged"][:2]
        assert n == Kit.FRESH and flagged <= math.floor(0.005 * n)


class TestTheGate:
    def test_a_retrain_that_would_unblock_what_the_last_model_blocked_is_refused_and_the_last_stays(
        self, tmp_path: Path
    ) -> None:
        path = Kit.write(tmp_path, Kit.rows("npm"))
        Kit.job(tmp_path).run({"npm": path})
        kept = (tmp_path / "models" / "npm" / "model.json").read_bytes()
        loose = {
            r["ecosystem"]: r
            for r in Kit.job(tmp_path, StubTrainer(backwards=True), NOW + timedelta(days=7)).run(
                {"npm": path}
            )
        }
        assert loose["npm"]["outcome"] == "refused" and "never-lose" in loose["npm"]["reason"]
        assert (tmp_path / "models" / "npm" / "model.json").read_bytes() == kept
        assert not (tmp_path / "models" / ".npm.staged").exists()


class Drift:
    @staticmethod
    def points(tmp_path: Path) -> list[dict[str, Any]]:
        path = tmp_path / "models" / "drift-npm.jsonl"
        return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()]

    @staticmethod
    def near_the_line(ecosystem: str = "npm") -> list[dict[str, Any]]:
        """The kit's rows with every fresh benign release scoring close to the first model's line."""
        return [
            {**r, "features": {"x": 3.85}} if r["split"] == "fresh" else r
            for r in Kit.rows(ecosystem)
        ]


class TestARetrainStartsInShadowAndIsWatchedForDrift:
    def test_an_accepted_model_is_in_shadow_and_the_first_drift_point_is_its_own_share(
        self, tmp_path: Path
    ) -> None:
        Kit.job(tmp_path).run({"npm": Kit.write(tmp_path, Kit.rows("npm"))})
        folder = tmp_path / "models" / "npm"
        shadow = json.loads((folder / "shadow.json").read_text(encoding="utf-8"))
        assert shadow["enforcement"] == "shadow" and shadow["promotion"] == "a separate decision"
        run = json.loads((folder / "run.json").read_text(encoding="utf-8"))
        (point,) = Drift.points(tmp_path)
        assert point["area"] == "npm" and point["scored"] == Kit.FRESH
        assert point["share"] == run["accepted_near_share"] == point["accepted_share"]
        assert point["state"] == "ok"

    def test_a_refused_retrain_still_adds_a_point_measured_on_the_model_in_force(
        self, tmp_path: Path
    ) -> None:
        Kit.job(tmp_path).run({"npm": Kit.write(tmp_path, Kit.rows("npm"))})
        later = Kit.job(tmp_path, StubTrainer(backwards=True), NOW + timedelta(days=8))
        results = later.run({"npm": Kit.write(tmp_path, Drift.near_the_line())})
        assert next(r for r in results if r["ecosystem"] == "npm")["outcome"] == "refused"
        first, second = Drift.points(tmp_path)
        assert second["window"] > first["window"]
        assert second["line"] == first["line"]
        assert second["accepted_share"] == first["share"]
        assert second["share"] == 1.0 and second["state"] == "drift"


class TestAnAreaWithTooLittleMalwareHasNoTreesOfItsOwn:
    def test_below_the_minimum_no_model_is_written_and_the_skip_says_why(
        self, tmp_path: Path
    ) -> None:
        rows = [
            r
            for r in Kit.rows("npm")
            if r["label"] == 0 or int(r["id"].split("-m")[1]) < RetrainJob.MIN_MALWARE - 1
        ]
        trainer = StubTrainer()
        results = Kit.job(tmp_path, trainer).run({"npm": Kit.write(tmp_path, rows)})
        npm = next(r for r in results if r["ecosystem"] == "npm")
        assert (
            npm["outcome"] == "not_retrained"
            and npm["train_malicious"] == RetrainJob.MIN_MALWARE - 1
        )
        assert npm["reason"] == RetrainJob.TOO_LITTLE_MALWARE
        assert trainer.fits == 0
        folder = tmp_path / "models" / "npm"
        assert {p.name for p in folder.iterdir()} == {"skipped.json"}
        assert (
            json.loads((folder / "skipped.json").read_text(encoding="utf-8"))["reason"]
            == npm["reason"]
        )

    def test_at_the_minimum_the_area_gets_its_own_trees(self, tmp_path: Path) -> None:
        rows = [
            r
            for r in Kit.rows("npm")
            if r["label"] == 0 or int(r["id"].split("-m")[1]) < RetrainJob.MIN_MALWARE
        ]
        results = Kit.job(tmp_path).run({"npm": Kit.write(tmp_path, rows)})
        assert next(r for r in results if r["ecosystem"] == "npm")["outcome"] == "accepted"

    def test_the_minimum_is_the_verdict_trainers_own(self) -> None:
        from support import ROOT

        sys.path.insert(0, str(ROOT / "bench" / "model"))
        from verdict_train import VerdictTrain

        assert RetrainJob.MIN_MALWARE == VerdictTrain.RECALL_LINE_MIN


class TestWhatIsNeverTrainedOn:
    def test_held_out_and_sealed_rows_are_never_fitted(self, tmp_path: Path) -> None:
        held = [
            {
                "id": f"h{i}",
                "ecosystem": "npm",
                "family": "hx",
                "label": 1,
                "split": s,
                "features": {"x": 99.0},
            }
            for i, s in enumerate(("heldout", "sealed"))
        ]
        Kit.job(tmp_path).run({"npm": Kit.write(tmp_path, Kit.rows("npm", extra=held))})
        metrics = json.loads(
            (tmp_path / "models" / "npm" / "metrics.json").read_text(encoding="utf-8")
        )
        assert metrics["n_train"] == 180

    def test_a_row_of_an_unknown_split_refuses_the_whole_file(self, tmp_path: Path) -> None:
        odd = [
            {
                "id": "o",
                "ecosystem": "npm",
                "family": "o",
                "label": 1,
                "split": "holdout",
                "features": {},
            }
        ]
        with pytest.raises(SystemExit, match="split"):
            Kit.job(tmp_path).run({"npm": Kit.write(tmp_path, Kit.rows("npm", extra=odd))})


class TestNothingPrintedNamesARow:
    def test_main_prints_counts_only(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch
    ) -> None:
        monkeypatch.setattr("bench.model.retrain_job.LightGbmTrainer", StubTrainer)
        path = Kit.write(tmp_path, Kit.rows("npm"))
        assert (
            RetrainJob.main(
                [
                    "--rows",
                    f"npm={path}",
                    "--models",
                    str(tmp_path / "models"),
                    "--now",
                    "2026-12-14T03:00:00Z",
                ]
            )
            == 0
        )
        printed = capsys.readouterr().out
        assert (
            "npm-m" not in printed
            and "npm-l" not in printed
            and "mf" not in printed
            and '"x"' not in printed
        )
