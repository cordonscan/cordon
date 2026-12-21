#!/usr/bin/env python3
"""The scheduled per-ecosystem retrain (00-DESIGN 3): each ecosystem's model retrains on its schedule from the growing
train split, is validated on folds grouped by family, has its line recalibrated on fresh benign releases, and is
written (the model, `metrics.json` and the training list's sha256) only when the gate lets it through.

Runs ONLY inside safe-run (--network none), never on the host, over masked feature rows (numbers and labels; no code,
text or names), each ecosystem's rows volume read-only under /rows and the models volume at /models:

    python -I /code/bench/model/train.py --area retrain --rows npm=/rows/npm/rows.jsonl --models /models [--now ...]

Like every trainer it runs only when `train.py` started it (`area.EntryPoint`): run on its own it is refused.

Each ecosystem's rows are named apart (`--rows ECOSYSTEM=PATH`, once per ecosystem): a scheduled ecosystem whose rows
are not named is refused, and the run says so; a name the schedule does not hold is refused whole.

A row is `{id, ecosystem, family, label (1 malicious, 0 legitimate), split, features: {name: number}}`, and a train row
also says where its label came from: `label_tier` for a malicious one, `established` for a legitimate one. The split says
what a row may be used for, and the job holds to it:
  train     the growing train split: the only rows a model is fitted on
  fresh     benign releases newer than the train split: the line is recalibrated on these, never fitted on
  heldout, sealed and anything else: never read here; a row of those kinds marked train is refused whole

Only a trusted label trains: a malicious train row whose `label_tier` is confirmed or corroborated (the leakage gate's
tiers, `bench.cdi.leakage.Leakage`), a legitimate one whose package is `established` (`bench.model.established`). Every
other train row is left out and counted by reason. No family weighs more than `FAMILY_SHARE` of its label's fitted rows:
its rows share that weight, so one large campaign cannot set the model alone.

An ecosystem gets trees of its own only where there is enough malware to separate it: with fewer than
`MIN_MALWARE` trusted malicious train rows (the verdict trainer's `RECALL_LINE_MIN`, the fewest it places a line on) it
is not retrained, keeps the shared model, and stays add-only; `skipped.json` says so.

Per ecosystem, when it is due (`SCHEDULE` days since its last accepted run, read from `<models>/<ecosystem>/run.json`;
an ecosystem never run is due):
  1. folds: StratifiedGroupKFold-like, by family, so no family is on both sides of a fold; the out-of-fold scores give
     recall and the legitimate flag rate, each with a Wilson interval, per fold and pooled;
  2. the model is fitted on every train row;
  3. the line: the lowest score that flags at most `FPR` of the fresh benign rows; its flag rate and Wilson upper bound
     on them are recorded. Without enough fresh benign rows (`MIN_FRESH`) the ecosystem is not retrained;
  4. the gate (`RetrainEntry`, `bench.cdi.retrain.RetrainCheck`): every malicious train row the last model blocked must
     stay blocked, and the line may not block more of the established legitimate rows than the last one did. A refused
     model writes nothing and the last model stays;
  5. written to `<models>/<ecosystem>/`: model.json, metrics.json, training_list.sha256, run.json (when it ran,
     the line, the rows file's sha256 and the share of fresh benign near the line at acceptance), and shadow.json: a
     retrained model starts in shadow and blocks nothing; promotion is a separate decision;
  6. the drift watch (`bench.cdi.drift`): each run that scores the fresh benign rows adds one point to
     `<models>/drift-<ecosystem>.jsonl` (kept beside the model folder, which an accepted run replaces): the share near
     the line of the model in force after the run, against its share at acceptance.

It prints counts only: per ecosystem, due or not, rows by split and label, the pooled recall and legit rate, the line's
fresh flag rate, accepted or refused and why. Never a row, an id or a feature value.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar, Protocol

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bench.cdi.drift import DriftSeries  # noqa: E402
from bench.cdi.leakage import Leakage  # noqa: E402
from bench.model.retrain_entry import RetrainEntry  # noqa: E402
from bench.model.retrain_entry import RetrainRefused
from cordon_scanner.ecosystems.registry import EcosystemRegistry  # noqa: E402


@dataclass(frozen=True)
class Row:
    id: str
    ecosystem: str
    family: str
    label: int
    split: str
    features: dict[str, float] = field(default_factory=dict)
    label_tier: str = ""
    established: bool = False


class Trainer(Protocol):
    def fit(
        self,
        features: Sequence[Mapping[str, float]],
        labels: Sequence[int],
        seed: int,
        weights: Sequence[float] | None = None,
    ) -> dict[str, Any]: ...

    def score(
        self, model: Mapping[str, Any], features: Sequence[Mapping[str, float]]
    ) -> list[float]: ...


class LightGbmTrainer:
    """The code model's learner (`train.py`'s parameters), over the rows' named features."""

    def fit(
        self,
        features: Sequence[Mapping[str, float]],
        labels: Sequence[int],
        seed: int,
        weights: Sequence[float] | None = None,
    ) -> dict[str, Any]:
        import lightgbm as lgb
        import numpy as np

        names = sorted({name for row in features for name in row})
        matrix = np.array([[row.get(n, 0.0) for n in names] for row in features], dtype=float)
        from bench.model.train import PARAMS

        booster = lgb.train(
            {**PARAMS, "seed": seed, "verbose": -1},
            lgb.Dataset(
                matrix, label=list(labels), weight=None if weights is None else list(weights)
            ),
            300,
        )
        return {"kind": "lightgbm", "features": names, "text": booster.model_to_string()}

    def score(
        self, model: Mapping[str, Any], features: Sequence[Mapping[str, float]]
    ) -> list[float]:
        import lightgbm as lgb
        import numpy as np

        names = list(model["features"])
        matrix = np.array([[row.get(n, 0.0) for n in names] for row in features], dtype=float)
        return [float(s) for s in lgb.Booster(model_str=model["text"]).predict(matrix)]


class RetrainJob:
    #: The loop's areas beside the registry's ecosystems.
    LOOP_AREAS: ClassVar[tuple[str, ...]] = ("mcp", "skills")
    #: Days between retrains of each ecosystem: every one the scanner knows, and the loop's areas. One with no rows named
    #: is refused and says so; it is never left off the schedule.
    SCHEDULE: ClassVar[dict[str, int]] = dict.fromkeys(
        (*sorted(EcosystemRegistry.BY_ID), *LOOP_AREAS), 7
    )
    FOLDS: ClassVar[int] = 5
    FPR: ClassVar[float] = 0.005
    MIN_FRESH: ClassVar[int] = 200
    SEED: ClassVar[int] = 20261214
    Z: ClassVar[float] = 1.959963984540054
    NEVER_TRAIN: ClassVar[frozenset[str]] = frozenset({"heldout", "sealed"})
    #: The fewest trusted malicious train rows an ecosystem needs for trees of its own (`VerdictTrain.RECALL_LINE_MIN`).
    MIN_MALWARE: ClassVar[int] = 30
    #: The most of its label's fitted weight one family may carry.
    FAMILY_SHARE: ClassVar[float] = 0.05

    def __init__(self, trainer: Trainer, models: Path, now: datetime) -> None:
        self.trainer = trainer
        self.models = models
        self.now = now

    # -- reading ----------------------------------------------------------------------------------

    @staticmethod
    def load(path: Path) -> tuple[list[Row], str]:
        """The rows and the file's sha256. A row of a split that is never trained on is kept out; a row whose split
        is not one of the known ones is refused whole, so a mislabelled held-out row cannot slip into training."""
        raw = path.read_bytes()
        rows: list[Row] = []
        for line in raw.decode().splitlines():
            if not line.strip():
                continue
            data = json.loads(line)
            split = str(data["split"])
            if split not in ("train", "fresh", *RetrainJob.NEVER_TRAIN):
                raise SystemExit("refused: a row's split is not train, fresh, heldout or sealed")
            if split in RetrainJob.NEVER_TRAIN:
                continue
            label = int(data["label"])
            if label not in (0, 1):
                raise SystemExit("refused: a row's label is not 0 or 1")
            rows.append(
                Row(
                    id=str(data["id"]),
                    ecosystem=str(data["ecosystem"]),
                    family=str(data.get("family") or data["id"]),
                    label=label,
                    split=split,
                    features={
                        str(k): float(v) for k, v in dict(data.get("features") or {}).items()
                    },
                    label_tier=str(data.get("label_tier") or ""),
                    established=data.get("established") is True,
                )
            )
        if len({r.id for r in rows}) != len(rows):
            raise SystemExit("refused: a row id is given twice")
        return rows, hashlib.sha256(raw).hexdigest()

    # -- what may train -------------------------------------------------------------------------

    @staticmethod
    def trusted(rows: Sequence[Row]) -> tuple[list[Row], dict[str, int]]:
        """The train rows whose label may train, and the count of each reason the rest were left out."""
        kept: list[Row] = []
        left: dict[str, int] = defaultdict(int)
        for row in rows:
            if row.label == 1:
                reasons = Leakage.reasons("train", row.label_tier or "none")
            else:
                reasons = () if row.established else ("legit_not_established",)
            if reasons:
                for reason in reasons:
                    left[reason] += 1
            else:
                kept.append(row)
        return kept, dict(sorted(left.items()))

    @classmethod
    def weights(cls, rows: Sequence[Row]) -> tuple[list[float], int]:
        """Each row's fit weight, and how many families were capped: a family's rows together weigh at most
        `FAMILY_SHARE` of its label's rows (never less than one row's weight), shared equally among them. The weight
        a cap trims goes to no one: every other family keeps exactly its own."""
        sizes: dict[tuple[int, str], int] = defaultdict(int)
        per_label: dict[int, int] = defaultdict(int)
        for row in rows:
            sizes[(row.label, row.family)] += 1
            per_label[row.label] += 1
        cap = {label: max(1.0, cls.FAMILY_SHARE * n) for label, n in per_label.items()}
        capped = sum(1 for (label, _), n in sizes.items() if n > cap[label])
        return [min(1.0, cap[r.label] / sizes[(r.label, r.family)]) for r in rows], capped

    TOO_LITTLE_MALWARE: ClassVar[str] = (
        "too little malware to separate the area: no trees of its own; it keeps the shared model, add-only"
    )

    @classmethod
    def separable(cls, train: Sequence[Row]) -> bool:
        """Whether the ecosystem has enough trusted malicious train rows for trees of its own."""
        return sum(r.label for r in train) >= cls.MIN_MALWARE

    @classmethod
    def shortfall(cls, fresh: Sequence[Row], left_out: Mapping[str, int]) -> str:
        """Why an ecosystem was not retrained. Train rows short because their labels were left out untrusted are not a
        shortage of data: the run says the last model is kept for that reason."""
        if len(fresh) >= cls.MIN_FRESH and left_out:
            return "kept last model: labels not tiered"
        return "too few fresh benign or train rows of each label"

    def skipped(self, ecosystem: str, result: Mapping[str, Any]) -> None:
        """Keep why an ecosystem was not retrained in `skipped.json` beside its model: the reason, the left-out counts
        and the time. It is never `run.json`, which the schedule reads, so a skip leaves the clock where it was."""
        folder = self.models / ecosystem
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "skipped.json").write_text(
            json.dumps(
                {
                    "at": self.now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "reason": result["reason"],
                    "train_left_out": result.get("train_left_out", {}),
                },
                sort_keys=True,
            ),
            encoding="utf-8",
        )

    @staticmethod
    def largest_share(rows: Sequence[Row]) -> float:
        """The largest share of its label's rows one family holds, before the cap."""
        sizes: dict[tuple[int, str], int] = defaultdict(int)
        per_label: dict[int, int] = defaultdict(int)
        for row in rows:
            sizes[(row.label, row.family)] += 1
            per_label[row.label] += 1
        return max((n / per_label[label] for (label, _), n in sizes.items()), default=0.0)

    # -- the schedule -----------------------------------------------------------------------------

    def last_run(self, ecosystem: str) -> dict[str, Any] | None:
        path = self.models / ecosystem / "run.json"
        return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None

    def due(self, ecosystem: str) -> bool:
        every = self.SCHEDULE[ecosystem]
        last = self.last_run(ecosystem)
        if last is None:
            return True
        ran = datetime.fromisoformat(str(last["ran_at"]).replace("Z", "+00:00"))
        return self.now - ran >= timedelta(days=every)

    # -- the measures -----------------------------------------------------------------------------

    @classmethod
    def wilson(cls, k: int, n: int) -> tuple[float, float]:
        if n <= 0:
            return 0.0, 1.0
        z2 = cls.Z * cls.Z
        p = k / n
        centre = p + z2 / (2 * n)
        half = cls.Z * math.sqrt(p * (1 - p) / n + z2 / (4 * n * n))
        return max(0.0, (centre - half) / (1 + z2 / n)), min(1.0, (centre + half) / (1 + z2 / n))

    @classmethod
    def folds(cls, rows: Sequence[Row], k: int) -> list[list[int]]:
        """Indices of each validation fold, grouped by family (a family is in exactly one fold) and balanced by label:
        families are dealt, largest first, to the fold with the fewest rows of the family's majority label."""
        by_family: dict[str, list[int]] = defaultdict(list)
        for i, row in enumerate(rows):
            by_family[row.family].append(i)
        order = sorted(
            by_family,
            key=lambda f: (
                -len(by_family[f]),
                hashlib.sha256(f"{cls.SEED}:{f}".encode()).hexdigest(),
            ),
        )
        folds: list[list[int]] = [[] for _ in range(k)]
        counts = [[0, 0] for _ in range(k)]
        for family in order:
            members = by_family[family]
            label = round(sum(rows[i].label for i in members) / len(members))
            target = min(range(k), key=lambda j: (counts[j][label], len(folds[j]), j))
            folds[target].extend(members)
            for i in members:
                counts[target][rows[i].label] += 1
        return [sorted(f) for f in folds if f]

    @staticmethod
    def line(fresh_scores: Sequence[float], fpr: float) -> float:
        """The lowest line that flags at most `fpr` of the fresh benign scores (a score at or above the line flags)."""
        ordered = sorted(fresh_scores, reverse=True)
        allowed = math.floor(fpr * len(ordered))
        if allowed >= len(ordered):
            return 0.0
        return math.nextafter(ordered[allowed], math.inf)

    # -- one ecosystem ----------------------------------------------------------------------------

    def retrain(self, ecosystem: str, rows: Sequence[Row], rows_sha: str) -> dict[str, Any]:
        mine = [r for r in rows if r.ecosystem == ecosystem]
        train, left_out = self.trusted([r for r in mine if r.split == "train"])
        fresh = [r for r in mine if r.split == "fresh" and r.label == 0]
        summary: dict[str, Any] = {
            "ecosystem": ecosystem,
            "train": len(train),
            "train_left_out": left_out,
            "train_malicious": sum(r.label for r in train),
            "fresh_benign": len(fresh),
        }
        if len(fresh) < self.MIN_FRESH or not train or len({r.label for r in train}) < 2:
            result = {**summary, "outcome": "not_retrained", "reason": self.shortfall(fresh, left_out)}
            self.skipped(ecosystem, result)
            return result
        if not self.separable(train):
            result = {**summary, "outcome": "not_retrained", "reason": self.TOO_LITTLE_MALWARE}
            self.skipped(ecosystem, result)
            return result
        weights, capped = self.weights(train)
        oof: dict[int, float] = {}
        per_fold = []
        for held in self.folds(train, self.FOLDS):
            held_set = set(held)
            fit_rows = [r for i, r in enumerate(train) if i not in held_set]
            if len({r.label for r in fit_rows}) < 2:
                continue
            model = self.trainer.fit(
                [r.features for r in fit_rows],
                [r.label for r in fit_rows],
                self.SEED,
                weights=[w for i, w in enumerate(weights) if i not in held_set],
            )
            for i, s in zip(
                held, self.trainer.score(model, [train[i].features for i in held]), strict=True
            ):
                oof[i] = s
            per_fold.append(len(held))
        model = self.trainer.fit(
            [r.features for r in train], [r.label for r in train], self.SEED, weights=weights
        )
        fresh_scores = self.trainer.score(model, [r.features for r in fresh])
        line = self.line(fresh_scores, self.FPR)
        flagged = sum(1 for s in fresh_scores if s >= line)
        mal = [i for i, r in enumerate(train) if r.label == 1 and i in oof]
        leg = [i for i, r in enumerate(train) if r.label == 0 and i in oof]
        caught = sum(1 for i in mal if oof[i] >= line)
        false_alarms = sum(1 for i in leg if oof[i] >= line)
        metrics = {
            "folds": len(per_fold),
            "fold_sizes": per_fold,
            "families": len({r.family for r in train}),
            "families_capped": capped,
            "largest_family_share": self.largest_share(train),
            "family_share": self.FAMILY_SHARE,
            "train_left_out": left_out,
            "recall_oof": [caught, len(mal), *self.wilson(caught, len(mal))],
            "legit_flag_rate_oof": [false_alarms, len(leg), *self.wilson(false_alarms, len(leg))],
            "line": line,
            "fpr_budget": self.FPR,
            "fresh_benign_flagged": [flagged, len(fresh), *self.wilson(flagged, len(fresh))],
            "rows_sha256": rows_sha,
        }
        gate_rows = list(train)
        new_scores = dict(
            zip(
                [r.id for r in gate_rows],
                self.trainer.score(model, [r.features for r in gate_rows]),
                strict=True,
            )
        )
        old = self.previous(ecosystem)
        old_scores: dict[str, float] = {}
        old_line = 1.0
        if old is not None:
            old_model, old_line = old
            old_scores = dict(
                zip(
                    [r.id for r in gate_rows],
                    self.trainer.score(old_model, [r.features for r in gate_rows]),
                    strict=True,
                )
            )
        never_lose = [
            r.id for r in gate_rows if r.label == 1 and old_scores.get(r.id, -1.0) >= old_line
        ]
        established = [r.id for r in gate_rows if r.label == 0]
        out = self.models / ecosystem
        staged = self.models / f".{ecosystem}.staged"
        try:
            RetrainEntry.run(
                staged,
                area=ecosystem,
                seed=self.SEED,
                train_ids=[r.id for r in train],
                model={**model, "line": line},
                metrics=metrics,
                old_scores=old_scores,
                old_line=old_line,
                new_scores=new_scores,
                new_line=line,
                never_lose=never_lose,
                scores_by_area=({ecosystem: old_scores}, {ecosystem: new_scores})
                if old is not None
                else None,
                lines_by_area=({ecosystem: old_line}, {ecosystem: line})
                if old is not None
                else None,
                established=established,
            )
        except RetrainRefused as refused:
            self.clear(staged)
            if old is not None:
                old_fresh = self.trainer.score(old[0], [r.features for r in fresh])
                self.drift(ecosystem, old_fresh, old_line, self.accepted_share(ecosystem))
            return {**summary, "outcome": "refused", "reason": str(refused), **self.counts(metrics)}
        near_share = DriftSeries(line).near(fresh_scores)
        (staged / "run.json").write_text(
            json.dumps(
                {
                    "ran_at": self.now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "line": line,
                    "rows_sha256": rows_sha,
                    "accepted_near_share": near_share[0] / near_share[1],
                }
            ),
            encoding="utf-8",
        )
        self.shadow(staged, line)
        self.clear(out)
        staged.rename(out)
        self.drift(ecosystem, fresh_scores, line, near_share[0] / near_share[1])
        return {**summary, "outcome": "accepted", **self.counts(metrics)}

    def shadow(self, folder: Path, line: float) -> None:
        """A retrained model starts in shadow: it scores beside the scanner and blocks nothing until it is promoted."""
        (folder / "shadow.json").write_text(
            json.dumps(
                {
                    "enforcement": "shadow",
                    "since": self.now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "line": line,
                    "promotion": "a separate decision",
                },
                sort_keys=True,
            ),
            encoding="utf-8",
        )

    def accepted_share(self, ecosystem: str) -> float | None:
        """The share of fresh benign near the line when the model in force was accepted, if it was recorded."""
        last = self.last_run(ecosystem) or {}
        share = last.get("accepted_near_share")
        return float(share) if share is not None else None

    def drift(
        self, ecosystem: str, scores: Sequence[float], line: float, accepted: float | None
    ) -> dict[str, Any]:
        """Add this run's point to the ecosystem's drift series: the share of fresh benign scores near the line of the
        model in force, against its share at acceptance. A window already recorded is refused by the series."""
        path = self.models / f"drift-{ecosystem}.jsonl"
        earlier = (
            [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]
            if path.is_file()
            else []
        )
        series = DriftSeries(line, accepted={ecosystem: accepted} if accepted is not None else None)
        series.last_window = str(earlier[-1]["window"]) if earlier else ""
        (point,) = series.add(self.now.strftime("%Y-%m-%dT%H:%M:%SZ"), {ecosystem: scores})
        self.models.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as out:
            out.write(json.dumps({**point, "line": line}, sort_keys=True) + "\n")
        return point

    def previous(self, ecosystem: str) -> tuple[dict[str, Any], float] | None:
        path = self.models / ecosystem / "model.json"
        if not path.is_file():
            return None
        model = json.loads(path.read_text(encoding="utf-8"))
        return model, float(model["line"])

    @staticmethod
    def clear(path: Path) -> None:
        if path.is_dir():
            for child in path.iterdir():
                child.unlink()
            path.rmdir()

    @staticmethod
    def counts(metrics: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "recall_oof": metrics["recall_oof"][:2],
            "legit_flag_rate_oof": metrics["legit_flag_rate_oof"][:2],
            "fresh_benign_flagged": metrics["fresh_benign_flagged"][:2],
        }

    # -- the run ----------------------------------------------------------------------------------

    def run(self, rows_by_ecosystem: Mapping[str, Path]) -> list[dict[str, Any]]:
        unknown = set(rows_by_ecosystem) - set(self.SCHEDULE)
        if unknown:
            raise SystemExit(
                f"refused: rows named for an ecosystem the schedule does not hold ({len(unknown)})"
            )
        results = []
        for ecosystem in sorted(self.SCHEDULE):
            path = rows_by_ecosystem.get(ecosystem)
            if path is None:
                results.append(
                    {
                        "ecosystem": ecosystem,
                        "outcome": "refused",
                        "reason": "no rows volume named for this ecosystem",
                    }
                )
                continue
            if not self.due(ecosystem):
                results.append({"ecosystem": ecosystem, "outcome": "not_due"})
                continue
            rows, sha = self.load(path)
            results.append(self.retrain(ecosystem, rows, sha))
        return results

    @staticmethod
    def named(pairs: Sequence[str]) -> dict[str, Path]:
        """`ECOSYSTEM=PATH` pairs as a mapping; an ecosystem named twice or a pair without `=` is refused."""
        out: dict[str, Path] = {}
        for pair in pairs:
            ecosystem, sep, path = pair.partition("=")
            if not sep or not ecosystem or not path:
                raise SystemExit("refused: --rows takes ECOSYSTEM=PATH")
            if ecosystem in out:
                raise SystemExit("refused: an ecosystem's rows are named twice")
            out[ecosystem] = Path(path)
        return out

    @classmethod
    def main(cls, argv: list[str] | None = None) -> int:
        a = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
        a.add_argument(
            "--rows", action="append", default=[], help="ECOSYSTEM=PATH, once per ecosystem"
        )
        a.add_argument("--models", required=True, type=Path)
        a.add_argument("--now", default="", help="ISO time of this run (default: the clock)")
        args = a.parse_args(argv)
        now = (
            datetime.fromisoformat(args.now.replace("Z", "+00:00"))
            if args.now
            else datetime.now(UTC)
        )
        for result in cls(LightGbmTrainer(), args.models, now).run(cls.named(args.rows)):
            print(json.dumps(result, sort_keys=True), flush=True)
        return 0


if __name__ == "__main__":
    from bench.model.area import EntryPoint

    EntryPoint.require(__file__)
    sys.exit(RetrainJob.main())
