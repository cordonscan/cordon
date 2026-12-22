"""The labelled releases nearest the one the judge reads, from a shipped index of numbers and labels only.

The judge's bundle shows five malicious and five benign releases nearest the one judged (reviews/big-picture/15). The
index is built from the labelled DEV halves only and holds, per release, its label and its fact vector:
the verdict model's features, folded as scoring folds them (`FeatureFold`), as sparse (index, value) pairs over one
feature list. That list is not taken from any row: it is the union of the feature names the shipped verdict models
already carry, so the index adds no string to the package beyond them, `malicious` and `benign`. No code, text, file
name, package name, version or hash is in it, and a neighbour is shown by its label and similarity, never a name.

```
  shipped verdict models ──► feature names (sorted union)  ─┐
  release's verdict.features ──► FeatureFold ──► sparse vector ──► cosine against every entry ──► 5 + 5 nearest
  judge/data/neighbours.json.gz (label + sparse vector) ────┘
```

`IndexShape.check` is the one definition of a valid file: the landing script refuses any file it does not pass, and the
loader reads nothing it does not pass.
"""

from __future__ import annotations

import gzip
import io
import json
import math
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, ClassVar

from cordon_scanner.judge.package_judge import Neighbour

FORMAT = 1
LABELS = ("malicious", "benign")


class IndexRefused(Exception):
    """The file is not a neighbour index of the shipped format; `code` is a fixed reason, never a value from it."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class IndexShape:
    """What a neighbour index file is, checked whole. Nothing in it but these keys, the feature list it must equal, the
    two labels and finite numbers."""

    KEYS: ClassVar[frozenset[str]] = frozenset({"format", "fold", "features", "entries"})
    ENTRY_KEYS: ClassVar[frozenset[str]] = frozenset({"label", "v"})
    MAX_COMPRESSED: ClassVar[int] = 16 * 1024 * 1024
    MAX_PLAIN: ClassVar[int] = 160 * 1024 * 1024
    MAX_ENTRIES: ClassVar[int] = 300_000
    MAX_PAIRS: ClassVar[int] = 4_096

    @classmethod
    def read(cls, body: bytes) -> dict[str, Any]:
        """The JSON object of a gzip file, bounded; a constant such as NaN is refused."""
        if len(body) > cls.MAX_COMPRESSED:
            raise IndexRefused("TOO_LARGE")
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(body)) as handle:
                plain = handle.read(cls.MAX_PLAIN + 1)
        except (OSError, EOFError) as error:
            raise IndexRefused("NOT_GZIP") from error
        if len(plain) > cls.MAX_PLAIN:
            raise IndexRefused("TOO_LARGE")

        def refuse(_name: str) -> Any:
            raise IndexRefused("NOT_FINITE")

        try:
            data = json.loads(plain.decode("utf-8"), parse_constant=refuse)
        except (ValueError, UnicodeDecodeError) as error:
            raise IndexRefused("NOT_JSON") from error
        if not isinstance(data, dict):
            raise IndexRefused("NOT_AN_INDEX")
        return data

    @classmethod
    def check(cls, index: dict[str, Any], features: Sequence[str], fold: str) -> None:
        """Refuses anything but the format: the same feature list and fold as `features` and `fold` (the shipped ones),
        and every entry a label and sorted, unique, in-range (index, finite number) pairs."""
        if set(index) != cls.KEYS:
            raise IndexRefused("KEYS")
        if index["format"] != FORMAT or isinstance(index["format"], bool):
            raise IndexRefused("FORMAT")
        if index["fold"] != fold:
            raise IndexRefused("FOLD")
        if index["features"] != list(features):
            raise IndexRefused("FEATURES")
        entries = index["entries"]
        if not isinstance(entries, list) or len(entries) > cls.MAX_ENTRIES:
            raise IndexRefused("ENTRIES")
        width = len(features)
        for entry in entries:
            if (
                not isinstance(entry, dict)
                or set(entry) != cls.ENTRY_KEYS
                or entry["label"] not in LABELS
            ):
                raise IndexRefused("ENTRY")
            pairs = entry["v"]
            if not isinstance(pairs, list) or not 0 < len(pairs) <= cls.MAX_PAIRS:
                raise IndexRefused("VECTOR")
            last = -1
            for pair in pairs:
                if not isinstance(pair, list) or len(pair) != 2:
                    raise IndexRefused("VECTOR")
                at, value = pair
                if not isinstance(at, int) or isinstance(at, bool) or not last < at < width:
                    raise IndexRefused("VECTOR")
                if (
                    not isinstance(value, int | float)
                    or isinstance(value, bool)
                    or not math.isfinite(value)
                ):
                    raise IndexRefused("VECTOR")
                last = at


@dataclass(frozen=True, slots=True)
class Entry:
    label: str
    vector: dict[int, float]
    norm: float


class NeighbourIndex:
    """The shipped index, loaded once, and the nearest labelled entries to one release's features."""

    PER_LABEL: ClassVar[int] = 5
    FILE: ClassVar[str] = "neighbours.json.gz"

    def __init__(
        self, features: Sequence[str], entries: Iterable[tuple[str, dict[int, float]]]
    ) -> None:
        self.features = list(features)
        self.position = {name: at for at, name in enumerate(self.features)}
        self.entries = [
            Entry(label, vector, math.sqrt(sum(x * x for x in vector.values())))
            for label, vector in entries
            if vector
        ]

    # -- the feature list, the fold and the shipped file

    @staticmethod
    def models_folder() -> Path:
        from cordon_scanner.foundation.paths import PackagePaths

        return PackagePaths.root() / "detect" / "data"

    @staticmethod
    def shipped_path() -> Path:
        from cordon_scanner.foundation.paths import PackagePaths

        return PackagePaths.root() / "judge" / "data" / NeighbourIndex.FILE

    @classmethod
    def feature_names(cls, folder: Path | None = None) -> list[str]:
        """The sorted union of the feature names the shipped verdict models read, top level and per area."""
        names: set[str] = set()
        for path in sorted((folder or cls.models_folder()).glob("verdict*.json.gz")):
            with gzip.open(path, "rt", encoding="utf-8") as handle:
                model = json.load(handle)
            for part in (model, *((model.get("by_area") or {}).values())):
                names.update(
                    name for name in (part or {}).get("features") or () if isinstance(name, str)
                )
        return sorted(names)

    @staticmethod
    def fold() -> str:
        from cordon_scanner.decide.feature_schema import FeatureFold

        return FeatureFold.version()

    @classmethod
    def empty(cls, folder: Path | None = None) -> dict[str, Any]:
        """The index with no entry: what ships until one is built and landed."""
        return {
            "format": FORMAT,
            "fold": cls.fold(),
            "features": cls.feature_names(folder),
            "entries": [],
        }

    @staticmethod
    def write(index: dict[str, Any], path: Path) -> None:
        """Compact, sorted keys, a fixed gzip time: the same index is the same bytes."""
        text = json.dumps(index, separators=(",", ":"), sort_keys=True).encode("utf-8")
        with path.open("wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as handle:
            handle.write(text)

    @classmethod
    def load(cls, path: Path | None = None) -> NeighbourIndex | None:
        """The shipped index, or None when it is missing, empty or not of the format (then the bundle shows none)."""
        path = path or cls.shipped_path()
        features = cls.feature_names()
        try:
            index = IndexShape.read(path.read_bytes())
            IndexShape.check(index, features, cls.fold())
        except (OSError, IndexRefused):
            return None
        if not index["entries"]:
            return None
        return cls(
            features, ((e["label"], {at: float(x) for at, x in e["v"]}) for e in index["entries"])
        )

    # -- a release's vector and its neighbours

    def vector(self, features: Mapping[str, float]) -> dict[int, float]:
        """A release's features (as its verdict record carries them), folded, on this index's feature list."""
        from cordon_scanner.decide.feature_schema import FeatureFold

        out: dict[int, float] = {}
        for name, value in FeatureFold.apply(features).items():
            at = self.position.get(name)
            if at is not None and value:
                out[at] = float(value)
        return out

    @staticmethod
    def cosine(left: dict[int, float], left_norm: float, right: Entry) -> float:
        if not left_norm or not right.norm:
            return 0.0
        small, large = (
            (left, right.vector) if len(left) <= len(right.vector) else (right.vector, left)
        )
        return sum(x * large[at] for at, x in small.items() if at in large) / (
            left_norm * right.norm
        )

    def nearest(self, features: Mapping[str, float]) -> list[Neighbour]:
        """Up to five of each label, nearest first, each shown by its label and similarity, never a name. A release
        with no feature on the list has no direction and no neighbour; a tie keeps the index's own order."""
        query = self.vector(features)
        norm = math.sqrt(sum(x * x for x in query.values()))
        if not norm:
            return []
        scored = [
            (self.cosine(query, norm, entry), at, entry.label)
            for at, entry in enumerate(self.entries)
        ]
        chosen: list[Neighbour] = []
        for label in LABELS:
            ranked = sorted((s, at) for s, at, lab in scored if lab == label and s > 0.0)
            ranked.sort(key=lambda pair: (-pair[0], pair[1]))
            chosen += [Neighbour(label, f"similarity {s:.2f}") for s, _ in ranked[: self.PER_LABEL]]
        return chosen


__all__ = ["FORMAT", "LABELS", "IndexRefused", "IndexShape", "NeighbourIndex"]
