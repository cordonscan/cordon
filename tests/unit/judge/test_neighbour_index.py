"""The judge's neighbour index holds labels and numeric vectors only, the build takes only DEV-half labelled
rows and writes none of their strings, the landing refuses any file that is not numbers and labels of the shipped
format (a planted name included), and the bundle's neighbours come from it by label and similarity, never a name.
Constructed data only."""

from __future__ import annotations

import copy
import gzip
import importlib.util
import json
from pathlib import Path
from typing import ClassVar

import pytest

from cordon_scanner.judge.neighbour_index import IndexRefused, IndexShape, NeighbourIndex
from support import ROOT


class Load:
    @staticmethod
    def module(name: str):
        spec = importlib.util.spec_from_file_location(name, ROOT / "bench" / "judge" / f"{name}.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module


LAND = Load.module("neighbour_land")
BUILD = Load.module("neighbour_build")
FEATURES = ["fam:MALWARE.EXFIL", "max", "pkg:files", "r:MALWARE.EXFIL.001", "r:SUSPECT.NET.001"]


class Kit:
    @staticmethod
    def models(folder: Path) -> Path:
        folder.mkdir(parents=True, exist_ok=True)
        with gzip.open(folder / "verdict.json.gz", "wt", encoding="utf-8") as handle:
            json.dump(
                {"features": FEATURES[:3], "by_area": {"mcp": {"features": FEATURES[2:]}}}, handle
            )
        return folder

    @staticmethod
    def index(entries=None) -> dict:
        return {
            "format": 1,
            "fold": NeighbourIndex.fold(),
            "features": list(FEATURES),
            "entries": entries
            if entries is not None
            else [
                {"label": "malicious", "v": [[0, 4.0], [3, 4.0]]},
                {"label": "benign", "v": [[2, 12.0]]},
            ],
        }

    @staticmethod
    def gz(index: dict) -> bytes:
        return gzip.compress(json.dumps(index).encode(), mtime=0)


#: Each case: a change to a valid index, and the code both checks must refuse it with.
CASES = {
    "a name planted in an entry": (lambda i: i["entries"][0].update(name="evil-pkg"), "ENTRY"),
    "a string in place of a number": (
        lambda i: i["entries"][0]["v"].append([4, "evil-pkg"]),
        "VECTOR",
    ),
    "a third label": (lambda i: i["entries"][0].update(label="evil-pkg"), "ENTRY"),
    "a feature name the shipped list does not have": (
        lambda i: i["features"].append("evil-pkg"),
        "FEATURES",
    ),
    "a key the format does not have": (lambda i: i.update(units=["evil-pkg"]), "KEYS"),
    "another fold": (lambda i: i.update(fold="ff1-0000000000000000"), "FOLD"),
    "indices out of order": (lambda i: i["entries"][0].update(v=[[3, 1.0], [0, 1.0]]), "VECTOR"),
    "an index past the list": (lambda i: i["entries"][0].update(v=[[5, 1.0]]), "VECTOR"),
    "an empty vector": (lambda i: i["entries"][0].update(v=[]), "VECTOR"),
    "a bool as a number": (lambda i: i["entries"][0].update(v=[[0, True]]), "VECTOR"),
}


class TestTheShippedIndex:
    def test_it_carries_the_feature_list_of_the_shipped_models_and_their_fold(self) -> None:
        shipped = IndexShape.read(NeighbourIndex.shipped_path().read_bytes())
        assert shipped["features"] == NeighbourIndex.feature_names()
        assert shipped["fold"] == NeighbourIndex.fold()
        IndexShape.check(shipped, NeighbourIndex.feature_names(), NeighbourIndex.fold())

    def test_the_index_shipped_with_no_entry_loads_as_none_so_the_bundle_shows_no_neighbour(
        self,
    ) -> None:
        if IndexShape.read(NeighbourIndex.shipped_path().read_bytes())["entries"]:
            pytest.skip("a built index has been landed")
        assert NeighbourIndex.load() is None

    def test_an_index_whose_features_are_not_the_shipped_models_is_not_loaded(
        self, tmp_path
    ) -> None:
        path = tmp_path / "neighbours.json.gz"
        NeighbourIndex.write(Kit.index(), path)
        assert NeighbourIndex.load(path) is None


class TestTheShapeAndTheLandingAgree:
    def test_a_valid_index_passes_both(self) -> None:
        IndexShape.check(Kit.index(), FEATURES, NeighbourIndex.fold())
        LAND.LandCheck.check(Kit.index(), Kit.index([]))

    @pytest.mark.parametrize("case", sorted(CASES))
    def test_each_bad_file_is_refused_by_both_with_the_same_code(self, case: str) -> None:
        change, code = CASES[case]
        bad = copy.deepcopy(Kit.index())
        change(bad)
        with pytest.raises(IndexRefused) as shape:
            IndexShape.check(bad, FEATURES, NeighbourIndex.fold())
        with pytest.raises(LAND.Refused) as land:
            LAND.LandCheck.check(bad, Kit.index([]))
        assert shape.value.code == land.value.code == code

    def test_nan_is_refused_on_reading(self) -> None:
        body = gzip.compress(
            b'{"format":1,"fold":"x","features":[],"entries":[{"label":"benign","v":[[0,NaN]]}]}'
        )
        with pytest.raises(IndexRefused, match="NOT_FINITE"):
            IndexShape.read(body)
        with pytest.raises(LAND.Refused, match="NOT_FINITE"):
            LAND.LandCheck.read(body)


class TestTheLanding:
    def folders(self, tmp_path: Path, built: bytes) -> tuple[Path, Path]:
        source, dest = tmp_path / "in", tmp_path / "dest"
        source.mkdir()
        dest.mkdir()
        (source / "neighbours.json.gz").write_bytes(built)
        (dest / "neighbours.json.gz").write_bytes(Kit.gz(Kit.index([])))
        return source, dest

    def test_a_good_index_replaces_the_shipped_one_and_only_counts_and_a_hash_are_printed(
        self, tmp_path, capsys
    ):
        source, dest = self.folders(tmp_path, Kit.gz(Kit.index()))
        assert LAND.Command.run(["land"], source, dest) == 0
        printed = capsys.readouterr().out
        assert printed.startswith("landed bytes=") and " entries=2 sha256=" in printed
        assert (dest / "neighbours.json.gz").read_bytes() == Kit.gz(Kit.index())

    def test_a_planted_name_is_refused_and_the_shipped_index_is_untouched(self, tmp_path, capsys):
        bad = Kit.index()
        bad["entries"][1]["name"] = "evil-pkg"
        source, dest = self.folders(tmp_path, Kit.gz(bad))
        assert LAND.Command.run(["land"], source, dest) == 1
        printed = capsys.readouterr().out
        assert printed == "refused: ENTRY\n" and "evil-pkg" not in printed
        assert (dest / "neighbours.json.gz").read_bytes() == Kit.gz(Kit.index([]))

    def test_a_volume_holding_anything_else_is_refused(self, tmp_path, capsys):
        source, dest = self.folders(tmp_path, Kit.gz(Kit.index()))
        (source / "rows.jsonl").write_text("{}", encoding="utf-8")
        assert LAND.Command.run(["land"], source, dest) == 1
        assert capsys.readouterr().out == "refused: VOLUME_HOLDS_OTHER\n"

    def test_it_never_adds_an_index_where_none_is_shipped(self, tmp_path, capsys):
        source, dest = self.folders(tmp_path, Kit.gz(Kit.index()))
        (dest / "neighbours.json.gz").unlink()
        assert LAND.Command.run(["land"], source, dest) == 1
        assert not (dest / "neighbours.json.gz").exists()


class TestTheBuild:
    ROWS: ClassVar[list[dict]] = [
        {"half": "work", "label": 1, "f": {"r:MALWARE.EXFIL.001": 4.0, "max": 4.0}, "file": "npm/evil-pkg-1.0.0.tgz",
         "findings": [["MALWARE.EXFIL.001", "critical", "high", "malicious", "evil-pkg/index.js", 1, "h"]],
         "family": "evil-family", "source": "datadog/npm"},
        {"half": "work", "label": 0, "f": {"pkg:files": 12.0}, "file": "npm/good-pkg-2.0.0.tgz", "family": "good"},
        {"half": "holdout", "label": 1, "f": {"max": 4.0}, "file": "npm/held-pkg-1.0.0.tgz"},
        {"half": "work", "label": None, "f": {"max": 4.0}, "file": "npm/unlabelled-1.0.0.tgz"},
        {"half": "work", "label": 1, "f": {"r:NOT.ON.THE.LIST": 4.0}, "file": "npm/offlist-1.0.0.tgz"},
    ]  # fmt: skip

    def rows(self, tmp_path: Path) -> Path:
        path = tmp_path / "rows.jsonl"
        path.write_text(
            json.dumps({"__size__": {"work": {}}})
            + "\n"
            + "".join(json.dumps(r) + "\n" for r in self.ROWS)
            + "nope\n",
            encoding="utf-8",
        )
        return path

    def test_only_labelled_work_half_rows_with_a_listed_feature_are_taken_and_no_string_of_a_row_is_written(
        self, tmp_path, capsys, monkeypatch
    ) -> None:
        models = Kit.models(tmp_path / "models")
        monkeypatch.setattr(NeighbourIndex, "models_folder", staticmethod(lambda: models))
        out = tmp_path / "out"
        out.mkdir()
        assert BUILD.NeighbourBuild.main(["--out", str(out), str(self.rows(tmp_path))]) == 0
        written = (out / "neighbours.json.gz").read_bytes()
        index = IndexShape.read(written)
        IndexShape.check(index, FEATURES, NeighbourIndex.fold())
        assert sorted(e["label"] for e in index["entries"]) == ["benign", "malicious"]
        plain = gzip.decompress(written).decode()
        for planted in (
            "evil-pkg",
            "good-pkg",
            "held-pkg",
            "evil-family",
            "datadog",
            "index.js",
            ".tgz",
        ):
            assert planted not in plain
        printed = capsys.readouterr().out
        assert (
            "taken_malicious=1" in printed
            and "taken_benign=1" in printed
            and "left_out_not_work_half=1" in printed
        )
        assert (
            "left_out_no_feature_on_the_list=1" in printed
            and "left_out_unlabelled_or_malformed=2" in printed
        )
        assert "evil-pkg" not in printed

    def test_a_folder_that_is_not_empty_is_refused(self, tmp_path, monkeypatch) -> None:
        monkeypatch.setattr(
            NeighbourIndex, "models_folder", staticmethod(lambda: Kit.models(tmp_path / "m"))
        )
        out = tmp_path / "out"
        out.mkdir()
        (out / "other").write_text("x", encoding="utf-8")
        assert BUILD.NeighbourBuild.main(["--out", str(out), str(self.rows(tmp_path))]) == 2

    def test_a_file_that_is_not_prepared_rows_is_refused(self, tmp_path, monkeypatch) -> None:
        monkeypatch.setattr(
            NeighbourIndex, "models_folder", staticmethod(lambda: Kit.models(tmp_path / "m"))
        )
        out, bad = tmp_path / "out", tmp_path / "scan.jsonl"
        out.mkdir()
        bad.write_text('{"file": "npm/x.tgz"}\n', encoding="utf-8")
        with pytest.raises(SystemExit, match="not a prepared-rows file"):
            BUILD.NeighbourBuild.main(["--out", str(out), str(bad)])


class TestTheNearest:
    def test_five_of_each_label_nearest_first_shown_by_label_and_similarity_only(self) -> None:
        entries = [("malicious", {0: 1.0, 3: float(i)}) for i in range(1, 8)] + [
            ("benign", {2: 1.0, 1: float(i)}) for i in range(1, 8)
        ]
        found = NeighbourIndex(FEATURES, entries).nearest(
            {"fam:MALWARE.EXFIL": 1.0, "r:MALWARE.EXFIL.001": 1.0, "max": 0.1}
        )
        assert [n.label for n in found].count("malicious") == 5 and [n.label for n in found].count(
            "benign"
        ) <= 5
        sims = [float(n.summary.split()[1]) for n in found if n.label == "malicious"]
        assert sims == sorted(sims, reverse=True) and all(
            n.summary.startswith("similarity ") for n in found
        )

    def test_a_release_with_nothing_on_the_list_has_no_neighbour(self) -> None:
        assert (
            NeighbourIndex(FEATURES, [("malicious", {0: 1.0})]).nearest({"r:NOT.LISTED": 3.0}) == []
        )

    def test_a_loaded_index_finds_what_was_built(self, tmp_path, monkeypatch) -> None:
        monkeypatch.setattr(
            NeighbourIndex, "feature_names", classmethod(lambda cls, folder=None: list(FEATURES))
        )
        path = tmp_path / "neighbours.json.gz"
        NeighbourIndex.write(Kit.index(), path)
        loaded = NeighbourIndex.load(path)
        assert loaded is not None and [n.label for n in loaded.nearest({"pkg:files": 3.0})] == [
            "benign"
        ]
