"""Measure-only concealment features: each is a number from how a file is written, present on a fixture, and nothing a
file says is kept."""

from __future__ import annotations

import io
import json
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

from support import ROOT as REPO

sys.path.insert(0, str(REPO / "bench" / "tools"))

from concealment_features import Concealment

HAND = b"function add(a, b) {\n  return a + b;\n}\n\nmodule.exports = add;\n" * 20
MINIFIED = (b"var a=function(b){return b+1};" * 60 + b"\n") * 3
EVALUATED = b"eval(atob('aGVsbG8='));\nconst x = 1;\n"
NESTED = b"eval(unescape(atob(decodeURIComponent(s))));\n"
PACKED = b"eval(function(p,a,c,k,e,d){return p}('0 1',2,2,'a|b'.split('|'),0,{}))\n"


class TestEachFeatureIsPresentOnAFile:
    def test_every_feature_has_a_number(self) -> None:
        found = Concealment.file(HAND)
        assert set(found) == {
            "entropy",
            "longest_line",
            "minified",
            "hex_density",
            "charcode_density",
            "decode_depth",
            "invisible",
            "packed",
        }
        assert all(isinstance(v, (int, float)) for v in found.values())

    def test_a_hand_written_file_is_not_minified_and_a_bundle_is(self) -> None:
        assert Concealment.file(HAND)["minified"] == 0
        assert Concealment.file(MINIFIED)["minified"] == 1
        assert Concealment.file(MINIFIED)["longest_line"] > Concealment.file(HAND)["longest_line"]

    def test_entropy_is_higher_for_random_looking_bytes_than_for_repeated_text(self) -> None:
        random_like = bytes(range(256)) * 4
        assert Concealment.entropy(random_like) == pytest.approx(8.0)
        assert Concealment.entropy(b"aaaa") == 0.0
        assert Concealment.entropy(b"") == 0.0
        assert Concealment.entropy(random_like) > Concealment.entropy(HAND)

    def test_hex_escapes_and_long_hex_strings_raise_the_hex_density(self) -> None:
        plain = Concealment.file(b"var s = 'hello world';\n")
        escaped = Concealment.file(b"var s = '\\x68\\x65\\x6c\\x6c\\x6f\\x20\\x77';\n")
        long_hex = Concealment.file(b"var s = '" + b"ab" * 40 + b"';\n")
        assert plain["hex_density"] == 0.0
        assert escaped["hex_density"] > 0.3 and long_hex["hex_density"] > 0.5

    def test_calls_that_build_text_from_numbers_are_counted_per_kilobyte(self) -> None:
        none = Concealment.file(b"var s = 1;\n" * 50)
        some = Concealment.file(
            b"s = String.fromCharCode(104, 105); t = x.charCodeAt(0); u = chr(65)\n" * 10
        )
        assert none["charcode_density"] == 0.0 and some["charcode_density"] > 10

    def test_a_decode_inside_an_evaluating_call_is_depth_one_and_more_decodes_are_deeper(
        self,
    ) -> None:
        assert Concealment.file(b"const x = atob('aGk=');\n")["decode_depth"] == 0
        assert Concealment.file(EVALUATED)["decode_depth"] == 1
        assert Concealment.file(NESTED)["decode_depth"] == 3

    def test_invisible_characters_are_counted(self) -> None:
        text = "var a​ = 1; // ‮ hidden ﻿\n".encode()
        assert Concealment.file(text)["invisible"] == 3
        assert Concealment.file(HAND)["invisible"] == 0

    def test_a_packer_or_a_bundle_runtime_is_flagged(self) -> None:
        assert Concealment.file(PACKED)["packed"] == 1
        assert Concealment.file(b"var r = __webpack_require__(1);\n")["packed"] == 1
        assert Concealment.file(HAND)["packed"] == 0

    def test_nothing_the_file_says_is_kept(self) -> None:
        secret = b"const password = 'hunter2-secret-token';\n"
        assert "hunter2" not in json.dumps(Concealment.file(secret))


class TestAPackagesRow:
    def test_the_row_holds_the_largest_of_each_and_the_counts_of_files(self) -> None:
        row = Concealment.aggregate(
            [Concealment.file(HAND), Concealment.file(MINIFIED), Concealment.file(PACKED)]
        )
        assert row["files"] == 3 and row["minified_files"] == 1 and row["packed_files"] == 1
        assert row["longest_line_max"] == Concealment.file(MINIFIED)["longest_line"]
        assert row["decode_depth_max"] == 0

    def test_a_package_with_no_code_files_has_only_a_zero_count(self) -> None:
        assert Concealment.aggregate([]) == {"files": 0}


class TestReadingAPackage:
    @staticmethod
    def tarball(path, members: dict[str, bytes]) -> None:
        with tarfile.open(path, "w:gz") as archive:
            for name, data in members.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))

    def test_a_tarball_gives_the_row_of_its_code_files_only(self, tmp_path) -> None:
        path = tmp_path / "p.tgz"
        self.tarball(
            path,
            {
                "package/index.js": EVALUATED,
                "package/readme.md": b"x" * 5000,
                "package/node_modules/a/i.js": NESTED,
            },
        )
        row = Concealment.of(path)
        assert row["files"] == 1 and row["decode_depth_max"] == 1

    def test_a_zip_and_a_folder_give_the_same_row_as_a_tarball(self, tmp_path) -> None:
        tar = tmp_path / "p.tgz"
        self.tarball(tar, {"package/a.js": HAND, "package/b.py": MINIFIED})
        zipped = tmp_path / "p.zip"
        with zipfile.ZipFile(zipped, "w") as archive:
            archive.writestr("package/a.js", HAND)
            archive.writestr("package/b.py", MINIFIED)
        folder = tmp_path / "folder" / "package"
        folder.mkdir(parents=True)
        (folder / "a.js").write_bytes(HAND)
        (folder / "b.py").write_bytes(MINIFIED)
        assert Concealment.of(tar) == Concealment.of(zipped) == Concealment.of(tmp_path / "folder")

    def test_a_file_that_is_not_an_archive_and_a_broken_archive_give_nothing_and_never_raise(
        self, tmp_path
    ) -> None:
        plain = tmp_path / "plain.bin"
        plain.write_bytes(b"text")
        broken = tmp_path / "broken.tgz"
        broken.write_bytes(b"\x1f\x8b" + b"\x00" * 20)
        assert Concealment.of(plain) == {"files": 0} or Concealment.of(plain) == {}
        assert Concealment.of(broken) in ({}, {"files": 0})

    def test_the_number_of_files_and_the_bytes_read_are_bounded(
        self, tmp_path, monkeypatch
    ) -> None:
        monkeypatch.setattr(Concealment, "FILES", 3)
        path = tmp_path / "p.tgz"
        self.tarball(path, {f"package/f{i}.js": HAND for i in range(10)})
        assert Concealment.of(path)["files"] == 3
        monkeypatch.setattr(Concealment, "PER_FILE", 100)
        assert Concealment.of(path)["longest_line_max"] <= 100


class TestTheNamesOfTheCodeFiles:
    def test_each_code_file_is_given_with_its_name_in_a_tarball_a_zip_and_a_folder(
        self, tmp_path
    ) -> None:
        members = {
            "package/index.js": HAND,
            "package/lib/a.py": MINIFIED,
            "package/readme.md": b"x" * 100,
        }
        tar = tmp_path / "p.tgz"
        TestReadingAPackage.tarball(tar, members)
        zipped = tmp_path / "p.zip"
        with zipfile.ZipFile(zipped, "w") as archive:
            for name, data in members.items():
                archive.writestr(name, data)
        folder = tmp_path / "folder"
        for name, data in members.items():
            (folder / name).parent.mkdir(parents=True, exist_ok=True)
            (folder / name).write_bytes(data)
        for source in (tar, zipped, folder):
            found = {Path(name).name: data for name, data in Concealment.named(source)}
            assert found == {"index.js": HAND, "a.py": MINIFIED}, source

    def test_the_bytes_alone_are_what_the_features_are_made_from(self, tmp_path) -> None:
        tar = tmp_path / "p.tgz"
        TestReadingAPackage.tarball(tar, {"package/index.js": HAND})
        assert list(Concealment._members(tar)) == [HAND]


class TestTheMcpClaimsMergeIsGuarded:
    def test_a_scanner_without_the_claims_gives_nothing_and_never_raises(self, tmp_path) -> None:
        from profile_record import ProfileRecord

        tar = tmp_path / "p.tgz"
        TestReadingAPackage.tarball(tar, {"package/index.js": HAND})
        assert ProfileRecord.mcp_claims(tar, {"package": {}}) in ({}, {"mcp_claims": {}})
