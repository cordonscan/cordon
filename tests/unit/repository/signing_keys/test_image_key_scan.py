"""SI-S10: `scripts/release/scan_image_for_keys.py` finds a private-key block in any layer of a saved image.

The images here are built in the test as the tar `docker save` writes (an image tar holding layer tars), the key is a
constructed block of filler lines, and the clean image holds only a bare header and ordinary files."""

from __future__ import annotations

import gzip
import importlib.util
import io
import tarfile
from pathlib import Path
from types import ModuleType

from support import ROOT

SCRIPT = ROOT / "scripts" / "release" / "scan_image_for_keys.py"
HEADER = "-----BEGIN " + "EC PRIVATE KEY-----\n"
KEY = (HEADER + ("Z" * 64 + "\n") * 3 + "-----END " + "EC PRIVATE KEY-----\n").encode()


class Images:
    @staticmethod
    def module() -> ModuleType:
        spec = importlib.util.spec_from_file_location("scan_image_for_keys", SCRIPT)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    @staticmethod
    def tar(files: dict[str, bytes], compress: bool = False) -> bytes:
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w") as archive:
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
        return gzip.compress(out.getvalue()) if compress else out.getvalue()

    @classmethod
    def image(cls, layers: dict[str, dict[str, bytes]], compress: bool = False) -> bytes:
        files = {name: cls.tar(content, compress) for name, content in layers.items()}
        files["manifest.json"] = b"[]"
        return cls.tar(files)

    @classmethod
    def found(cls, image: bytes) -> list[str]:
        return list(cls.module().ImageScan.hits(io.BytesIO(image)))


CLEAN = {
    "bin/tool": b"#!/bin/sh\necho ok\n",
    "etc/note": HEADER.encode() + b"pattern: a header alone is not a key\n",
}


class TestTheImageScan:
    def test_a_key_block_planted_in_one_layer_is_found_with_its_place(self) -> None:
        image = Images.image(
            {"l1/layer.tar": CLEAN, "l2/layer.tar": {**CLEAN, "root/.ssh/id": KEY}}
        )
        assert Images.found(image) == ["l2/layer.tar: root/.ssh/id"]

    def test_a_key_in_a_gzip_layer_is_found(self) -> None:
        image = Images.image({"blobs/sha256/aa": {"k": KEY}}, compress=True)
        assert Images.found(image) == ["blobs/sha256/aa: k"]

    def test_a_key_split_across_the_read_chunks_is_found(self) -> None:
        module = Images.module()
        pad = b"x\n" * ((module.PrivateKeyBlock.CHUNK - 40) // 2)
        image = Images.image({"l/layer.tar": {"big": pad + KEY}})
        assert Images.found(image) == ["l/layer.tar: big"]

    def test_a_broken_archive_inside_a_layer_is_read_as_bytes_and_does_not_stop_the_scan(
        self,
    ) -> None:
        broken = b"\x1f\x8b" + b"not really gzip" * 40
        image = Images.image({"l/layer.tar": {"data.tgz": broken, "k": KEY}})
        assert Images.found(image) == ["l/layer.tar: k"]

    def test_a_clean_image_passes(self) -> None:
        assert Images.found(Images.image({"l1/layer.tar": CLEAN, "l2/layer.tar": CLEAN})) == []

    def test_the_command_exits_one_with_a_hit_and_zero_without(self, tmp_path: Path) -> None:
        module = Images.module()
        planted = tmp_path / "planted.tar"
        planted.write_bytes(Images.image({"l/layer.tar": {"k": KEY}}))
        clean = tmp_path / "clean.tar"
        clean.write_bytes(Images.image({"l/layer.tar": CLEAN}))
        assert module.Command.main([str(planted)]) == 1
        assert module.Command.main([str(clean)]) == 0

    def test_something_that_is_not_an_image_exits_two(self, tmp_path: Path) -> None:
        junk = tmp_path / "junk"
        junk.write_bytes(b"not a tar archive" * 100)
        assert Images.module().Command.main([str(junk)]) == 2
