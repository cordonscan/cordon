"""Content past 64 MB is read, not recorded unread: a single-file gzip that expands past it is read to
its end, and an archive past it nested inside a package is opened and its members scanned. Each case
puts a credential after 70 MB of filler and asks the scanner, through its own entry point, to find it.
"""

from __future__ import annotations

import gzip
import io
import tarfile
from pathlib import Path

import pytest

from support import Support

from cordon_scanner import Scanner
from cordon_scanner.foundation.config.settings import Config


class Past:
    FILLER = 70 << 20
    KEY = Support.assemble("AKIA", "QX7RT2LMN4PZ8WB3")
    LINE = f'const k = "{KEY}";\n'.encode()

    @staticmethod
    def tar(members: dict[str, bytes], mode: str) -> bytes:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode=mode) as archive:  # type: ignore[call-overload]
            for name, data in members.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
        return buffer.getvalue()

    @staticmethod
    def found(path: Path) -> set[str]:
        result = Scanner(Config.default().with_overrides(use_cache=False)).scan(path)
        return {f.rule_id for f in result.findings}


@pytest.mark.slow
class TestPastSixtyFourMegabytes:
    def test_a_single_file_gzip_is_read_to_its_end(self, tmp_path: Path) -> None:
        body = b"//" + b"A" * Past.FILLER + b"\n" + Past.LINE
        target = tmp_path / "install.js.gz"
        target.write_bytes(gzip.compress(body, 1))
        assert len(body) > 64 << 20
        assert "SECRET.AWS.ACCESS_KEY.001" in Past.found(target)

    def test_a_nested_archive_past_the_limit_is_opened_and_its_members_scanned(
        self, tmp_path: Path
    ) -> None:
        inner = Past.tar(
            {"package/filler.bin": b"\0" * Past.FILLER, "package/k.js": Past.LINE}, "w"
        )
        outer = Past.tar(
            {
                "package/package.json": b'{"name":"x","version":"1.0.0"}',
                "package/inner.tar": inner,
            },
            "w:gz",
        )
        assert len(inner) > 64 << 20
        target = tmp_path / "x-1.0.0.tgz"
        target.write_bytes(outer)
        assert "SECRET.AWS.ACCESS_KEY.001" in Past.found(target)
