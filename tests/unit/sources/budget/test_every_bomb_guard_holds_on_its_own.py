"""Every decompression-bomb guard holds on its own, and a bomb in every archive format fails closed.

The guards stack: a tar's or a lone stream's decompressed bytes are metered as they are produced (`_BudgetedStream`), a zip
member's declared sizes are judged before a byte is inflated (`ArchiveReader._would_exceed`), and every member read is
metered again as it arrives (`ArchiveReader._read_bounded`). Because they stack, removing one leaves a bomb stopped by
another, so each guard is tested here alone, at its own call, where its removal fails a test.

End to end, a bomb of two gibibytes of zeros, in a zip, a lone gzip and a zip that declares a few bytes but holds the
two gibibytes, is scanned for real: the scan ends incomplete because its own format's guard refused the bomb (not because
the scan ran out of time: with every guard of a lone gzip removed, the member is spilled to disk and read in windows, so
memory stays low and the scan still ends incomplete, at its total timeout, many minutes later), the decision is a block for
it (R204), the workers survive (no worker or memory-limit finding), and no process holds anything near the bomb's size.
"""

from __future__ import annotations

import io
import random
import struct
import sys
import zlib
from pathlib import Path
from typing import ClassVar

import pytest

from cordon_scanner.foundation.files import spill as spill_module
from cordon_scanner.foundation.limits import DEFAULT_LIMITS
from cordon_scanner.sources.archive import ArchiveReader, ExtractionResult
from cordon_scanner.sources.base import Rejection
from unit.decide.decision.test_hostile_artifacts_fail_closed import Hostile

GIB = 1024**3


class Bombs:
    SIZE = 2 * GIB
    CHUNK = 8 * 1024 * 1024

    @classmethod
    def deflated(cls, wbits: int) -> bytes:
        """`SIZE` zeros, compressed a chunk at a time (never held whole)."""
        packer = zlib.compressobj(9, zlib.DEFLATED, wbits)
        zeros = bytes(cls.CHUNK)
        parts = [packer.compress(zeros) for _ in range(cls.SIZE // cls.CHUNK)]
        return b"".join(parts) + packer.flush()

    @classmethod
    def lone_gzip(cls, root: Path) -> Path:
        target = root / "install.js.gz"
        target.write_bytes(cls.deflated(16 + zlib.MAX_WBITS))
        return target

    @classmethod
    def zip(cls, root: Path, *, declared: int | None = None) -> Path:
        """A zip of one deflated member of `SIZE` zeros; with `declared`, its headers claim that size instead."""
        raw = cls.deflated(-zlib.MAX_WBITS)
        crc = 0
        zeros = bytes(cls.CHUNK)
        for _ in range(cls.SIZE // cls.CHUNK):
            crc = zlib.crc32(zeros, crc)
        size = cls.SIZE if declared is None else declared
        name = b"package/bomb.js"
        local = struct.pack(
            "<IHHHHHIIIHH", 0x04034B50, 20, 0, 8, 0, 0, crc, len(raw), size, len(name), 0
        )
        central = struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            20,
            20,
            0,
            8,
            0,
            0,
            crc,
            len(raw),
            size,
            len(name),
            0,
            0,
            0,
            0,
            0,
            0,
        )
        body = local + name + raw
        directory = central + name
        end = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(directory), len(body), 0)
        target = root / "bomb.zip"
        target.write_bytes(body + directory + end)
        return target


class Process:
    @staticmethod
    def peak_bytes() -> int:
        """The most memory this process or any of its finished children held, in bytes."""
        import resource  # POSIX only; the scan's memory is read where it runs

        scale = 1 if sys.platform == "darwin" else 1024
        own = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        children = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        return max(own, children) * scale


class TestEachGuardHoldsAlone:
    LIMITS = DEFAULT_LIMITS.merged(max_member_bytes=1024 * 1024, max_archive_ratio=10)
    #: Bytes with no run of identical blocks, so every one is charged to the expansion cap.
    NOISE = random.Random(20261221).randbytes(16 * 1024 * 1024)  # noqa: S311 -- reproducible test bytes, no secret

    def test_the_member_read_stops_at_the_expansion_cap_on_a_stream_nothing_else_meters(
        self,
    ) -> None:
        result = ExtractionResult(expansion_cap=4 * 1024 * 1024)
        unmetered = io.BytesIO(self.NOISE)
        assert ArchiveReader._read_bounded(unmetered, self.LIMITS, 1024, result, "m") is None
        assert result.truncated
        assert [r.reason for r in result.rejected] == [Rejection.PADDED]
        assert unmetered.tell() < len(self.NOISE)

    def test_the_member_read_stops_at_the_total_budget_on_a_stream_nothing_else_meters(
        self,
    ) -> None:
        limits = self.LIMITS.merged(max_uncompressed_bytes=4 * 1024 * 1024, max_elided_bytes=0)
        result = ExtractionResult(expansion_cap=0)
        unmetered = io.BytesIO(self.NOISE)
        assert ArchiveReader._read_bounded(unmetered, limits, 1024, result, "m") is None
        assert result.truncated
        assert [r.reason for r in result.rejected] == [Rejection.SIZE]
        assert "total uncompressed budget" in result.rejected[0].detail

    def test_a_member_spilled_to_disk_is_stopped_at_the_budget_and_leaves_nothing_on_disk(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The disk a spilled member takes is bounded by the read budgets, not by a budget of its own: the
        spill stops where the read stops, and a refused member's file is removed."""
        limits = self.LIMITS.merged(
            max_file_bytes=2 * 1024 * 1024,
            max_uncompressed_bytes=6 * 1024 * 1024,
            max_elided_bytes=0,
        )
        opened: list[str] = []
        writer = spill_module.Spill.writer

        def recorded() -> tuple[object, str]:
            handle, path = writer()
            opened.append(path)
            return handle, path

        monkeypatch.setattr(spill_module.Spill, "writer", staticmethod(recorded))
        result = ExtractionResult(expansion_cap=0)
        assert (
            ArchiveReader._read_bounded(io.BytesIO(self.NOISE), limits, 1024, result, "m") is None
        )
        assert len(opened) == 1
        assert not Path(opened[0]).exists()
        assert [r.reason for r in result.rejected] == [Rejection.SIZE]

    def test_a_declared_size_past_the_archive_total_is_refused_before_inflating(self) -> None:
        limits = self.LIMITS.merged(max_uncompressed_bytes=8 * 1024 * 1024)
        result = ExtractionResult(total_uncompressed=6 * 1024 * 1024)
        assert ArchiveReader._would_exceed(result, 1024 * 1024, 3 * 1024 * 1024, limits, "m")
        assert result.truncated
        assert result.rejected[-1].detail == "archive exceeds the total uncompressed budget"
        assert not ArchiveReader._spilled_instead(result, "m")

    def test_a_declared_size_far_past_its_stored_bytes_is_refused_as_padding_before_inflating(
        self,
    ) -> None:
        limits = self.LIMITS.merged(max_elided_member_bytes=1024 * 1024)
        result = ExtractionResult()
        declared = 64 * 1024 * 1024
        assert ArchiveReader._would_exceed(result, 4096, declared, limits, "m")
        assert result.rejected[-1].reason == Rejection.PADDED
        assert not ArchiveReader._spilled_instead(result, "m")


class TestABombInEveryFormatFailsClosed:
    #: A guard refuses each bomb in seconds; a scan that reaches this budget was not stopped by one.
    LIMITS = Hostile.BOMB_LIMITS.merged(total_timeout=120.0)
    #: What each format's guard says when it refuses the bomb.
    REFUSED: ClassVar[dict[str, str]] = {
        "zip": "archive exceeds the total uncompressed budget (declared 2147483648 bytes)",
        "lone gzip": "expanded past",
        "zip that declares a few bytes": "Bad CRC-32",
    }

    @staticmethod
    def build(kind: str, root: Path) -> Path:
        if kind == "lone gzip":
            return Bombs.lone_gzip(root)
        if kind == "zip":
            return Bombs.zip(root)
        return Bombs.zip(root, declared=1024)

    @pytest.mark.parametrize("kind", ["zip", "lone gzip", "zip that declares a few bytes"])
    def test_it_ends_incomplete_and_blocked_with_the_workers_alive_and_memory_far_below_it(
        self, tmp_path: Path, kind: str
    ) -> None:
        bomb = self.build(kind, tmp_path)
        assert bomb.stat().st_size < Bombs.SIZE // 100
        before = Process.peak_bytes()
        result = Hostile.scan(bomb, self.LIMITS)
        assert not result.content_complete
        rules = {f.rule_id for f in result.findings}
        assert "OPERATIONAL.SCAN.TIMEOUT" not in rules
        refusals = [
            f.message
            for f in result.findings
            if f.rule_id == "OPERATIONAL.ARCHIVE.MEMBER_REJECTED"
            and self.REFUSED[kind] in (f.message or "")
        ]
        assert refusals, rules
        lost = [
            f.rule_id
            for f in result.findings
            if f.rule_id.startswith("OPERATIONAL.WORKER.")
            or f.rule_id in {"OPERATIONAL.SCAN.MEMORY_LIMIT", "OPERATIONAL.FILE.WORKER_ISOLATION"}
        ]
        assert lost == []
        decision = Hostile.decision(result)
        assert decision.state == "BLOCK" and "R204" in decision.reason_codes
        assert Process.peak_bytes() - before < Bombs.SIZE // 2
