"""Measure-only concealment features of a package's code files, written on a recorded row beside the scan's own.

The features describe how a file is written, never what it says: nothing a file holds is kept, only numbers.

    entropy          Shannon entropy of the bytes (bits per byte)
    longest_line     the longest line, in characters
    minified         1 when the file is a few very long lines (a bundle or a minified file), not hand-written
    hex_density      the share of the file's characters inside hex escapes, `0x..` literals and long hex strings
    charcode_density calls that build text from numbers (`fromCharCode`, `charCodeAt`, `chr(`, `unescape(`) per kilobyte
    decode_depth     the most decode calls inside the argument of one evaluating call (`eval(atob(..))` is 1,
                     `eval(unescape(atob(..)))` is 2)
    invisible        zero-width, bidirectional and other invisible format characters
    packed           1 for a known bundle or packer shape (a webpack or browserify runtime, a `p,a,c,k,e,d` packer)

A package's row holds the largest of each over its code files and how many files are minified or packed; the files read
are bounded in number and size."""

from __future__ import annotations

import math
import re
import tarfile
import zipfile
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import Any, ClassVar


class Concealment:
    CODE: ClassVar[tuple[str, ...]] = (
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".py",
        ".sh",
        ".ps1",
        ".bat",
        ".cmd",
    )
    FILES: ClassVar[int] = 300
    PER_FILE: ClassVar[int] = 1_000_000
    TOTAL: ClassVar[int] = 20_000_000
    MEMBERS: ClassVar[int] = 20_000

    HEX: ClassVar[re.Pattern[str]] = re.compile(
        r"(?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\b0x[0-9a-fA-F]+\b|[0-9a-fA-F]{32,})"
    )
    CHARCODE: ClassVar[re.Pattern[str]] = re.compile(
        r"fromCharCode|charCodeAt|\bchr\(|\bunescape\(|\bord\(|codePointAt"
    )
    EVALUATE: ClassVar[re.Pattern[str]] = re.compile(
        r"\b(?:eval|Function|exec|execSync|vm\.runIn\w+|compile)\s*\("
    )
    DECODE: ClassVar[re.Pattern[str]] = re.compile(
        r"\b(?:atob|unescape|b64decode|base64\.[a-z0-9_]*decode|decodeURIComponent|fromCharCode|zlib\.[a-z]*inflate\w*|"
        r"Buffer\.from\([^)]*['\"](?:base64|hex)['\"]\))\s*\(?"
    )
    INVISIBLE: ClassVar[re.Pattern[str]] = re.compile("[​-‏‪-‮⁠-⁤⁦-⁩﻿­᠎]")
    PACKED: ClassVar[re.Pattern[str]] = re.compile(
        r"__webpack_require__|webpackJsonp|webpackChunk|eval\(function\(p,a,c,k,e,[dr]\)|\(function\(modules\)|"
        r"require=function\(\w,\w,\w\)|_0x[0-9a-f]{4,6}\s*=|parcelRequire"
    )
    MINIFIED_LINE: ClassVar[int] = 500

    @staticmethod
    def entropy(data: bytes) -> float:
        if not data:
            return 0.0
        total = len(data)
        return round(-sum(c / total * math.log2(c / total) for c in Counter(data).values()), 4)

    @classmethod
    def decode_depth(cls, text: str) -> int:
        """The most decode calls found inside one evaluating call's argument, following the parentheses."""
        deepest = 0
        for start in cls.EVALUATE.finditer(text):
            depth, index = 0, start.end()
            window = text[index : index + 4000]
            for position, char in enumerate(window):
                if char == "(":
                    depth += 1
                elif char == ")":
                    if depth == 0:
                        window = window[:position]
                        break
                    depth -= 1
            level = len(cls.DECODE.findall(window))
            deepest = max(deepest, level)
        return deepest

    @classmethod
    def file(cls, data: bytes) -> dict[str, Any]:
        text = data.decode("utf-8", errors="replace")
        lines = text.splitlines() or [""]
        longest = max(len(line) for line in lines)
        kilobytes = max(len(data) / 1000, 0.001)
        hex_chars = sum(len(m.group(0)) for m in cls.HEX.finditer(text))
        average = len(text) / len(lines)
        return {
            "entropy": cls.entropy(data),
            "longest_line": longest,
            "minified": int(
                longest >= cls.MINIFIED_LINE
                and average >= cls.MINIFIED_LINE / 2
                and len(text) >= 1000
            ),
            "hex_density": round(hex_chars / max(len(text), 1), 4),
            "charcode_density": round(len(cls.CHARCODE.findall(text)) / kilobytes, 3),
            "decode_depth": cls.decode_depth(text),
            "invisible": len(cls.INVISIBLE.findall(text)),
            "packed": int(bool(cls.PACKED.search(text))),
        }

    @classmethod
    def aggregate(cls, files: list[dict[str, Any]]) -> dict[str, Any]:
        """The package's row: the largest of each feature over its files, and how many files are minified or packed."""
        if not files:
            return {"files": 0}
        return {
            "files": len(files),
            "entropy_max": max(f["entropy"] for f in files),
            "longest_line_max": max(f["longest_line"] for f in files),
            "minified_files": sum(f["minified"] for f in files),
            "hex_density_max": max(f["hex_density"] for f in files),
            "charcode_density_max": max(f["charcode_density"] for f in files),
            "decode_depth_max": max(f["decode_depth"] for f in files),
            "invisible_total": sum(f["invisible"] for f in files),
            "packed_files": sum(f["packed"] for f in files),
        }

    @classmethod
    def _wanted(cls, name: str) -> bool:
        lowered = name.replace("\\", "/").lower()
        return lowered.endswith(cls.CODE) and "node_modules/" not in lowered

    @classmethod
    def named(cls, path: Path) -> Iterator[tuple[str, bytes]]:
        """The package's code files as (name, bytes), each cut at `PER_FILE`, within the file and byte bounds."""
        taken = 0
        if path.is_dir():
            for count, found in enumerate(
                sorted(p for p in path.rglob("*") if p.is_file() and cls._wanted(p.as_posix()))
            ):
                if count >= cls.FILES or taken >= cls.TOTAL:
                    return
                data = found.read_bytes()[: cls.PER_FILE]
                taken += len(data)
                yield found.as_posix(), data
            return
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as archive:
                chosen = [
                    i
                    for i in archive.infolist()[: cls.MEMBERS]
                    if not i.is_dir() and cls._wanted(i.filename)
                ]
                for info in chosen[: cls.FILES]:
                    if taken >= cls.TOTAL:
                        return
                    with archive.open(info) as handle:
                        data = handle.read(cls.PER_FILE)
                    taken += len(data)
                    yield info.filename, data
            return
        if tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as archive:
                used = 0
                for count, member in enumerate(archive, 1):
                    if count > cls.MEMBERS or used >= cls.FILES or taken >= cls.TOTAL:
                        return
                    if member.isfile() and cls._wanted(member.name):
                        handle = archive.extractfile(member)
                        if handle is None:
                            continue
                        data = handle.read(cls.PER_FILE)
                        used += 1
                        taken += len(data)
                        yield member.name, data

    @classmethod
    def _members(cls, path: Path) -> Iterator[bytes]:
        """The bytes of the package's code files, in order, within the file and byte bounds."""
        for _, data in cls.named(path):
            yield data

    @classmethod
    def of(cls, path: Any) -> dict[str, Any]:
        """The concealment features of the package at `path` (a folder, a tarball or a zip), or `{}` when it cannot be read."""
        try:
            return cls.aggregate([cls.file(data) for data in cls._members(Path(path))])
        except (OSError, EOFError, ValueError, KeyError, tarfile.TarError, zipfile.BadZipFile):
            return {}
